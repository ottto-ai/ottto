use super::*;
use serde_json::{json, Value};

mod command_names;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Unknown,
    Ok,
    Failed,
}

/// One line of a shared case: what a reader tells the counter.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    ToolList(Vec<(Box<str>, u64)>),
    NoteTime(Option<i64>),
    LimitDay(Day),
    Reply(Option<i64>, Option<Box<str>>),
    SuspectRequest,
    Measured(Option<u64>, Option<u64>, Option<u64>),
    /// The four input token types, then output and thinking.
    Charged(InputTypes, Option<u64>, Option<u64>),
    Entered(Key, u64),
    EnteredWeighted(Key, u64, u64),
    ReplyItem(Key, u64),
    ToolResult(Vec<(Key, u64)>, Status, Option<u64>, bool, u64),
    Compacted(Option<u64>, Option<i64>),
    Close,
}

impl Window {
    // The shared counter fixtures supply displayed names and size fragments.
    pub(crate) fn tool_list(&mut self, list: impl IntoIterator<Item = (Box<str>, u64)>) {
        let mut named = DaySums::default();
        for (name, size) in list {
            bump(&mut named.tool(&name).1, size);
        }
        for (name, size, _) in named.tools {
            self.listed(
                crate::start_token_meter::fnv1a(name.as_bytes()),
                name,
                None,
                size,
            );
        }
    }
}

fn apply(w: &mut Window, event: &Event) {
    match event {
        Event::ToolList(list) => w.tool_list(list.iter().cloned()),
        Event::NoteTime(ts) => w.note_time(*ts),
        Event::LimitDay(day) => w.limit_day(*day),
        Event::Reply(ts, model) => w.reply_starts(*ts, model.as_deref()),
        Event::SuspectRequest => w.suspect_request(),
        Event::Measured(input, output, thinking) => w.measured(Usage {
            input: *input,
            output: *output,
            thinking: *thinking,
        }),
        Event::Charged(types, output, thinking) => {
            let bill = Charge {
                types: *types,
                output: output.unwrap_or_default(),
                thinking: thinking.unwrap_or_default(),
                done: true,
                at: None,
            };
            w.measured_with_charge(
                Usage {
                    input: Some(bill.input()),
                    output: *output,
                    thinking: *thinking,
                },
                Some(bill),
            );
        }
        Event::Entered(key, length) => w.entered(key.clone(), *length),
        Event::EnteredWeighted(key, length, weight) => {
            w.entered_weighted(key.clone(), *length, *weight)
        }
        Event::ReplyItem(key, length) => w.reply_item(key.clone(), *length),
        Event::ToolResult(shares, status, hidden, whole, images) => w.tool_result(
            shares.iter().cloned(),
            match status {
                Status::Unknown => CallStatus::Unknown,
                Status::Ok => CallStatus::Ok,
                Status::Failed => CallStatus::Failed,
            },
            *hidden,
            *whole,
            *images,
        ),
        Event::Compacted(input, ts) => w.compacted(*input, *ts),
        Event::Close => w.close(),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Straight,
    /// The window is saved and loaded after every event.
    SavedEachEvent,
    /// What was credited is taken after every event, as a pass boundary does.
    DrainedEachEvent,
    IdleAndSavedEachEvent,
    /// Roll credited sums into a separate generation and resume the open window.
    RolledAndSavedEachEvent,
}

const MODES: [Mode; 5] = [
    Mode::Straight,
    Mode::SavedEachEvent,
    Mode::DrainedEachEvent,
    Mode::IdleAndSavedEachEvent,
    Mode::RolledAndSavedEachEvent,
];

fn replay(events: &[Event], mode: Mode) -> Vec<DaySums> {
    fn take_into(w: &mut Window, days: &mut Vec<DaySums>) {
        for delta in w.drain() {
            match days.iter_mut().find(|day| day.day == delta.day) {
                Some(day) => day.merge(&delta),
                None => days.push(delta),
            }
        }
    }
    let mut w = Window::default();
    let mut days = Vec::new();
    let mut limit = None;
    for event in events {
        apply(&mut w, event);
        if let Event::LimitDay(day) = event {
            limit = limit.max(Some(*day));
        }
        let roll = mode == Mode::RolledAndSavedEachEvent;
        if mode == Mode::IdleAndSavedEachEvent || roll {
            w.idle();
        }
        if mode == Mode::DrainedEachEvent || roll {
            take_into(&mut w, &mut days);
        }
        if matches!(mode, Mode::SavedEachEvent | Mode::IdleAndSavedEachEvent) || roll {
            w = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
            // The reader supplies the limit on each read. It isn't saved in the window.
            if let Some(day) = limit {
                w.limit_day(day);
            }
        }
    }
    take_into(&mut w, &mut days);
    days.sort_by_key(|day| day.day);
    days
}

/// `YYYY-MM-DD` of a day number.
fn day_text(day: Day) -> String {
    let z = i64::from(day) + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

/// The count fields of each day's unit, in wire shape.
fn units(days: &[DaySums]) -> Value {
    days.iter()
        .map(|day| {
            let mut tools = day.tools.clone();
            tools.sort();
            json!({
                "day": day_text(day.day),
                "requests": day.head[0],
                "unmeasured_requests": day.head[1],
                "windows_started": day.head[2],
                "start_input_sum": day.head[3],
                "compactions": day.head[4],
                "compaction_input_sum": day.head[5],
                "unplaced_tokens": day.head[6],
                "removed_tokens": day.head[7],
                "suspect_requests": day.head[8],
                "rows": day.wire_rows(),
                "tools": tools,
            })
        })
        .collect()
}

/// Each day's tokens by type: window, key, model, then cache read, cache
/// write (1 hour), cache write (5 minutes), input and output.
fn types(days: &[DaySums]) -> Value {
    days.iter()
        .map(|day| {
            let mut rows: Vec<_> = (day.types.iter())
                .flat_map(|(window, rows)| rows.iter().map(move |(k, m, c)| (window, k, m, c)))
                .collect();
            rows.sort();
            json!({ "day": day_text(day.day), "counted": day.counted_by_type(), "rows": rows })
        })
        .collect()
}

#[derive(Deserialize)]
struct Case {
    format: u32,
    counting_version: u32,
    events: Vec<Event>,
    expect: Value,
}

#[test]
fn shared_cases_give_their_units_however_the_window_is_saved_or_drained() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/context_counter/cases"
    );
    let (mut seen, mut typed) = (0, 0);
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let case: Case = serde_json::from_slice(&std::fs::read(&path).unwrap())
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(case.format, 1, "{}: format", path.display());
        assert_eq!(
            case.counting_version,
            1,
            "{}: counting_version",
            path.display()
        );
        for mode in MODES {
            let days = replay(&case.events, mode);
            // A case states its units, its tokens by type, or both.
            if let Some(expect) = case.expect.get("units") {
                assert_eq!(units(&days), *expect, "{}", path.display());
            }
            if let Some(expect) = case.expect.get("types") {
                assert_eq!(types(&days), *expect, "{}", path.display());
                typed += 1;
            }
        }
        seen += 1;
    }
    assert!(seen >= 14 && typed >= 5);
}

/// A size in a compaction mark measures the window. It is not a reply.
#[test]
fn a_day_with_replies_and_sized_marks_reports_the_replies() {
    let reply = |at, input| {
        [
            Event::Reply(Some(at), Some("model".into())),
            Event::Measured(Some(input), None, None),
        ]
    };
    let mut events = Vec::new();
    events.extend(reply(1, 100));
    events.extend(reply(2, 120));
    events.push(Event::Compacted(Some(130), Some(3)));
    events.extend(reply(4, 40));
    events.push(Event::Compacted(None, Some(5)));
    events.extend(reply(6, 30));
    events.push(Event::Compacted(Some(35), Some(7)));
    // A mark before any reply of its window, then one on the next day.
    events.push(Event::Compacted(Some(20), Some(8)));
    events.extend(reply(9, 50));
    events.push(Event::Compacted(Some(60), Some(DAY_MS + 1)));
    for mode in MODES {
        let days = replay(&events, mode);
        let counts = |day: &DaySums| [REQUESTS, UNMEASURED, COMPACTIONS].map(|i| day.head[i]);
        assert_eq!(
            days.iter().map(counts).collect::<Vec<_>>(),
            [[5, 0, 4], [0, 0, 1]]
        );
    }
}

/// Paths in `source` (comments skipped) that start outside std, serde and
/// the module itself: imports, re-exports and fully written paths. `order`
/// is the module's own file.
fn outside_paths(source: &str) -> Vec<String> {
    const ROOTS: [&str; 14] = [
        "std", "serde", "u8", "u16", "u32", "u64", "u128", "usize", "i32", "i64", "str", "bool",
        "order", "files",
    ];
    let mut found = Vec::new();
    for line in source.lines().map(str::trim_start) {
        if line.starts_with("//") {
            continue;
        }
        let words = line
            .trim_start_matches("pub(crate) ")
            .trim_start_matches("pub ");
        if let Some(path) = words.strip_prefix("use ") {
            let own = path.starts_with("order::") || path.starts_with("files::");
            if !path.starts_with("std::") && !path.starts_with("serde::") && !own {
                found.push(line.to_string());
            }
        }
        for (at, _) in line.match_indices("::") {
            let head = &line[..at];
            let root = head
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or_default();
            let before = head[..head.len() - root.len()].chars().last();
            let lower = root.starts_with(|c: char| c.is_ascii_lowercase());
            // `.sum::<T>()` and `size_of::<T>()` name a function, not a path root.
            let generic = line[at + 2..].starts_with('<');
            let root_of_path = !matches!(before, Some(':' | '.')) && !generic;
            if lower && root_of_path && !ROOTS.contains(&root) {
                found.push(line.to_string());
            }
        }
    }
    found
}

#[test]
fn only_std_and_serde() {
    let source = include_str!("../context_counter.rs");
    assert_eq!(outside_paths(source), Vec::<String>::new());
    // The order's own tests sit below its code and use the test crates.
    let order = include_str!("order.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    assert_eq!(outside_paths(order), Vec::<String>::new());
    let files = include_str!("files.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    let paths = outside_paths(files);
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert!(paths.iter().all(|line| line.starts_with("use super::{")));
    for outside in [
        "use crate::upload_policy;",
        "pub(crate) use serde_json::Value;",
        "    let v: serde_json::Value = x;",
        "    super::names::first(x);",
    ] {
        assert!(!outside_paths(outside).is_empty(), "{outside}");
    }
}

#[test]
fn midnight_window_has_rows_on_both_days_with_one_start_time() {
    let mut w = Window::default();
    let before = 86_400_000 * 20_000 - 10_000;
    w.reply_starts(Some(before), Some("model-a"));
    w.measured(Usage {
        input: Some(1_000),
        ..Usage::default()
    });
    w.reply_starts(Some(before + 20_000), Some("model-a"));
    w.measured(Usage {
        input: Some(1_000),
        ..Usage::default()
    });
    w.close();
    let days = w.drain();
    assert_eq!(
        days.iter().map(|day| day.day).collect::<Vec<_>>(),
        [19_999, 20_000]
    );
    for day in &days {
        assert_eq!(day.windows.len(), 1);
        assert_eq!(day.windows[0].0, before);
    }
    // The first day holds what its request placed; the second the read.
    assert_eq!((days[0].head[2], days[1].head[2]), (1, 0));
    // Cells: tokens at 1, token reads at 3.
    assert_eq!(days[0].wire_rows()[0].3[1], 1_000);
    let next = &days[1].wire_rows()[0];
    assert_eq!((next.3[1], next.3[3]), (0, 1_000));
}

#[test]
fn renaming_adds_rows_and_tools_that_become_one_key() {
    let key = |tool: &str| Key("addon".into(), Some(tool.into()), None, None);
    let mut day = DaySums::default();
    day.cells(7, &key("a/x"), &None)
        .copy_from_slice(&[1, 10, 4, 0, 0, 0, 0, 0, 5, 10, 0]);
    day.cells(7, &key("b/y"), &None)
        .copy_from_slice(&[2, 20, 6, 3, 1, 0, 0, 0, 2, 0, 0]);
    day.tools = vec![("a/x".into(), 100, 1), ("b/y".into(), 50, 1)];
    let masked = day.renamed(|_| key("other"), |_| "other".into());
    assert_eq!(
        serde_json::to_value(masked.wire_rows()).unwrap(),
        json!([["addon", "other", null, null, null, 3, 30, 10, 3, 1, 0, 0, 0, 2, 7, 10]])
    );
    assert_eq!(masked.tools, vec![(Box::<str>::from("other"), 150, 2)]);
}

#[test]
fn a_later_count_of_a_day_carries_the_latest_tool_size() {
    let mut day = DaySums {
        tools: vec![("Read".into(), 600, 1)],
        ..DaySums::default()
    };
    day.merge(&DaySums {
        tools: vec![("Read".into(), 640, 1)],
        ..DaySums::default()
    });
    assert_eq!(day.tools, vec![(Box::<str>::from("Read"), 640, 2)]);
}

#[test]
fn idle_form_keeps_last_measured_input() {
    let mut w = Window::default();
    w.reply_starts(Some(86_400_000 * 20_000), Some("model-a"));
    w.measured(Usage {
        input: Some(1_000),
        ..Usage::default()
    });
    w.idle();
    let mut w: Window = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
    w.entered(Key::part("file"), 10);
    w.reply_starts(None, None);
    w.measured(Usage {
        input: Some(1_200),
        ..Usage::default()
    });
    let day = w.drain().remove(0);
    assert_eq!(day.head[UNPLACED], 0);
    let rows = day.wire_rows();
    let file = rows.iter().find(|row| &*row.1 .0 == "file").unwrap();
    assert_eq!(file.3[TOKENS], 200);
}

#[test]
fn a_future_dated_request_never_moves_the_day_past_the_limit() {
    let day = 20_000;
    let mut w = Window::default();
    w.limit_day(day + 1);
    w.reply_starts(Some(86_400_000 * i64::from(day + 30)), Some("model-a"));
    w.reply_starts(Some(86_400_000 * i64::from(day) + 1_000), None);
    w.suspect_request();
    w.close();
    let days = w.drain();
    assert_eq!(days.iter().map(|d| d.day).collect::<Vec<_>>(), [day + 1]);
    assert_eq!((days[0].head[REQUESTS], days[0].head[SUSPECT]), (2, 1));
}

#[test]
fn a_drop_in_input_gives_no_key_length() {
    let mut w = Window::default();
    w.reply_starts(Some(86_400_000 * 20_000), Some("model-a"));
    w.measured(Usage {
        input: Some(200),
        ..Usage::default()
    });
    w.entered(Key::part("file"), 40);
    w.reply_starts(None, None);
    w.measured(Usage {
        input: Some(150),
        ..Usage::default()
    });
    let day = w.drain().remove(0);
    assert_eq!(day.head[REMOVED], 50);
    let rows = day.wire_rows();
    assert!(rows.iter().all(|row| row.3[LENGTH] == 0));
}

#[test]
fn a_whole_cell_stays_exact_across_an_unmeasured_request() {
    let mut w = Window::default();
    w.reply_starts(Some(86_400_000 * 20_000), Some("model-a"));
    w.measured(Usage {
        input: Some(100),
        ..Usage::default()
    });
    let share = |name: &str| Key("tool_result".into(), Some(name.into()), None, None);
    w.tool_result(
        [(share("a"), 30), (share("b"), 70)],
        CallStatus::Ok,
        None,
        true,
        0,
    );
    w.reply_starts(None, None);
    w.reply_starts(None, None);
    w.measured(Usage {
        input: Some(150),
        ..Usage::default()
    });
    let day = w.drain().remove(0);
    let rows = day.wire_rows();
    let cells = |name: &str| {
        rows.iter()
            .find(|r| r.1 .1.as_deref() == Some(name))
            .unwrap()
            .3
    };
    assert_eq!((cells("a")[TOKENS], cells("a")[EXACT]), (15, 15));
    assert_eq!((cells("b")[TOKENS], cells("b")[EXACT]), (35, 35));
}

#[test]
fn zero_length_shares_of_two_keys_go_to_the_first_and_are_not_exact() {
    let mut w = Window::default();
    w.reply_starts(Some(86_400_000 * 20_000), Some("model-a"));
    w.measured(Usage {
        input: Some(100),
        ..Usage::default()
    });
    let share = |name: &str| Key("tool_result".into(), Some(name.into()), None, None);
    // `b` is an older key of the window; `a` enters first in this result.
    w.entered(share("b"), 5);
    w.reply_starts(None, None);
    w.measured(Usage {
        input: Some(105),
        ..Usage::default()
    });
    w.tool_result(
        [(share("a"), 0), (share("b"), 0)],
        CallStatus::Ok,
        None,
        false,
        0,
    );
    w.reply_starts(None, None);
    w.measured(Usage {
        input: Some(117),
        ..Usage::default()
    });
    let day = w.drain().remove(0);
    let rows = day.wire_rows();
    let a = rows
        .iter()
        .find(|r| r.1 .1.as_deref() == Some("a"))
        .unwrap()
        .3;
    assert_eq!((a[TOKENS], a[EXACT]), (12, 0));
}

fn opened_window() -> Window {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    apply(&mut w, &Event::Measured(Some(100), Some(0), None));
    w
}

#[test]
fn naming_the_first_share_preserves_checkpoint_and_wire_bytes() {
    let run = |call| {
        let mut w = opened_window();
        w.entered(Key::part("earlier"), 5);
        let shares = [(Key::part("a"), 10), (Key::part("b"), 15)];
        w.tool_result_keyed(call, shares, CallStatus::Failed, Some(7), false, 2);
        let saved = serde_json::to_vec(&w).unwrap();
        let mut w: Window = serde_json::from_slice(&saved).unwrap();
        w.reply_starts(None, None);
        apply(&mut w, &Event::Measured(Some(160), None, None));
        let wire = serde_json::to_vec(&w.drain()[0].wire_rows()).unwrap();
        (saved, wire)
    };
    assert_eq!(run(Some(Key::part("a"))), run(None));
}

/// [money] A call counted apart takes no place among the rows, which decide
/// where a rounded token lands. Its first request is known once.
#[test]
fn a_call_counted_apart_moves_no_token() {
    let run = |apart: bool| {
        let mut w = opened_window();
        if apart {
            w.call(Key::part("b"), CallStatus::Failed);
        }
        w.reply_starts(None, None);
        apply(&mut w, &Event::Measured(Some(100), Some(0), None));
        let mut w: Window = serde_json::from_value(json!(w)).unwrap();
        let shares = [(Key::part("a"), 1), (Key::part("b"), 1)];
        w.tool_result(shares, CallStatus::Ok, None, false, 0);
        w.reply_starts(None, None);
        apply(&mut w, &Event::Measured(Some(101), Some(0), None));
        w.tool_result([(Key::part("b"), 1)], CallStatus::Ok, None, false, 0);
        w.reply_starts(None, None);
        apply(&mut w, &Event::Measured(Some(102), None, None));
        w.close();
        w.drain().remove(0)
    };
    let (mut with, mut without) = (run(true), run(false));
    let b = Key::part("b");
    let counted = *with.cells(1, &b, &None);
    assert_eq!((counted[CALLS], counted[FAILED], counted[FIRST]), (2, 1, 2));
    let plain = *without.cells(1, &b, &None);
    assert_eq!((plain[CALLS], plain[FAILED], plain[FIRST]), (1, 0, 4));
    let cells = with.cells(1, &b, &None);
    for slot in [CALLS, FAILED, FIRST] {
        cells[slot] = plain[slot];
    }
    let rows = |day: DaySums| {
        let mut rows = day.wire_rows();
        rows.sort_by_key(|row| format!("{:?}", row.1));
        json!(rows)
    };
    assert_eq!(rows(with), rows(without));
}

/// [behaviour] Two calls whose names become one key have one first request.
#[test]
fn hidden_names_keep_one_first_request() {
    let mut w = opened_window();
    for name in ["a", "b"] {
        w.call(Key::part(name), CallStatus::Ok);
        if name == "a" {
            w.reply_starts(None, None);
        }
    }
    w.mask_tools(|_| Key::part("other"), |name| name.into());
    w.reply_starts(None, None);
    let mut day = w.drain().remove(0);
    let cells = *day.cells(1, &Key::part("other"), &None);
    assert_eq!((cells[CALLS], cells[FIRST]), (1, 0));
    let cells = *day.cells(1, &Key::part("a"), &None);
    assert_eq!((cells[CALLS], cells[FIRST]), (1, 2));
}

#[test]
fn separate_call_key_keeps_growth_exact_across_save_and_drain() {
    let run = |call: Option<Key>| {
        let mut w = opened_window();
        let mut day = w.drain().remove(0);
        for (length, status) in [(10, CallStatus::Failed), (20, CallStatus::Unknown)] {
            let shares = [(Key::part("growth"), length)];
            w.tool_result_keyed(call.clone(), shares, status, Some(7), false, 1);
        }
        w.idle();
        assert!(w.drain().is_empty());
        let mut w: Window = serde_json::from_value(json!(w)).unwrap();
        if let Some(key) = call {
            let row = w.rows.iter().find(|row| row.k == key).unwrap();
            assert_eq!(row.split, [None; 4]);
            assert_eq!(row.held, [2, 1, 2, 14, 1, 2]);
        }
        w.reply_starts(None, None);
        day.merge(&w.drain().remove(0));
        let mut w: Window = serde_json::from_value(json!(w)).unwrap();
        apply(&mut w, &Event::Measured(Some(150), Some(0), None));
        w.reply_starts(None, None);
        apply(&mut w, &Event::Measured(Some(150), None, None));
        w.close();
        day.merge(&w.drain().remove(0));
        day
    };
    let mut keyed = run(Some(Key::part("call")));
    let plain = run(None);
    assert_eq!(keyed.head, plain.head);
    assert_eq!(
        *keyed.cells(1, &Key::part("call"), &None),
        [2, 0, 0, 0, 1, 2, 14, 1, 2, 0, 2]
    );
    assert_eq!(
        *keyed.cells(1, &Key::part("growth"), &None),
        [0, 50, 30, 50, 0, 0, 0, 0, 0, 50, 0]
    );
    let merged = keyed.renamed(
        |key| match key.0.as_ref() {
            "call" => Key::part("growth"),
            _ => key.clone(),
        },
        |name| name.into(),
    );
    assert_eq!(merged, plain);
}

#[test]
fn close_credits_an_uncarried_call_without_a_length_or_first_request() {
    let mut w = opened_window();
    w.tool_result_keyed(
        Some(Key::part("call")),
        [(Key::part("growth"), 12)],
        CallStatus::Failed,
        None,
        false,
        0,
    );
    let mut w: Window = serde_json::from_value(json!(w)).unwrap();
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(
        *day.cells(1, &Key::part("call"), &None),
        [1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(day.cells(1, &Key::part("growth"), &None)[LENGTH], 12);
    assert!(w.drain().is_empty());
}

#[test]
fn delayed_usage_consumes_only_the_frozen_weight() {
    let mut w = opened_window();
    let a = Key::part("a");
    let b = Key::part("b");
    w.entered_weighted(a.clone(), 10, 40);
    w.entered(b.clone(), 10);
    w.reply_starts(None, None);
    w.entered(a.clone(), 10);
    w.idle();
    let mut w: Window = serde_json::from_value(json!(w)).unwrap();
    apply(&mut w, &Event::Measured(Some(150), Some(0), None));
    let mut first = w.drain().remove(0);
    assert_eq!(first.cells(1, &a, &None)[TOKENS], 40);
    assert_eq!(first.cells(1, &b, &None)[TOKENS], 10);

    w.entered(b.clone(), 10);
    w.reply_starts(None, None);
    apply(&mut w, &Event::Measured(Some(170), Some(0), None));
    let mut next = w.drain().remove(0);
    for (key, reads) in [(a, 40), (b, 10)] {
        let cells = next.cells(1, &key, &None);
        assert_eq!(
            (cells[TOKENS], cells[LENGTH], cells[READS]),
            (10, 10, reads)
        );
    }
}

#[test]
fn previous_reader_rewrites_pending_weights_as_lengths_once() {
    #[derive(Deserialize, Serialize)]
    struct PreviousRow {
        k: Key,
        n: [u64; 4],
        #[serde(default, skip_serializing_if = "is_zero")]
        held: [u64; 6],
        #[serde(default, skip_serializing_if = "is_unset")]
        split: [Option<u64>; 4],
    }

    let mut w = opened_window();
    w.entered_weighted(Key::part("a"), 30, 60);
    w.entered_weighted(Key::part("b"), 70, 40);
    w.reply_starts(None, None);
    let mut saved = json!(w);
    let rows: Vec<PreviousRow> = serde_json::from_value(saved["rows"].take()).unwrap();
    saved["rows"] = json!(rows);
    let mut w: Window = serde_json::from_value(saved).unwrap();
    apply(&mut w, &Event::Measured(Some(200), Some(0), None));
    w.reply_starts(None, None);
    apply(&mut w, &Event::Measured(Some(200), Some(0), None));
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(day.head[REQUESTS], 3);
    assert_eq!(day.cells(1, &Key::part("opening"), &None)[TOKENS], 100);
    for (key, length) in [("a", 30), ("b", 70)] {
        let cells = day.cells(1, &Key::part(key), &None);
        assert_eq!((cells[TOKENS], cells[READS]), (length, length));
        assert_eq!((cells[LENGTH], cells[EXACT]), (length, 0));
    }
    assert!(w.drain().is_empty());
}

#[test]
fn equal_keys_merge_across_an_unmeasured_request_and_share_with_reply_length() {
    let mut w = opened_window();
    w.output = None;
    w.reply_item(Key::part("reply_text"), 10);
    let a = Key::part("a");
    w.entered_weighted(a.clone(), 5, 20);
    w.entered_weighted(a.clone(), 5, 10);
    w.reply_starts(None, None);
    w.entered_weighted(a.clone(), 20, 10);
    let index = w.index(a.clone());
    assert_eq!(json!(w.rows[index])["w"], json!([20, -10]));
    w.reply_starts(None, None);
    apply(&mut w, &Event::Measured(Some(150), None, None));
    let mut day = w.drain().remove(0);
    assert_eq!(day.head[UNMEASURED], 1);
    let cells = day.cells(1, &a, &None);
    assert_eq!((cells[TOKENS], cells[LENGTH], cells[EXACT]), (40, 30, 0));
    assert_eq!(day.cells(1, &Key::part("reply_text"), &None)[TOKENS], 10);
}

#[test]
fn zero_weights_keep_presence_and_zero_length_can_have_weight() {
    let mut w = opened_window();
    let a = Key::part("a");
    let b = Key::part("b");
    w.entered_weighted(a.clone(), 0, 0);
    w.entered_weighted(b.clone(), 30, 0);
    w.reply_starts(None, None);
    apply(&mut w, &Event::Measured(Some(110), Some(0), None));
    let mut day = w.drain().remove(0);
    let cells = day.cells(1, &a, &None);
    assert_eq!((cells[TOKENS], cells[EXACT]), (10, 0));
    assert_eq!(day.cells(1, &b, &None)[LENGTH], 10);

    w.tool_result_weighted(
        None,
        [
            (a.clone(), 0, 3, 3, None).into(),
            (b.clone(), 4, 1, 1, None).into(),
        ],
        CallStatus::Ok,
        None,
        true,
        0,
    );
    w.reply_starts(None, None);
    apply(&mut w, &Event::Measured(Some(114), Some(0), None));
    let mut day = w.drain().remove(0);
    assert_eq!(day.cells(1, &a, &None)[EXACT], 3);
    assert_eq!(day.cells(1, &b, &None)[EXACT], 1);
}

#[test]
fn unrepresentable_deltas_fall_back_to_length_and_absence_wins() {
    let mut w = Window::default();
    let index = w.index(Key::part("a"));
    let row = &mut w.rows[index];
    row.w = [5, -2];
    assert_eq!(row.weight(INCOMING), None);
    row.merge(INCOMING, 1, 1);
    row.merge(WAITING, 1, 1);
    assert!(json!(row).get("w").is_none());
    row.w = [-2, i32::MAX];
    assert_eq!(row.weight(INCOMING), Some(1));
    row.merge(WAITING, 1, 2);
    assert_eq!(row.weight(WAITING), Some(2));
    row.merge(INCOMING, u64::MAX, 0);
    assert_eq!(row.weight(INCOMING), Some(u64::MAX));
    row.w[0] = 1;
    assert_eq!(row.weight(INCOMING), Some(u64::MAX));
    row.merge(WAITING, u64::MAX - 4, u64::MAX);
    assert_eq!(row.weight(WAITING), Some(u64::MAX));
    assert_eq!(row.w[1], 2);
}

#[test]
fn shrink_and_close_clear_only_consumed_deltas() {
    let mut w = opened_window();
    let key = Key::part("a");
    w.entered_weighted(key.clone(), 20, 10);
    w.reply_starts(None, None);
    w.entered_weighted(key.clone(), 10, 40);
    let index = w.index(key.clone());
    apply(&mut w, &Event::Measured(Some(90), None, None));
    assert_eq!(w.rows[index].w, [0, 30]);
    w.close();
    assert!(json!(w.rows[index]).get("w").is_none());
    let mut day = w.drain().remove(0);
    assert_eq!(day.head[REMOVED], 10);
    assert_eq!(day.cells(1, &key, &None)[LENGTH], 10);
}

#[test]
fn a_far_future_time_lands_on_the_limit_day() {
    let mut w = Window::default();
    w.limit_day(20_001);
    w.limit_day(20_000);
    w.reply_starts(Some(i64::MAX), Some("model-a"));
    w.close();
    assert_eq!(w.drain()[0].day, 20_001);
}

#[test]
fn day_sums_and_renamed_start_with_cache_coverage() {
    let mut days = Vec::new();
    let day = day_sums(&mut days, 10);
    assert!(day.cache_counted);
    assert!(day.renamed(Clone::clone, |name| name.into()).cache_counted);
    day.cache_counted = false;
    assert!(!day.renamed(Clone::clone, |name| name.into()).cache_counted);
}

/// The earlier split: 128-bit shares, every remainder sorted.
fn split_tokens_sorted(total: u64, weights: &[u64]) -> Vec<u64> {
    let sum: u128 = weights.iter().map(|weight| u128::from(*weight)).sum();
    if sum == 0 {
        let mut even = vec![0; weights.len()];
        if let Some(first) = even.first_mut() {
            *first = total;
        }
        return even;
    }
    let mut shares = Vec::new();
    let mut remainders = Vec::new();
    for (index, weight) in weights.iter().enumerate() {
        let exact = u128::from(total) * u128::from(*weight);
        shares.push((exact / sum) as u64);
        remainders.push((exact % sum, index));
    }
    let mut left = total - shares.iter().sum::<u64>();
    remainders.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
    for (_, index) in remainders {
        if left == 0 {
            break;
        }
        shares[index] += 1;
        left -= 1;
    }
    shares
}

#[test]
fn split_tokens_matches_the_sorted_128_bit_split() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let totals = [
        0,
        1,
        2,
        7,
        10,
        999,
        1 << 20,
        u32::MAX as u64,
        1 << 40,
        u64::MAX,
    ];
    let mut cases: Vec<(u64, Vec<u64>)> = vec![
        (10, vec![1, 1, 1]),
        (u64::MAX, vec![u64::MAX, 1]),
        (u64::MAX, vec![u64::MAX, u64::MAX, u64::MAX]),
        (5, vec![0, 3, 0, 3, 0, 3]),
        (7, vec![0, 0]),
        (3, vec![]),
    ];
    for round in 0..3000 {
        let parts = 1 + (next() % 40) as usize;
        // Small weights (ties), mixed, and weights near the top of u64.
        let weights = (0..parts)
            .map(|_| match round % 3 {
                0 => next() % 4,
                1 => next() >> (next() % 64),
                _ => u64::MAX - next() % 3,
            })
            .collect();
        cases.push((
            totals[round % totals.len()].wrapping_sub(next() % 2),
            weights,
        ));
    }
    for (total, weights) in cases {
        assert_eq!(
            split_tokens(total, &weights),
            split_tokens_sorted(total, &weights),
            "{total} {weights:?}"
        );
    }
}

fn charged(w: &mut Window, types: InputTypes, output: Option<u64>) {
    apply(w, &Event::Charged(types, output, None));
}

/// A key's tokens by type in the window that started at 1.
fn typed(day: &mut DaySums, part: &str) -> TypeCells {
    *day.type_cells(1, &Key::part(part), &None)
}

/// A build without these rules saved no order, number or charge.
fn saved_by_an_older_build(w: &Window) -> Window {
    let mut saved = json!(w);
    let fields = saved.as_object_mut().unwrap();
    assert!(fields.remove("order").is_some() && fields.remove("type_rules").is_some());
    fields.remove("charge");
    serde_json::from_value(saved).unwrap()
}

#[test]
fn a_window_another_build_measured_is_not_counted_by_type_until_it_is_compacted() {
    let mut w = opened_window();
    w.entered(Key::part("a"), 50);
    w.reply_starts(None, None);
    charged(&mut w, [100, 0, 50, 0], Some(9));
    w.idle();
    w.drain();
    let mut w = saved_by_an_older_build(&w);
    w.entered(Key::part("b"), 10);
    w.reply_starts(None, None);
    charged(&mut w, [150, 0, 10, 0], Some(3));
    w.idle();
    // Where its tokens sit in the prompt is not known: none is charged,
    // no order is kept, and its day says so. Today's cells are as before.
    assert_eq!(json!(w).get("order"), None);
    let day = w.drain().remove(0);
    assert!(day.types.is_empty() && day.starts.is_empty());
    assert!(!day.counted_by_type());
    assert!(!day.wire_rows().is_empty());
    // The window after a compaction is counted from its first request. A
    // day both windows credit stays not counted.
    w.compacted(None, Some(5));
    let end = w.drain().remove(0);
    assert_eq!(end.type_rules, 0);
    assert!(end.types.is_empty() && end.starts.is_empty());
    w.reply_starts(Some(6), None);
    charged(&mut w, [0, 0, 40, 0], Some(2));
    w.reply_item(Key::part("reply_text"), 2);
    w.close();
    let mut next = w.drain().remove(0);
    assert!(next.counted_by_type());
    assert_eq!(
        *next.type_cells(6, &Key::part("opening"), &None),
        [0, 0, 40, 0, 0]
    );
    assert_eq!(
        *next.type_cells(6, &Key::part("reply_text"), &None),
        [0, 0, 0, 0, 2]
    );
    next.merge(&day);
    assert!(!next.counted_by_type());
}

#[test]
fn a_day_saved_without_rules_or_under_other_rules_is_not_counted_by_type() {
    let mut day = DaySums::default();
    assert!(day.counted_by_type());
    let head = [0u64; 9];
    let older = json!({ "day": 0, "head": head, "windows": [], "tools": [] });
    let older: DaySums = serde_json::from_value(older).unwrap();
    assert_eq!(older.type_rules, 0);
    // A day two rule numbers counted is counted under neither.
    for type_rules in [1, TYPE_RULES + 1] {
        let mut other = DaySums {
            type_rules,
            ..DaySums::default()
        };
        assert!(!other.counted_by_type());
        let mut current = DaySums::default();
        current.merge(&other);
        other.merge(&day);
        assert_eq!(current.type_rules, 0);
        assert_eq!(other.type_rules, 0);
    }
    day.merge(&older);
    assert_eq!(day.type_rules, 0);
}

fn waiting_under_newer_rules(input: Option<u64>) -> Window {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    w.measured_with_charge(
        Usage {
            input,
            output: Some(1),
            thinking: None,
        },
        Some(Charge {
            types: [0, 0, 100, 0],
            output: 1,
            done: true,
            ..Default::default()
        }),
    );
    w.idle();
    let day = w.drain().remove(0);
    assert!(day.counted_by_type() && day.types.is_empty());
    let mut saved = json!(w);
    assert!(saved.get("order").is_some() && saved.get("charge").is_some());
    assert_eq!(saved["type_rules"], TYPE_RULES);
    saved["type_rules"] = json!(TYPE_RULES + 1);
    serde_json::from_value(saved).unwrap()
}

fn assert_disowned(w: &Window) {
    let saved = json!(w);
    for field in ["order", "type_rules", "charge"] {
        assert!(saved.get(field).is_none(), "{field}");
    }
}

#[test]
fn a_window_a_newer_build_measured_is_not_counted_by_type_either() {
    let mut w = waiting_under_newer_rules(Some(100));
    // The first of these requests never gets measured. The second is
    // still waiting for its measurement at the end of the pass.
    w.reply_starts(Some(DAY_MS + 1), None);
    w.reply_starts(Some(2 * DAY_MS + 1), None);
    w.idle();
    let days = w.drain();
    assert_eq!(days.len(), 2);
    assert_eq!((days[0].day, days[1].day), (1, 2));
    assert_eq!(days[0].head[UNMEASURED], 1);
    for day in days {
        assert_eq!(day.type_rules, 0);
        assert!(day.types.is_empty() && day.starts.is_empty());
    }
    assert_disowned(&w);
    charged(&mut w, [100, 0, 10, 0], Some(5));
    w.idle();
    let day = w.drain().remove(0);
    assert_eq!(day.type_rules, 0);
    assert!(day.types.is_empty() && day.starts.is_empty());
    assert_disowned(&w);
}

#[test]
fn a_foreign_charge_without_a_prompt_size_cannot_settle_or_be_replaced() {
    let mut w = waiting_under_newer_rules(None);
    let mut later = w.clone();
    later.recharged(Charge {
        types: [0, 0, 100, 0],
        output: 2,
        ..Default::default()
    });
    assert_disowned(&later);

    // A saved row can also hold input awaiting credit to its day.
    w.rows[0].t = [0, 0, 1, 0];
    w.settle_idle();
    let day = w.drain().remove(0);
    assert_eq!(day.head[UNMEASURED], 1);
    assert_eq!(day.type_rules, 0);
    assert!(day.types.is_empty() && day.starts.is_empty());
    assert_disowned(&w);
    let mut w: Window = serde_json::from_value(json!(w)).unwrap();
    w.reply_starts(Some(DAY_MS + 1), None);
    charged(&mut w, [0, 0, 0, 10], Some(2));
    w.close();
    let day = w.drain().remove(0);
    assert_eq!(day.type_rules, 0);
    assert!(day.types.is_empty() && day.starts.is_empty());
    assert_disowned(&w);
}

#[test]
fn a_prompt_of_no_tokens_still_credits_its_output() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0; 4], Some(7));
    w.idle();
    assert!(!w.current_reply_settled());
    let mut w: Window = serde_json::from_value(json!(w)).unwrap();
    w.reply_starts(Some(2), None);
    charged(&mut w, [0, 0, 0, 5], Some(1));
    w.close();
    let mut day = w.drain().remove(0);
    assert!(day.counted_by_type());
    // The first reply's text is the growth the second request paid for.
    assert_eq!(typed(&mut day, "reply_text"), [0, 0, 0, 5, 8]);
}

#[test]
fn a_pass_that_ends_inside_a_reply_still_credits_its_output_once() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 0, 10], Some(40));
    w.charge.as_mut().unwrap().done = false;
    // The pass ends before the reply's items are read: its output waits,
    // and its day is not finished.
    w.idle();
    assert!(w.current_reply_measured() && !w.current_reply_settled());
    w.reply_item(Key::part("tool_call_text"), 30);
    w.idle();
    assert!(!w.current_reply_settled());
    w.reply_item(Key::part("reply_text"), 10);
    // A later line of the same reply reports more output.
    w.recharged(Charge {
        types: [0, 0, 0, 10],
        output: 60,
        done: true,
        ..Default::default()
    });
    w.idle();
    assert!(w.current_reply_settled());
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(typed(&mut day, "tool_call_text"), [0, 0, 0, 0, 45]);
    assert_eq!(typed(&mut day, "reply_text"), [0, 0, 0, 0, 15]);
    assert_eq!(typed(&mut day, "opening"), [0, 0, 0, 10, 0]);
}

#[test]
fn a_request_that_repeats_an_earlier_one_is_not_charged_again() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], Some(0));
    w.idle();
    w.drain();
    w.reply_starts(Some(2), None);
    w.suspect_request();
    w.measured(Usage {
        input: Some(120),
        output: Some(7),
        thinking: None,
    });
    w.reply_item(Key::part("reply_text"), 7);
    w.reply_starts(Some(3), None);
    charged(&mut w, [120, 0, 7, 0], Some(1));
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(day.head[8], 1);
    // Only the last request is charged; the order still follows the prompt.
    assert_eq!(typed(&mut day, "opening"), [100, 0, 0, 0, 0]);
    assert_eq!(typed(&mut day, "not_placed"), [20, 0, 7, 0, 0]);
    assert_eq!(typed(&mut day, "reply_text"), [0, 0, 0, 0, 1]);
}

#[test]
fn thinking_reported_late_never_credits_more_than_the_output() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 0, 10], Some(100));
    w.charge.as_mut().unwrap().done = false;
    w.reply_item(Key::part("reply_text"), 10);
    w.idle();
    assert_eq!(w.unsettled_reply_day(), Some(0));
    let mut w: Window = serde_json::from_value(json!(w)).unwrap();
    w.recharged(Charge {
        types: [0, 0, 0, 10],
        output: 100,
        thinking: 60,
        done: true,
        at: Some(2),
    });
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(typed(&mut day, "thinking")[OUTPUT], 60);
    assert_eq!(typed(&mut day, "reply_text")[OUTPUT], 40);
}

#[test]
fn a_line_written_again_is_compared_in_the_order_of_its_own_time() {
    let charge = |at, output, thinking| Charge {
        types: [0, 0, 0, 10],
        output,
        thinking,
        done: false,
        at: Some(at),
    };
    // What waits after a first line at time 5 and then `next`.
    let after = |next: Charge| {
        let mut w = Window::default();
        w.reply_starts(Some(1), None);
        let usage = Usage {
            input: Some(10),
            output: Some(100),
            thinking: Some(60),
        };
        w.measured_with_charge(usage, Some(charge(5, 100, 60)));
        w.recharged(next);
        w.charge.as_ref().map(|c| (c.at, c.output, c.thinking))
    };
    let unchanged = Some((Some(5), 100, 60));
    // Lower at the same time or before it changes nothing.
    assert_eq!(after(charge(5, 100, 0)), unchanged);
    assert_eq!(after(charge(4, 40, 0)), unchanged);
    // Higher at the same time or later replaces it.
    assert_eq!(after(charge(5, 120, 60)), Some((Some(5), 120, 60)));
    assert_eq!(after(charge(6, 120, 80)), Some((Some(6), 120, 80)));
    // A fall at a later time, a higher line before it, and two lines of
    // one time that disagree each cancel the charge.
    assert_eq!(after(charge(6, 100, 0)), None);
    assert_eq!(after(charge(4, 120, 60)), None);
    assert_eq!(after(charge(5, 120, 0)), None);
    // Without a time only the written order is left.
    let mut untimed = charge(5, 100, 0);
    untimed.at = None;
    assert_eq!(after(untimed), None);
}

#[test]
fn each_request_says_where_its_types_cut_the_start() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], None);
    w.entered(Key::part("a"), 50);
    for at in [2, 3] {
        w.reply_starts(Some(at), None);
        charged(&mut w, [100, 0, 50, 0], None);
    }
    // The prompt shrinks below the start: only what it holds is counted.
    w.reply_starts(Some(4), None);
    charged(&mut w, [40, 0, 0, 20], None);
    w.close();
    let mut starts = w.drain().remove(0).starts;
    starts.sort();
    let cut = |cuts, requests| (1, None, cuts, requests);
    assert_eq!(
        starts,
        [
            cut([60, 40, 40, 40], 1),
            cut([100, 0, 0, 100], 1),
            cut([100, 100, 100, 100], 2),
        ]
    );
}

/// A window that holds a start of 100 tokens and an item of 50.
fn start_and_item() -> Window {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], None);
    w.entered(Key::part("a"), 50);
    w.reply_starts(Some(2), None);
    charged(&mut w, [100, 0, 50, 0], None);
    w
}

#[test]
fn a_smaller_request_keeps_the_start_and_what_it_read_from_the_cache() {
    // The third request's types, then what it adds to the start, the item
    // and the tokens no item explains.
    for (types, start, item, rest) in [
        // Nothing cached, as after a change of model.
        ([0, 0, 120, 0], [0, 0, 100, 0], [0; 4], [0, 0, 20, 0]),
        // The cache ends inside the start, then behind it.
        ([30, 0, 90, 0], [30, 0, 70, 0], [0; 4], [0, 0, 20, 0]),
        (
            [110, 0, 0, 10],
            [100, 0, 0, 0],
            [10, 0, 0, 0],
            [0, 0, 0, 10],
        ),
        // Smaller than the start: never more than the request holds.
        ([0, 0, 60, 0], [0, 0, 60, 0], [0; 4], [0; 4]),
    ] {
        let mut w = start_and_item();
        w.reply_starts(Some(3), None);
        charged(&mut w, types, None);
        w.close();
        let mut day = w.drain().remove(0);
        let mut added = |part, before: InputTypes| {
            let after = typed(&mut day, part);
            std::array::from_fn(|kind| after[kind] - before[kind])
        };
        let got: [InputTypes; 3] = [
            added("opening", [100, 0, 100, 0]),
            added("a", [0, 0, 50, 0]),
            added("not_placed", [0; 4]),
        ];
        assert_eq!(got, [start, item, rest], "{types:?}");
    }
}

#[test]
fn a_smaller_request_keeps_only_a_start_at_the_front() {
    // The first request held nothing, so an item is in front.
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0; 4], None);
    w.entered(Key::part("a"), 50);
    for (at, tokens) in [(2, 50), (3, 30)] {
        w.reply_starts(Some(at), None);
        charged(&mut w, [0, 0, tokens, 0], None);
    }
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(typed(&mut day, "a"), [0, 0, 50, 0, 0]);
    assert_eq!(typed(&mut day, "not_placed"), [0, 0, 30, 0, 0]);
}

#[test]
fn a_compaction_starts_the_order_again() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 500, 0], None);
    w.compacted(None, Some(2));
    assert!(json!(w).get("order").is_none());
    // Larger than the old start, which would show if it were carried over.
    w.reply_starts(Some(3), None);
    charged(&mut w, [0, 0, 600, 0], None);
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(typed(&mut day, "opening"), [0, 0, 500, 0, 0]);
    assert_eq!(
        *day.type_cells(3, &Key::part("opening"), &None),
        [0, 0, 600, 0, 0]
    );
    assert_eq!(
        day.types.iter().map(|(_, rows)| rows.len()).sum::<usize>(),
        2
    );
}

#[test]
fn hidden_models_are_cleared_in_cells_and_types_alike() {
    let mut w = Window::default();
    w.reply_starts(Some(1), Some("secret"));
    charged(&mut w, [0, 0, 0, 10], Some(4));
    w.close();
    let mut day = w.drain().remove(0);
    assert_eq!(day.hide_models(|model| model == "secret"), 1);
    assert_eq!(typed(&mut day, "opening"), [0, 0, 0, 10, 0]);
    assert_eq!(typed(&mut day, "reply_text")[OUTPUT], 4);
    assert_eq!(day.hide_models(|model| model == "secret"), 0);
}

#[test]
fn previous_rules_wait_for_a_new_window_and_a_new_day() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], Some(0));
    w.idle();
    let mut day = w.drain().remove(0);
    day.type_rules = 1;
    let mut saved = json!(w);
    saved["type_rules"] = json!(1);
    saved["output_credited"] = json!([0, 0]);
    let mut w: Window = serde_json::from_value(saved).unwrap();
    w.reply_starts(Some(2), None);
    charged(&mut w, [100, 0, 10, 0], Some(1));
    w.compacted(None, Some(3));
    let delta = w.drain().remove(0);
    assert!(delta.types.is_empty() && !delta.counted_by_type());
    day.merge(&delta);
    assert_eq!(day.type_rules, 0);
    w.reply_starts(Some(DAY_MS + 1), None);
    charged(&mut w, [0, 0, 10, 0], Some(0));
    w.close();
    let next = w.drain().remove(0);
    assert!(next.counted_by_type() && !next.types.is_empty());
}

#[test]
fn idle_settlement_preserves_growth_without_recrediting_lengths_calls_or_reads() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], Some(7));
    w.charge.as_mut().unwrap().done = false;
    w.reply_item(Key::part("tool_call_text"), 7);
    w.tool_result(
        [(Key::part("file_tool"), 12)],
        CallStatus::Failed,
        None,
        false,
        0,
    );
    w.idle();
    let mut day = w.drain().remove(0);
    let mut closed = w.clone();
    closed.close();
    w.settle_idle();
    let settled = w.drain();
    assert_eq!(settled, closed.drain());
    day.merge(&settled[0]);
    assert_eq!(typed(&mut day, "tool_call_text"), [0, 0, 0, 0, 7]);

    let saved = json!(w);
    assert!(saved.get("charge").is_none());
    let mut w: Window = serde_json::from_value(saved).unwrap();
    w.settle_idle();
    assert!(w.drain().is_empty());
    w.reply_starts(Some(2), None);
    charged(&mut w, [100, 0, 19, 0], Some(3));
    w.close();
    day.merge(&w.drain().remove(0));
    assert_eq!(day.head, [2, 0, 1, 100, 0, 0, 0, 0, 0]);
    assert_eq!(
        *day.cells(1, &Key::part("opening"), &None),
        [0, 100, 0, 100, 0, 0, 0, 0, 0, 100, 0]
    );
    assert_eq!(
        *day.cells(1, &Key::part("tool_call_text"), &None),
        [0, 7, 7, 0, 0, 0, 0, 0, 0, 7, 0]
    );
    assert_eq!(
        *day.cells(1, &Key::part("file_tool"), &None),
        [1, 12, 12, 0, 1, 0, 0, 0, 0, 12, 0]
    );
    assert_eq!(typed(&mut day, "opening"), [100, 0, 100, 0, 0]);
    assert_eq!(typed(&mut day, "tool_call_text"), [0, 0, 7, 0, 7]);
    assert_eq!(typed(&mut day, "file_tool"), [0, 0, 12, 0, 0]);
    assert_eq!(typed(&mut day, "reply_text"), [0, 0, 0, 0, 3]);
    assert_eq!(day.starts.iter().map(|cut| cut.3).sum::<u64>(), 2);
}

#[test]
fn idle_settlement_keeps_both_keys_of_a_divided_reply() {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], Some(12));
    for part in ["reply_text", "tool_call_text"] {
        w.reply_item(Key::part(part), 6);
    }
    w.idle();
    let mut day = w.drain().remove(0);
    let mut uninterrupted = w.clone();
    let mut closed = w.clone();
    closed.close();
    w.settle_idle();
    let settled = w.drain();
    assert_eq!(settled, closed.drain());
    let mut resumed: Window = serde_json::from_value(json!(w)).unwrap();
    let mut expected = day.clone();
    day.merge(&settled[0]);
    for (window, sums) in [
        (&mut uninterrupted, &mut expected),
        (&mut resumed, &mut day),
    ] {
        window.reply_starts(Some(2), None);
        charged(window, [100, 0, 12, 0], Some(0));
        window.close();
        sums.merge(&window.drain()[0]);
    }
    assert_eq!(day, expected);
    for part in ["reply_text", "tool_call_text"] {
        let cells = day.cells(1, &Key::part(part), &None);
        assert_eq!((cells[TOKENS], cells[LENGTH], cells[EXACT]), (6, 6, 0));
    }
}

#[test]
fn idle_settlement_counts_an_unmeasured_reply_once() {
    let mut w = opened_window();
    w.reply_starts(Some(2), None);
    w.settle_idle();
    w.settle_idle();
    w.reply_starts(Some(3), None);
    charged(&mut w, [100, 0, 0, 0], Some(0));
    w.close();
    assert_eq!(w.drain()[0].head[UNMEASURED], 1);
}

thread_local! {
    static WEIGHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Stands in for a slow count: ten per byte, plus the frame.
fn slow_weight(text: &HeldText) -> Option<u64> {
    WEIGHED.set(WEIGHED.get() + 1);
    let bytes: usize = text.parts.iter().map(|part| part.len()).sum();
    Some(bytes as u64 * 10 + text.frame)
}

/// [behaviour] Holding text back changes no share, and only a step divided
/// between rows is weighed: one row, the opening after a compaction and a
/// step that did not grow are not.
#[test]
fn only_a_divided_step_weighs_its_text_and_no_share_changes() {
    // Items by key, then the input that measures them. `None`: not measured,
    // so its items join the next step.
    let steps: [(&[&str], Option<u64>, usize); 9] = [
        (&["a"], Some(150), 0),
        (&["a", "a"], Some(190), 0),
        (&["a", "b", "a"], Some(277), 3),
        (&["b"], None, 0),
        (&["a"], Some(340), 2),
        (&["a", "b"], Some(340), 0),
        // A compaction comes first here: this input is the whole opening.
        (&["a", "b", "b"], Some(80), 0),
        (&["b"], Some(95), 0),
        (&["a", "b"], Some(133), 2),
    ];
    let run = |held: bool, saves: bool| {
        let mut w = opened_window();
        let mut weighed = Vec::new();
        for (i, (keys, input, _)) in steps.iter().enumerate() {
            WEIGHED.set(0);
            if i == 6 {
                w.compacted(None, Some(2));
            }
            for (n, key) in keys.iter().enumerate() {
                let key = Key::part(key);
                let text = HeldText {
                    parts: vec!["x".repeat(n + i + 1).into()],
                    frame: 5,
                    images: 0,
                };
                let length = 3;
                if held && w.divides_next() {
                    w.entered_weighted(key.clone(), length, length);
                    w.hold_text(&key, length, text, slow_weight);
                } else if held {
                    w.entered_weighted(key, length, length);
                } else {
                    w.entered_weighted(key, length, slow_weight(&text).unwrap());
                }
                if saves {
                    w.settle();
                    w = serde_json::from_value(json!(w)).unwrap();
                }
            }
            w.reply_starts(None, None);
            apply(&mut w, &Event::Measured(*input, Some(0), None));
            weighed.push(WEIGHED.get());
        }
        assert!(w.held.is_empty());
        w.close();
        let mut day = DaySums::default();
        w.drain().iter().for_each(|more| day.merge(more));
        ((day.head, json!(day.wire_rows())), weighed)
    };
    let (full, _) = run(false, false);
    let (skipped, weighed) = run(true, false);
    assert_eq!(skipped, full);
    assert_eq!(weighed, steps.map(|(.., weighed)| weighed));
    assert_eq!(run(true, true).0, full, "a save counts what it holds");
}

/// [behaviour] The next step's text waits while this one is measured late,
/// held text is bounded, and a failed count keeps the length.
#[test]
fn held_text_follows_its_step_is_bounded_and_falls_back_to_length() {
    let text = |bytes: usize| HeldText {
        parts: vec!["x".repeat(bytes).into()],
        frame: 0,
        images: 0,
    };
    let (a, b) = (Key::part("a"), Key::part("b"));
    let mut w = opened_window();
    for key in [&a, &b] {
        w.entered_weighted(key.clone(), 10, 10);
        w.hold_text(key, 10, text(if *key == a { 3 } else { 1 }), slow_weight);
    }
    w.reply_starts(None, None);
    w.entered_weighted(a.clone(), 10, 10);
    w.hold_text(&a, 10, text(1), |_| None);
    apply(&mut w, &Event::Measured(Some(140), Some(0), None));
    let mut day = w.drain().remove(0);
    assert_eq!(day.cells(1, &a, &None)[TOKENS], 30);
    assert_eq!(day.cells(1, &b, &None)[TOKENS], 10);
    assert_eq!(w.held.len(), 1);
    assert!(!format!("{w:?}").contains("\"x\""));
    assert!(!json!(w).to_string().contains("\"x\""));

    w.entered_weighted(b.clone(), 30, 30);
    w.reply_starts(None, None);
    apply(&mut w, &Event::Measured(Some(180), Some(0), None));
    let mut day = w.drain().remove(0);
    assert_eq!(day.cells(1, &a, &None)[TOKENS], 10);
    assert_eq!(day.cells(1, &b, &None)[TOKENS], 30);

    w.entered_weighted(a.clone(), 1, 1);
    let most = HELD_BYTES - 2 * HELD_ITEM - 2 * HELD_PART;
    w.hold_text(&a, 1, text(most), slow_weight);
    assert_eq!(w.held.len(), 1);
    w.entered_weighted(b.clone(), 1, 1);
    w.hold_text(&b, 1, text(1), slow_weight);
    assert!(w.held.is_empty(), "over the bound: weighed on arrival");

    // Entries count too: tiny and empty texts cannot pile up.
    for n in 0..4 * HELD_BYTES / HELD_ITEM {
        w.entered_weighted(a.clone(), 1, 1);
        w.hold_text(&a, 1, text(n % 2), slow_weight);
        assert!(w.held.len() * HELD_ITEM < HELD_BYTES);
        let bytes = w.held.iter().map(|held| held.text.bytes()).sum::<usize>();
        assert_eq!(w.held_bytes, bytes);
    }
    w.settle();
    assert_eq!(w.held_bytes, 0);
}

fn timed_request(w: &mut Window, at: i64, types: InputTypes) {
    w.reply_starts(Some(at), Some("model"));
    let charge = Charge {
        types,
        at: Some(at),
        ..Default::default()
    };
    w.measured_with_charge(
        Usage {
            input: Some(charge.input()),
            ..Default::default()
        },
        Some(charge),
    );
}

#[test]
fn wake_boundary_and_first_request() {
    let mut w = Window::file_start();
    w.arrived(WakeReason::User);
    timed_request(&mut w, DAY_MS, [0, 0, 0, 10]);
    timed_request(&mut w, DAY_MS + 3_600_000, [10, 0, 0, 0]);
    w.settle_idle();
    assert_eq!(w.drain()[0].wake_ups, Some(vec![]));
    w.note_time(Some(DAY_MS + 7_200_000));
    timed_request(&mut w, DAY_MS + 7_200_001, [10, 0, 0, 0]);
    w.close();
    assert_eq!(
        json!(w.drain()[0].wake_ups),
        json!([["unknown", "model", [1, 10, 0, 0, 0]]])
    );
}

#[test]
fn wake_survives_compaction_and_restore() {
    for size in [None, Some(15)] {
        let mut w = Window::file_start();
        timed_request(&mut w, 1, [0, 0, 0, 10]);
        w.arrived(WakeReason::User);
        w.compacted(size, Some(3_600_000));
        w.drain();
        let mut w: Window = serde_json::from_value(json!(w)).unwrap();
        w.arrived(WakeReason::OtherSession);
        timed_request(&mut w, 3_600_002, [4, 3, 2, 1]);
        w.arrived(WakeReason::User);
        let mut w: Window = serde_json::from_value(json!(w)).unwrap();
        w.settle_idle();
        timed_request(&mut w, 7_200_003, [1, 2, 3, 4]);
        w.close();
        assert_eq!(
            json!(w.drain()[0].wake_ups),
            json!([
                ["user", "model", [1, 1, 2, 3, 4]],
                ["several", "model", [1, 4, 3, 2, 1]]
            ])
        );
    }
}

#[test]
fn wake_uses_final_usage_time_and_day_even_when_the_clock_is_capped() {
    let mut w = Window::file_start();
    timed_request(&mut w, DAY_MS - 3_600_000, [1; 4]);
    timed_request(&mut w, DAY_MS - 1, [1; 4]);
    w.recharged(Charge {
        at: Some(DAY_MS + 1),
        types: [2, 3, 4, 5],
        ..Default::default()
    });
    w.limit_day(1);
    timed_request(&mut w, 3 * DAY_MS, [10, 0, 0, 4]);
    timed_request(&mut w, 4 * DAY_MS, [10, 0, 0, 4]);
    w.close();
    let days = w.drain();
    assert_eq!(days.len(), 2);
    assert_eq!(days[0].wake_ups, Some(vec![]));
    assert_eq!(days[1].day, 1);
    assert_eq!(
        json!(days[1].wake_ups),
        json!([["unknown", "model", [3, 22, 3, 4, 13]]])
    );
}

#[test]
fn old_clock_or_ambiguous_reply_withholds_the_day_then_recovers() {
    for missing in ["old", "refused", "cancelled", "undated"] {
        let mut w = Window::file_start();
        timed_request(&mut w, 1, [1; 4]);
        w.settle_idle();
        w.drain();
        if missing == "old" {
            let mut saved = json!(w);
            saved.as_object_mut().unwrap().remove("wake");
            w = serde_json::from_value(saved).unwrap();
        } else if missing == "refused" {
            w.reply_starts(Some(4_000_000), None);
            w.measured(Usage::default());
        } else {
            timed_request(&mut w, 4_000_000, [1; 4]);
            w.recharged(Charge {
                at: (missing == "cancelled").then_some(4_000_001),
                types: if missing == "cancelled" {
                    [0; 4]
                } else {
                    [2; 4]
                },
                ..Default::default()
            });
        }
        timed_request(&mut w, 6_000_000, [2; 4]);
        w.settle_idle();
        let mut day = w.drain().remove(0);
        assert!(day.wake_ups.is_none(), "{missing}");
        timed_request(&mut w, 11_000_000, [3; 4]);
        timed_request(&mut w, DAY_MS, [4; 4]);
        w.close();
        let more = w.drain();
        day.merge(&more[0]);
        assert!(day.wake_ups.is_none());
        assert_eq!(
            json!(more[1].wake_ups),
            json!([["unknown", "model", [1, 4, 4, 4, 4]]])
        );
    }
}
