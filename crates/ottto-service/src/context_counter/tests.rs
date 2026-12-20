use super::*;
use serde_json::{json, Value};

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
    Entered(Key, u64),
    ReplyItem(Key, u64),
    ToolResult(Vec<(Key, u64)>, Status, Option<u64>, bool, u64),
    Compacted(Option<u64>, Option<i64>),
    Close,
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
        Event::Entered(key, length) => w.entered(key.clone(), *length),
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
}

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
        if mode == Mode::IdleAndSavedEachEvent {
            w.idle();
        }
        if matches!(mode, Mode::SavedEachEvent | Mode::IdleAndSavedEachEvent) {
            w = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
            // The reader supplies the limit on each read. It isn't saved in the window.
            if let Some(day) = limit {
                w.limit_day(day);
            }
        }
        if mode == Mode::DrainedEachEvent {
            take_into(&mut w, &mut days);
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
    let mut seen = 0;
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
        for mode in [
            Mode::Straight,
            Mode::SavedEachEvent,
            Mode::DrainedEachEvent,
            Mode::IdleAndSavedEachEvent,
        ] {
            assert_eq!(
                units(&replay(&case.events, mode)),
                case.expect["units"],
                "{}",
                path.display()
            );
        }
        seen += 1;
    }
    assert!(seen >= 12);
}

/// Paths in `source` (comments skipped) that start outside std, serde and
/// the module itself: imports, re-exports and fully written paths.
fn outside_paths(source: &str) -> Vec<String> {
    const ROOTS: [&str; 12] = [
        "std", "serde", "u8", "u16", "u32", "u64", "u128", "usize", "i32", "i64", "str", "bool",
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
            if !path.starts_with("std::") && !path.starts_with("serde::") {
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

#[test]
fn a_far_future_time_lands_on_the_limit_day() {
    let mut w = Window::default();
    w.limit_day(20_001);
    w.limit_day(20_000);
    w.reply_starts(Some(i64::MAX), Some("model-a"));
    w.close();
    assert_eq!(w.drain()[0].day, 20_001);
}
