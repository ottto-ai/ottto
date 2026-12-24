//! Which counted lines carry names: the last confirmed setting and the
//! account's first day here. The line's date only matters for the second.
use super::*;
use crate::context_composition::v2::claude;

const LATE: &str = "1970-01-11T12:00:00Z";

fn call(id: &str, name: &str, at: Option<&str>, input: u64) -> Value {
    let mut line = json!({"type":"assistant","message":{"id":id,"usage":{"input_tokens":input},
        "content":[{"type":"tool_use","id":id,"name":name,"input":{}}]}});
    if let Some(at) = at {
        line["timestamp"] = json!(at);
    }
    line
}

fn result(id: &str) -> Value {
    json!({"type":"user","timestamp":LATE,"message":{"content":[
        {"type":"tool_result","tool_use_id":id,"content":"done"}]}})
}

fn read(state: &mut ParseState, lines: &[Value]) {
    with_sink(|out| {
        for line in lines {
            claude::handle_line(out, state, line.to_string().as_bytes());
        }
    });
}

fn counts(state: &ParseState) -> String {
    serde_json::to_string(&state.counts).unwrap()
}

/// Import a file after a pass began, and say which of its lines are named:
/// one from the day counting began, one without a time, and a later one.
fn import(e: &mut Example) -> (ParseState, [bool; 3]) {
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    let first = Some(FirstRead::Imported);
    e.index
        .begin_counts(&mut state, Mode::Forward, 0, 30, first, 1, 100)
        .unwrap();
    assert_eq!(state.counts[0].start, 0);
    let early = Some("1970-01-01T12:00:00Z");
    read(
        &mut state,
        &[
            call("1", "early_tool", early, 100),
            call("2", "undated_tool", None, 200),
            call("3", "late_tool", Some(LATE), 300),
            // A call is counted at the next request.
            call("4", "Read", Some(LATE), 400),
        ],
    );
    let state = save(&mut state, 1, 30);
    let saved = counts(&state);
    let named = ["early_tool", "undated_tool", "late_tool"].map(|name| saved.contains(name));
    (state, named)
}

#[test]
fn imported_days_keep_names_when_labels_are_on() {
    let mut e = Example::new(|_| {});
    // Labels were turned on after every line of the file.
    let on = i128::from(12 * DAY * 1_000_000);
    e.relay.live.as_mut().unwrap().labels_on_since = Some(on);
    e.pass(true);
    let (state, named) = import(&mut e);
    assert_eq!(named, [true; 3]);
    rewrite_scope(&mut e, SCOPE, &state);
    e.relay.bodies.clear();
    e.run(false);
    let sent = json!(e.relay.bodies).to_string();
    for name in ["early_tool", "undated_tool", "late_tool"] {
        assert!(sent.contains(name), "{name}");
    }
}

#[test]
fn days_before_the_accounts_start_go_without_names() {
    let mut e = Example::new(|_| {});
    e.start = Some(aggregate::day_of(instant(10 * DAY * 1_000_000).date()));
    e.pass(true);
    assert_eq!(import(&mut e).1, [false, false, true]);
}

#[test]
fn an_unknown_first_day_gives_types_only() {
    let mut e = Example::new(|_| {});
    // Only days after the one counting began on are surely this account's.
    e.relay.start_known = false;
    e.pass(true);
    assert_eq!(import(&mut e).1, [false, false, true]);
    e.relay.start_known = true;
    e.pass(true);
    assert_eq!(import(&mut e).1, [true; 3]);
}

/// The saved sign-in answer says which day is the first, or that none is.
#[test]
fn the_first_day_is_known_only_from_a_saved_answer() {
    use crate::{backfill, context_composition::v2::harvest};
    let dir = ScratchDir::new("first-day");
    let known = || {
        let state = backfill::load_backfill_state(&dir);
        let start = harvest::saved_start(&state, Some("b"));
        (start.is_some(), harvest::start_known(&state, start))
    };
    let answer = |policy, at| {
        backfill::apply_claim_backfill_policy(&dir, Some(policy), at, "b").unwrap();
    };
    assert_eq!(known(), (false, false));
    // Damaged: a day that is never reached. Once that is cleared, unknown.
    fs::write(backfill::backfill_state_path(&dir), "damaged").unwrap();
    assert_eq!(known(), (true, true));
    backfill::clear_prior_history_unverified(&dir).unwrap();
    assert_eq!(known(), (false, false));
    // The history was brought along: there is no first day.
    answer("full", None);
    assert_eq!(known(), (false, true));
    answer("from", Some("2026-07-06T10:00:00Z"));
    assert_eq!(known(), (true, true));
    // Signing in again keeps the day.
    answer("full", None);
    assert_eq!(known(), (true, true));
}

#[test]
fn a_pass_without_a_settings_answer_keeps_names_and_sends_nothing() {
    let mut e = Example::new(|_| {});
    let live = e.relay.live.take();
    e.pass(false);
    let (state, named) = import(&mut e);
    assert_eq!(named, [true; 3]);
    rewrite_scope(&mut e, SCOPE, &state);
    e.run(false);
    assert!(e.relay.bodies.is_empty());
    // The next answer says that labels went off meanwhile.
    e.relay.live = live.map(|hint| Hint {
        labels_on_since: None,
        ..hint
    });
    e.run(false);
    let sent = json!(e.relay.bodies).to_string();
    assert!(sent.contains("\"other\""));
    for name in ["early_tool", "undated_tool", "late_tool"] {
        assert!(!sent.contains(name), "{name}");
    }
}

#[test]
fn names_come_back_in_an_open_file_after_off_and_on() {
    let (mut index, mut state) = enabled();
    read(
        &mut state,
        &[call("1", "before_tool", Some(LATE), 100), result("1")],
    );
    let mut state = save(&mut state, 1, 30);
    assert!(counts(&state).contains("before_tool"));
    let off = Hint {
        labels_on_since: None,
        ..hint("a", 12)
    };
    index.gate.observe(off, 2);
    index
        .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    read(&mut state, &[call("2", "off_tool", Some(LATE), 200)]);
    let mut state = save(&mut state, 2, 60);
    index.gate.observe(hint("a", 12), 3);
    index
        .begin_counts(&mut state, Mode::Forward, 60, 90, None, 3, 102)
        .unwrap();
    // A result read while on does not name a call read while off.
    read(
        &mut state,
        &[result("2"), call("3", "after_tool", Some(LATE), 300)],
    );
    let state = save(&mut state, 3, 90);
    let saved = counts(&state);
    assert!(saved.contains("after_tool"));
    assert!(!saved.contains("before_tool") && !saved.contains("off_tool"));
}

#[test]
fn a_tool_listed_while_off_and_again_while_on_is_loaded_once() {
    let listed = json!({"type":"api-request-shape","timestamp":LATE,
        "shape":{"tools":[{"name":"private_tool"}]}});
    let (mut index, mut state) = enabled();
    let off = Hint {
        labels_on_since: None,
        ..hint("a", 12)
    };
    index.gate.observe(off, 2);
    state.counts[0].apply_labels(&index.gate);
    read(&mut state, std::slice::from_ref(&listed));
    request(&mut state, 10);
    let mut state = save(&mut state, 1, 30);
    index.gate.observe(hint("a", 12), 3);
    index
        .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    read(&mut state, &[listed]);
    request(&mut state, 10);
    let state = save(&mut state, 2, 60);
    let tools = &state.counts[0].units[&10].1.tools;
    assert_eq!(tools.len(), 1);
    assert_eq!((&*tools[0].0, tools[0].2), ("other", 1));
}

/// A window can hold rows counted without names and later ones with them.
/// The day's totals by type are those of a window named throughout.
#[test]
fn a_days_totals_by_type_are_the_same_with_names_from_part_way() {
    let day = |named_first: bool| {
        let (mut index, mut state) = enabled();
        if !named_first {
            state.counts[0].names_from = None;
        }
        read(
            &mut state,
            &[
                call("1", "private_tool", Some(LATE), 100),
                result("1"),
                call("2", "private_tool", Some(LATE), 220),
            ],
        );
        let mut state = save(&mut state, 1, 30);
        index
            .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
            .unwrap();
        read(
            &mut state,
            &[
                result("2"),
                call("3", "private_tool", Some(LATE), 370),
                result("3"),
                call("4", "private_tool", Some(LATE), 550),
            ],
        );
        finish(&mut state.counts, 2, true);
        state.counts.remove(0).units.pop_first().unwrap().1 .1
    };
    let by_type = |sums: &DaySums| {
        let mut totals = BTreeMap::<String, [u64; 16]>::new();
        let mut add = |key: &Key, from: usize, cells: &[u64]| {
            let total = totals.entry(key.0.to_string()).or_default();
            for (sum, cell) in total[from..].iter_mut().zip(cells) {
                *sum += cell;
            }
        };
        for (key, _, cells) in sums.windows.iter().flat_map(|(_, rows)| rows) {
            let mut cells = *cells;
            // The number of a name's first request: no total.
            cells[8] = 0;
            add(key, 0, &cells);
        }
        for (key, _, cells) in sums.types.iter().flat_map(|(_, rows)| rows) {
            add(key, 11, cells);
        }
        totals
    };
    let (named, mixed) = (day(true), day(false));
    let tools = |sums: &DaySums, name: &str| {
        let mut rows = sums.windows.iter().flat_map(|(_, rows)| rows);
        rows.any(|(key, ..)| key.1.as_deref() == Some(name))
    };
    assert!(tools(&named, "private_tool") && !tools(&named, "other"));
    assert!(tools(&mixed, "private_tool") && tools(&mixed, "other"));
    assert_eq!(named.head, mixed.head);
    assert_eq!(by_type(&named), by_type(&mixed));
}
