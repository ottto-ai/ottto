//! Which counted lines give names: when counting began, the first day with
//! names, and what an earlier read already hid.
use super::super::super::upload::ALL_DAYS;
use super::*;
use crate::context_composition::v2::{claude, codex};

const HOUR: i64 = 3_600_000_000_000;
const NOON: i64 = 10 * DAY * 1_000_000 + 12 * HOUR;
const SOURCES: [Source; 2] = [Source::Claude, Source::Codex];

/// The day so many days after 1970 began.
pub(super) fn day(n: i32) -> aggregate::Day {
    aggregate::day_of(OffsetDateTime::UNIX_EPOCH.date()) + n
}

fn from(first: aggregate::Day) -> Hint {
    Hint {
        names_first_day: Some(first),
        ..hint("a", 12)
    }
}

fn off() -> Hint {
    Hint {
        labels_on_since: None,
        ..hint("a", 12)
    }
}

/// Counting begins at noon and this file is read from its start.
fn began(first: FirstRead) -> (Index, ParseState) {
    began_with(hint("a", 12), first)
}

fn began_with(settings: Hint, first: FirstRead) -> (Index, ParseState) {
    let mut index = Index::new(0);
    index.gate.era = Some(1);
    index.gate.observe(settings, NOON);
    let state = open(&mut index, first);
    (index, state)
}

pub(super) fn open(index: &mut Index, first: FirstRead) -> ParseState {
    let state = open_first(index, Some(first));
    assert_eq!(state.counts[0].start, 0);
    state
}

fn open_first(index: &mut Index, first: Option<FirstRead>) -> ParseState {
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    index
        .begin_counts(&mut state, Mode::Forward, 0, 30, first, 1, 100)
        .unwrap();
    state
}

fn resume(index: &mut Index, state: &mut ParseState, revision: u64) {
    let offset = state.counts.last().unwrap().through;
    let now = 100 + revision;
    index
        .begin_counts(
            state,
            Mode::Forward,
            offset,
            offset + 30,
            None,
            revision,
            now,
        )
        .unwrap();
}

fn tokens(input: usize) -> serde_json::Value {
    json!({"input_tokens":input,"cached_input_tokens":0,"cache_write_input_tokens":0,
        "output_tokens":0,"reasoning_output_tokens":0,"total_tokens":input})
}

/// Each call has the time of its line, its result and the next request.
fn read(source: Source, state: &mut ParseState, calls: &[(&str, Option<i64>)]) {
    with_sink(|out| {
        let turn = r#"{"type":"event_msg","payload":{"type":"task_started","turn_id":"1"}}"#;
        if source == Source::Codex {
            codex::handle_line(out, state, turn.as_bytes());
        }
        for (n, (name, at)) in calls.iter().enumerate() {
            let input = 100 * (n + 1);
            let lines = match source {
                Source::Claude => vec![
                    json!({"type":"assistant","message":{"id":name,"usage":{"input_tokens":input},
                        "content":[{"type":"tool_use","id":name,"name":name,"input":{}}]}}),
                    json!({"type":"user","message":{"content":[
                        {"type":"tool_result","tool_use_id":name,"content":"done"}]}}),
                    json!({"type":"assistant","message":{"id":format!("{name}-next"),
                        "usage":{"input_tokens":input + 50},"content":[]}}),
                ],
                Source::Codex => vec![
                    json!({"type":"response_item","payload":{"type":"function_call","name":name,
                        "call_id":name,"arguments":"{}"}}),
                    json!({"type":"response_item","payload":{"type":"function_call_output",
                        "call_id":name,"output":"done"}}),
                    // The record keeps this id: it must not read as the tool's name.
                    json!({"type":"token_usage_record","ordinal":n + 1,"payload":{
                        "thread_id":"session","turn_id":"1","response_id":name.to_uppercase(),
                        "usage":tokens(input),
                        "thread_token_usage":tokens(50 * (n + 1) * (n + 2))}}),
                ],
            };
            for mut line in lines {
                if let Some(at) = at {
                    line["timestamp"] = json!(instant(*at).format(&Rfc3339).unwrap());
                }
                let line = line.to_string();
                match source {
                    Source::Claude => claude::handle_line(out, state, line.as_bytes()),
                    Source::Codex => codex::handle_line(out, state, line.as_bytes()),
                }
            }
        }
    });
}

fn counts(state: &ParseState) -> String {
    serde_json::to_string(&state.counts).unwrap()
}

/// The record as the app saved it before it had this field.
fn released(record: &mut Record) {
    let mut saved = serde_json::to_value(&*record).unwrap();
    saved
        .as_object_mut()
        .unwrap()
        .remove("names_first")
        .unwrap();
    *record = serde_json::from_str(&saved.to_string()).unwrap();
}

fn with_tool(record: &mut Record) {
    let sums = &mut record.units.get_mut(&10).unwrap().1;
    sums.tools.push(("private_tool".into(), 7, 1));
}

/// [privacy] With names for every day, each dated line gives its name. With a
/// first day, only lines from after counting began do.
#[test]
fn the_first_day_decides_whether_lines_from_before_counting_began_give_names() {
    let unknown = Hint {
        names_first_day: None,
        ..hint("a", 12)
    };
    let cases = [
        (hint("a", 12), [true, true], NOON - 1),
        (from(day(1)), [false, true], NOON),
        (unknown, [false, false], i64::MAX),
        (off(), [false, false], i64::MAX),
    ];
    for (n, (settings, [early, late], oldest)) in cases.into_iter().enumerate() {
        // A file that was there, and one put back later with older lines.
        for (source, put_back) in SOURCES.into_iter().flat_map(|s| [(s, false), (s, true)]) {
            let first = if put_back {
                Born(NOON + HOUR)
            } else {
                FirstRead::Imported
            };
            let (_, mut state) = began_with(settings.clone(), first);
            read(
                source,
                &mut state,
                &[
                    ("early_tool", Some(NOON - 1)),
                    ("undated_tool", None),
                    ("first_tool", Some(NOON)),
                    ("late_tool", Some(NOON + HOUR)),
                ],
            );
            assert_eq!(state.counts[0].names_first, i128::from(oldest));
            let saved = counts(&save(&mut state, 1, 30));
            assert_eq!(
                ["early_tool", "undated_tool", "first_tool", "late_tool"]
                    .map(|name| saved.contains(name)),
                [early, false, late, late],
                "{source:?} case {n}"
            );
        }
    }
}

#[test]
fn lines_written_while_labels_were_off_give_names_once_they_are_on() {
    for source in SOURCES {
        let mut index = Index::new(0);
        index.gate.era = Some(1);
        index.gate.observe(off(), NOON);
        let mut before = open(&mut index, FirstRead::Imported);
        read(source, &mut before, &[("read_tool", Some(NOON - HOUR))]);
        let mut before = save(&mut before, 1, 30);
        let on = Hint {
            labels_on_since: Some((NOON + 2 * HOUR).into()),
            ..hint("a", 12)
        };
        index.gate.observe(on, NOON + 2 * HOUR);
        let mut state = open(&mut index, Born(NOON));
        read(source, &mut state, &[("off_tool", Some(NOON + HOUR))]);
        assert!(counts(&save(&mut state, 1, 30)).contains("off_tool"));
        // What was read until then stays without names.
        resume(&mut index, &mut before, 2);
        assert!(!counts(&save(&mut before, 2, 60)).contains("read_tool"));
    }
}

#[test]
fn names_begin_again_when_counting_begins_again() {
    for source in SOURCES {
        for cleared in [true, false] {
            let (mut index, _) = began(FirstRead::Imported);
            let back = NOON + 2 * HOUR;
            let (hint, late) = if cleared {
                index.gate.credential_change();
                index.gate.credential_change();
                (from(day(1)), back)
            } else {
                // The saved setting was not cleared: the first day decides.
                (from(day(11)), 11 * DAY * 1_000_000)
            };
            index.gate.observe(hint, back);
            let mut state = open(&mut index, Born(back));
            read(
                source,
                &mut state,
                &[
                    ("between_tool", Some(NOON + HOUR)),
                    ("late_tool", Some(late)),
                ],
            );
            let saved = counts(&save(&mut state, 1, 30));
            assert!(!saved.contains("between_tool"), "cleared {cleared}");
            assert!(saved.contains("late_tool"), "cleared {cleared}");
        }
    }
}

#[test]
fn a_line_dated_ahead_never_gives_a_name() {
    let ahead = OffsetDateTime::now_utc() + time::Duration::days(1);
    let ahead = ahead.unix_timestamp_nanos() as i64;
    for source in SOURCES {
        let (mut index, mut state) = began(FirstRead::Imported);
        read(source, &mut state, &[("ahead_tool", Some(ahead))]);
        // Nothing saved could give the name once that date has passed.
        assert!(state.open_calls.values().all(|call| !call.labels));
        assert_eq!(state.counts[0].names_first, i128::from(i64::MAX));
        let mut state = save(&mut state, 1, 30);
        assert!(!counts(&state).contains("ahead_tool"));
        resume(&mut index, &mut state, 2);
        read(source, &mut state, &[("late_tool", Some(NOON + HOUR))]);
        let saved = counts(&save(&mut state, 2, 60));
        assert!(!saved.contains("ahead_tool") && saved.contains("late_tool"));
    }
}

/// The first day moves later than a name's own line, also when a newer line
/// was read since. Without a saved time the name can be of any day.
#[test]
fn a_later_first_day_hides_a_record_with_an_older_name() {
    for source in SOURCES {
        for (without_time, first, kept) in [
            (false, ALL_DAYS, true),
            (false, day(10), true),
            (false, day(11), false),
            (true, ALL_DAYS, true),
            (true, day(10), false),
        ] {
            let (mut index, mut state) = began(FirstRead::Imported);
            read(source, &mut state, &[("old_tool", Some(NOON))]);
            let mut state = save(&mut state, 1, 30);
            if without_time {
                released(&mut state.counts[0]);
            }
            resume(&mut index, &mut state, 2);
            read(source, &mut state, &[("new_tool", Some(NOON + 24 * HOUR))]);
            let mut state = save(&mut state, 2, 60);
            assert!(counts(&state).contains("old_tool") && counts(&state).contains("new_tool"));
            index.gate.observe(from(first), NOON + 25 * HOUR);
            resume(&mut index, &mut state, 3);
            let saved = counts(&state);
            assert_eq!(saved.contains("old_tool"), kept, "{without_time} {first}");
            assert_eq!(saved.contains("new_tool"), kept, "{without_time} {first}");
            assert_eq!(state.counts[0].withheld, !kept);
        }
    }
}

/// The new count begins at the end of what the file holds then. The setting and
/// the first day decide its names, not what the count before it hid.
#[test]
fn a_file_counted_anew_goes_by_the_present_setting_and_first_day() {
    let later = Hint {
        destination: "b".into(),
        ..from(day(11))
    };
    let next_day = 11 * DAY * 1_000_000;
    for (now, names) in [
        (hint("a", 12), [true, true]),
        (off(), [false, false]),
        (later, [false, true]),
    ] {
        let (mut index, mut state) = began(FirstRead::Imported);
        request(&mut state, 10);
        let mut state = save(&mut state, 1, 30);
        with_tool(&mut state.counts[0]);
        state.counts[0].withheld = true;
        index.gate.observe(now, NOON + HOUR);
        index
            .begin_counts(&mut state, Mode::Full, 0, 60, None, 2, 102)
            .unwrap();
        assert_eq!((state.counts.len(), state.counts[1].start), (2, 60));
        resume(&mut index, &mut state, 3);
        with_sink(|out| out.compacted(&mut state, false, None, None));
        read(
            Source::Claude,
            &mut state,
            &[
                ("first_tool", Some(NOON + 2 * HOUR)),
                ("next_tool", Some(next_day)),
            ],
        );
        let state = save(&mut state, 3, 90);
        let saved = serde_json::to_string(&state.counts[1]).unwrap();
        assert!(!state.counts[1].units.is_empty() && !saved.contains("private_tool"));
        assert_eq!(
            ["first_tool", "next_tool"].map(|n| saved.contains(n)),
            names
        );
    }
}

#[test]
fn a_new_record_starts_with_names_but_without_older_permission() {
    let (mut index, mut state) = began(FirstRead::Imported);
    request(&mut state, 10);
    with_sink(|out| {
        let line = json!({"type":"assistant","timestamp":"1970-01-11T13:00:00Z","message":{
            "id":"1","usage":{"input_tokens":9},
            "content":[{"type":"tool_use","id":"1","name":"open_tool","input":{}}]}});
        claude::handle_line(out, &mut state, line.to_string().as_bytes());
    });
    assert!(state.open_calls.values().all(|call| call.labels));
    let mut state = save(&mut state, 1, 30);
    index.gate.credential_change();
    index.gate.observe(hint("a", 12), NOON + 2 * HOUR);
    resume(&mut index, &mut state, 2);
    assert_eq!(state.counts.len(), 2);
    assert_eq!(state.counts[1].start, 60);
    assert!(!state.counts[1].withheld);
    assert_eq!(state.open_calls.len(), 1);
    assert!(state.open_calls.values().all(|call| !call.labels));
}

#[test]
fn an_answer_without_a_first_day_hides_only_what_goes_out() {
    let mut e = Example::new(with_tool);
    e.relay.live.as_mut().unwrap().names_first_day = None;
    e.relay.status = 500;
    e.pass(true);
    let mut state = open(&mut e.index, FirstRead::Imported);
    read(Source::Claude, &mut state, &[("new_tool", Some(NOON))]);
    assert!(!counts(&save(&mut state, 1, 30)).contains("new_tool"));
    let record = marker::saved_record(&e);
    assert!(!record.withheld && json!(record).to_string().contains("private_tool"));
    e.relay.live = Some(hint("a", 12));
    e.relay.status = 200;
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 2);
    for (body, name, hidden) in [(0, "other", true), (1, "private_tool", false)] {
        let unit = &e.relay.bodies[body]["units"][0];
        assert_eq!(unit["tools"], json!([[name, 7, 1]]));
        assert_eq!(unit["names_withheld"], hidden);
    }
}

/// [privacy] A first day hides a saved name from before counting began, also
/// one that is not older than that day, and also while the clock is unreadable.
#[test]
fn a_first_day_hides_a_saved_name_from_before_counting_began() {
    for (source, unreadable) in SOURCES.into_iter().flat_map(|s| [(s, false), (s, true)]) {
        let (mut index, mut state) = began(FirstRead::Imported);
        read(source, &mut state, &[("early_tool", Some(NOON - HOUR))]);
        let mut state = save(&mut state, 1, 30);
        assert!(counts(&state).contains("early_tool"));
        index.gate.observe(from(day(8)), NOON + HOUR);
        index.gate.clock_unreadable = unreadable;
        assert!(state.counts[0].apply_labels(&index.gate));
        assert!(state.counts[0].withheld);
        assert!(!counts(&save(&mut state, 2, 30)).contains("early_tool"));
    }
}

#[test]
fn names_go_only_with_labels_on_in_the_answer_of_the_same_pass() {
    let mut e = Example::new(with_tool);
    e.relay.live = None;
    e.pass(false);
    let stats = e.run(false);
    assert!(e.relay.bodies.is_empty());
    assert_eq!(stats.windows["session_waited_no_answer"], 1);
    e.relay.live = Some(off());
    e.pass(false);
    assert_eq!(e.relay.bodies.len(), 1);
    let unit = &e.relay.bodies[0]["units"][0];
    assert_eq!(unit["names_withheld"], true);
    assert_eq!(unit["tools"], json!([["other", 7, 1]]));
}

#[test]
fn a_later_first_day_sends_no_accepted_day_again() {
    let mut e = Example::new(|record| {
        with_tool(record);
        released(record);
    });
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 1);
    let sent = e.relay.bodies[0].to_string();
    assert!(sent.contains("private_tool") && !sent.contains("names_first"));
    e.relay.live = Some(from(day(11)));
    e.pass(true);
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 1);
    // The day moved all the same: the saved session is hidden.
    assert!(marker::saved_record(&e).withheld);
}

#[test]
fn the_first_day_with_names_is_the_later_of_the_two() {
    let mut e = Example::new(|_| {});
    for (start, server, first) in [
        (None, day(11), Some(day(11))),
        (Some(day(11)), ALL_DAYS, Some(day(11))),
        (Some(day(11)), day(12), Some(day(12))),
        (Some(day(12)), day(11), Some(day(12))),
    ] {
        e.start = start;
        e.relay.live = Some(from(server));
        e.pass(true);
        assert_eq!(e.index.gate.current.names_first_day, first);
        // A pass without an answer goes on with it.
        e.relay.live = None;
        e.pass(false);
        assert_eq!(e.index.gate.current.names_first_day, first);
    }
}

#[test]
fn a_tool_listed_without_and_then_with_its_name_is_loaded_once() {
    let (_, mut state) = began_with(from(day(1)), FirstRead::Imported);
    for at in [NOON - HOUR, NOON + HOUR] {
        let listed = json!({"type":"api-request-shape","timestamp":instant(at).format(&Rfc3339).unwrap(),
            "shape":{"tools":[{"name":"private_tool"}]}});
        with_sink(|out| claude::handle_line(out, &mut state, listed.to_string().as_bytes()));
        request(&mut state, 10);
    }
    let state = save(&mut state, 1, 30);
    let tools = &state.counts[0].units[&10].1.tools;
    assert_eq!(tools.len(), 1);
    assert_eq!((&*tools[0].0, tools[0].2), ("other", 1));
}

/// A window can hold rows counted without names and later ones with them.
/// The day's totals by type are those of a window named throughout.
#[test]
fn a_days_totals_are_the_same_with_names_from_part_way() {
    // The same lines both times, each later than the one before it.
    let day = |source, names_from: i64| {
        let (_, mut state) = began(FirstRead::Imported);
        state.counts[0].names_since = Some(names_from.into());
        read(
            source,
            &mut state,
            &[
                ("early_tool", Some(NOON)),
                ("private_tool", Some(NOON + HOUR)),
                ("late_tool", Some(NOON + 2 * HOUR)),
            ],
        );
        finish(&mut state.counts, 1, true);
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
    for source in SOURCES {
        let (named, mixed) = (day(source, NOON), day(source, NOON + HOUR));
        assert!(!named.types.is_empty(), "{source:?} charges no types");
        assert!(json!(named).to_string().contains("early_tool"));
        assert!(!json!(mixed).to_string().contains("early_tool"));
        assert!(json!(mixed).to_string().contains("late_tool"));
        assert_eq!(named.head, mixed.head);
        assert_eq!(by_type(&named), by_type(&mixed));
    }
}

/// Where counting starts in a file of 30 bytes that is read for the first time.
pub(super) fn start_in(gate: &Gate, first: Option<FirstRead>) -> u64 {
    let mut index = Index::new(0);
    index.gate = gate.clone();
    open_first(&mut index, first).counts[0].start
}

/// Counting for "a" begins with the clock `ahead` of noon. After `change`,
/// the clock reads noon and counting for "b" begins at `begins`. With a first
/// day, no older line gives "b" a name.
fn counts_from(ahead: i64, begins: i64, change: impl Fn(&Path, Source)) {
    for source in SOURCES {
        let support = ScratchDir::new("count-start");
        let dir = state_dir(&support);
        fs::create_dir_all(&dir).unwrap();
        install(&dir, source, 0, true).unwrap();
        write_json(&dir.join(CLOCK_FILE), &ClockMark { nanos: NOON }).unwrap();
        let at_noon = |destination: &str| Hint {
            at: NOON,
            destination: destination.into(),
            ..from(day(1))
        };
        let gate = refresh_at(&dir, source, NOON + ahead, at_noon("a"));
        assert_eq!(gate.since_nanos, NOON + ahead);
        change(&dir, source);
        let gate = refresh_at(&dir, source, NOON, at_noon("b"));
        assert_eq!(gate.since_nanos, begins, "{source:?}");
        let names = gate.names_since();
        assert!(names.is_none_or(|since| since == i128::from(begins)));
        assert_eq!(start_in(&gate, Some(Born(begins - 1))), 30);
        assert_eq!(start_in(&gate, Some(Born(begins))), 0);
        assert_eq!(start_in(&gate, Some(FirstRead::Imported)), 30);
        // The same destination keeps its beginning.
        let gate = refresh_at(&dir, source, NOON + 48 * HOUR, at_noon("b"));
        assert_eq!(gate.since_nanos, begins);
    }
}

#[test]
fn a_new_destination_counts_from_the_highest_saved_clock() {
    let change = |dir: &Path, _| change_account(dir);
    counts_from(HOUR / 12, NOON + HOUR / 12, change);
    counts_from(HOUR, NOON + HOUR, change);
    // At most a day after the server's time, also without a readable mark.
    counts_from(48 * HOUR, NOON + 24 * HOUR, change);
    counts_from(HOUR, NOON + 24 * HOUR, |dir, _| {
        change_account(dir);
        let mark = dir.join(CLOCK_FILE);
        fs::remove_file(&mark).unwrap();
        std::os::unix::fs::symlink(CLOCK_FILE, &mark).unwrap();
    });
}

#[test]
fn a_new_record_counts_from_the_highest_saved_clock() {
    counts_from(HOUR, NOON + HOUR, |dir, source| {
        fs::remove_file(install_path(dir, source.label())).unwrap();
    });
    // A record that cannot be read is made anew.
    counts_from(HOUR, NOON + HOUR, |dir, source| {
        fs::write(install_path(dir, source.label()), "{").unwrap();
        change_account(dir);
    });
}

#[test]
fn a_file_born_after_the_clock_is_counted_from_its_end() {
    let (index, _) = began(Born(NOON));
    let at = |nanos: i64| std::time::UNIX_EPOCH + Duration::from_nanos(nanos as u64);
    let now = NOON + HOUR;
    for (birth, start) in [(NOON, 0), (now, 0), (now + 1_000, 30), (NOON - 1_000, 30)] {
        assert_eq!(start_in(&index.gate, born(at(birth), at(now))), start);
    }
}
