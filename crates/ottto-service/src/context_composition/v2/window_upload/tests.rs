//! Synthetic accounting events and checkpoint transitions.
use super::super::aggregate::{self, Sink};
use super::super::checkpoint::{Checkpoint, Status, StoredParse};
use super::super::file::Names;
use super::super::reader::{LineEvent, LineReader};
use super::*;
use crate::context_counter::Key;
use std::io::Write;

const DAY: i64 = 86_400_000;

fn hint(name: &str, day: i64) -> Hint {
    Hint {
        destination: name.to_owned(),
        at: day * DAY * 1_000_000,
        labels: true,
        ..Default::default()
    }
}

fn enabled() -> (Index, ParseState) {
    let mut index = Index::new(0);
    index.gate.observe(Some(hint("a", 12)), 1);
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    index.begin_counts(&mut state, Mode::Forward, 0, 30, Some(2), 1, 100);
    (index, state)
}

fn with_sink<T>(f: impl FnOnce(&mut LineSink<'_>) -> T) -> T {
    f(&mut LineSink {
        sink: Sink {
            base: &Default::default(),
            agg: &mut Default::default(),
            contribution: &mut Default::default(),
            window: aggregate::Window::ending(12),
            generation: 1,
        },
        names: Names::Raw,
        stats: &mut Default::default(),
        copied_before: None,
        fallback_day: 12,
    })
}

fn request(s: &mut ParseState, day: i64) {
    with_sink(|out| {
        let w = out.counter(s, false).unwrap();
        w.reply_starts(Some(day * DAY), Some("model"));
        w.measured(Default::default());
    });
}

fn save(state: &mut ParseState, revision: u64, offset: u64) -> ParseState {
    finish(&mut state.counts, revision, false);
    state.counts.last_mut().unwrap().through = offset;
    let bytes = serde_json::to_vec(&StoredParse::from_state(state)).unwrap();
    serde_json::from_slice::<StoredParse>(&bytes)
        .unwrap()
        .into_state()
        .unwrap()
}

fn counted() -> (Index, ParseState) {
    let (index, mut s) = enabled();
    request(&mut s, 10);
    (index, save(&mut s, 1, 30))
}

fn checkpoint(s: &ParseState) -> Checkpoint {
    Checkpoint {
        path: "synthetic".into(),
        dev: 0,
        ino: 0,
        created: 0,
        offset: 30,
        head: Default::default(),
        tail: Default::default(),
        size: 30,
        mtime: (0, 0),
        parser_version: super::super::PARSER_VERSION.into(),
        status: Status::Live,
        parse: StoredParse::from_state(s),
        contribution: Default::default(),
        last_seen: 12,
        cold: None,
    }
}

#[test]
fn generation_unique_after_index_loss_and_same_clock() {
    let (mut index, mut s) = counted();
    let first = s.counts[0].generation;
    index.begin_counts(&mut s, Mode::Full, 0, 0, None, 2, 100);
    assert!(s.counts[1].generation > first);
    assert!(s.counts[1].window.is_none());
    let (_, new) = enabled();
    assert_ne!(first, new.counts[0].generation);
    assert_eq!(first >> 21, 100);
    assert!(generation(&mut 0, 1 << 42).is_none());
}

#[test]
fn day_limit_survives_restore_and_older_hint() {
    let (mut index, mut s) = enabled();
    request(&mut s, 400);
    let s = save(&mut s, 1, 30);
    let mut gate: Gate = serde_json::from_slice(&serde_json::to_vec(&index.gate).unwrap()).unwrap();
    gate.observe(Some(hint("a", 9)), 2);
    assert_eq!(gate.day("a"), 12);
    assert!(!gate.active());
    index.gate = gate;
    assert_eq!(
        s.counts[0].units.keys().copied().collect::<Vec<_>>(),
        vec![13]
    );
}

#[test]
fn future_line_then_dated_requests_across_restore() {
    let (mut index, mut s) = enabled();
    request(&mut s, 90);
    let mut s = save(&mut s, 1, 30);
    index.begin_counts(&mut s, Mode::Forward, 30, 60, None, 2, 101);
    request(&mut s, 12);
    request(&mut s, 500);
    with_sink(|out| out.suspect_request(&mut s, false));
    let s = save(&mut s, 2, 60);
    let units = &s.counts[0].units;
    assert_eq!(units.len(), 1);
    assert_eq!(units[&13].1.head[0], 3);
    assert_eq!(units[&13].1.head[8], 1);
}

fn gap(middle: Option<Hint>, last: Hint) {
    let (mut index, mut s) = counted();
    index.gate.observe(middle, 2);
    index.gate.observe(Some(last), 3);
    index.begin_counts(&mut s, Mode::Forward, 30, 70, None, 2, 101);
    with_sink(|out| {
        out.compacted(&mut s, false, None, None);
        assert!(out.counter(&mut s, false).is_none());
    });
    let mut s = save(&mut s, 2, 70);
    assert_eq!(s.counts[0].units[&10].1.head[0], 1);
    assert!(s.counts[0].window.is_none());
    assert_eq!(s.counts[1].start, 70);
    index.begin_counts(&mut s, Mode::Forward, 70, 90, None, 3, 102);
    with_sink(|out| {
        assert!(out.counter(&mut s, false).is_none());
        out.compacted(&mut s, true, None, None);
        assert!(out.counter(&mut s, false).is_none());
        out.compacted(&mut s, false, None, None);
        assert!(out.counter(&mut s, true).is_none());
    });
    request(&mut s, 12);
    let s = save(&mut s, 3, 90);
    assert_eq!(s.counts[1].units[&12].1.head[0], 1);
}

#[test]
fn off_then_grow_then_on_counts_only_new_bytes() {
    gap(None, hint("a", 12));
}

#[test]
fn account_a_b_a_with_no_read_counts_no_b_period_bytes() {
    gap(Some(hint("b", 12)), hint("a", 12));
}

#[test]
fn labels_off_period_then_on_restarts_at_end() {
    gap(
        Some(Hint {
            labels: false,
            ..hint("a", 12)
        }),
        hint("a", 12),
    );
}

#[test]
fn changed_at_differs_without_an_observed_off_restarts() {
    gap(
        Some(hint("a", 12)),
        Hint {
            changed: Some("2026-12-18T01:00:00Z".into()),
            ..hint("a", 12)
        },
    );
}

#[test]
fn cold_compact_keeps_owed_sums() {
    let (_, mut s) = enabled();
    request(&mut s, 11);
    let mut cp = checkpoint(&s);
    assert!(cp.compact(3));
    assert!(cp.parse.counts[0].window.is_none());
    assert_eq!(cp.parse.counts[0].units[&11].0, 3);
    assert_eq!(cp.parse.counts[0].units[&11].1.head[0], 1);
}

#[test]
fn restart_at_end_keeps_old_generation_units() {
    let (mut index, s) = counted();
    let mut restarted = checkpoint(&s).parse.restart_state();
    index.begin_counts(&mut restarted, Mode::RestartAtEnd, 100, 100, None, 2, 105);
    assert_eq!(restarted.counts[0].generation, s.counts[0].generation);
    assert_eq!(restarted.counts[0].units[&10].1.head[0], 1);
    assert_eq!(restarted.counts[1].start, 100);
    assert!(restarted.counts[1].window.is_none());
}

#[test]
fn unknown_ids_restart_keeps_sums() {
    let (_, s) = counted();
    let mut raw = serde_json::to_value(checkpoint(&s)).unwrap();
    raw["parse"]["open"] = serde_json::json!([[1, "future", "future", null, 5]]);
    let mut cp: Checkpoint = serde_json::from_value(raw).unwrap();
    assert!(!cp.ids_known());
    cp.compact(2);
    let restarted = cp.parse.restart_state();
    assert_eq!(restarted.counts[0].units[&10].1.head[0], 1);
}

#[test]
fn switch_keeps_b_debt() {
    let (mut index, mut s) = counted();
    index.gate.observe(Some(hint("b", 12)), 2);
    index.begin_counts(&mut s, Mode::Forward, 30, 50, None, 2, 101);
    index.begin_counts(&mut s, Mode::Forward, 50, 60, None, 3, 102);
    with_sink(|out| out.compacted(&mut s, false, None, None));
    request(&mut s, 12);
    let mut s = save(&mut s, 3, 60);
    index.gate.observe(Some(hint("a", 12)), 4);
    index.begin_counts(&mut s, Mode::Forward, 60, 90, None, 4, 103);
    assert_eq!(s.counts[1].destination, "b");
    assert_eq!(s.counts[1].units[&12].1.head[0], 1);
    assert_eq!(s.counts[2].destination, "a");
}

#[test]
fn logout_erases_only_its_destination_through_last_commit() {
    let (mut index, mut s) = counted();
    let mut b = s.counts[0].clone();
    b.destination = "b".into();
    let mut later = s.counts[0].clone();
    later.created = 3;
    s.counts.extend([b, later]);
    index.gate.erased.insert("a/scope".into(), 2);
    index.gate.erase("other", &mut s.counts);
    assert_eq!(s.counts.len(), 3);
    index.gate.erase("scope", &mut s.counts);
    assert_eq!(s.counts.len(), 2);
    assert_eq!(s.counts[0].destination, "b");
    assert_eq!(s.counts[1].created, 3);
}

#[test]
fn invalid_unit_held_not_resent_until_build_changes() {
    let mut receipt = Receipt::default();
    receipt.answer(&["invalid"], 1, "one");
    assert!(!receipt.owed(1, "one"));
    assert!(receipt.owed(1, "two"));
    receipt.answer(&["invalid"], 1, "two");
    assert!(!receipt.owed(1, "two"));
}

#[test]
fn split_unit_all_or_nothing() {
    let mut receipt = Receipt {
        revision: 3,
        ..Default::default()
    };
    receipt.answer(&["stored"], 2, "one");
    assert!(receipt.owed(3, "one"));
    receipt.answer(&["duplicate", "unexpected"], 2, "one");
    assert!(receipt.owed(3, "one"));
    receipt.answer(&["duplicate", "stored"], 2, "one");
    assert!(!receipt.owed(3, "one"));
    assert!(receipt.owed(4, "one"));
}

#[test]
fn unsafe_model_id_sent_as_null_and_counted() {
    let (_, mut s) = enabled();
    let w = s.counts[0].window.as_mut().unwrap();
    w.reply_starts(Some(10 * DAY), Some("unsafe\nmodel"));
    w.measured(crate::context_counter::Usage {
        input: Some(50),
        ..Default::default()
    });
    let s = save(&mut s, 1, 30);
    let (projected, n) = Receipt::default().project(&s.counts[0].units[&10].1);
    assert!(n > 0);
    let rows = serde_json::to_value(projected.wire_rows()).unwrap();
    assert!(rows[0][4].is_null());
    assert!(!rows.to_string().contains("unsafe"));
}

#[test]
fn partial_tail_resumes_from_last_newline() {
    let root = crate::test_scratch::private_dir("partial-window");
    let path = root.join("events");
    std::fs::write(&path, b"one\ntw").unwrap();
    let mut r = LineReader::open(File::open(&path).unwrap(), 0, 6).unwrap();
    assert!(r.next_event().unwrap().is_some());
    assert!(r.next_event().unwrap().is_none());
    assert_eq!(r.position(), 4);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"o\n")
        .unwrap();
    let mut r = LineReader::open(File::open(&path).unwrap(), r.position(), 8).unwrap();
    assert!(matches!(
        r.next_event().unwrap(),
        Some(LineEvent::Line(b"two"))
    ));
    assert_eq!(r.position(), 8);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn backlog_read_of_closed_day_is_not_late() {
    let (index, mut s) = counted();
    let mut ack = UploadAck::default();
    let key = format!("a/{}/10", s.counts[0].generation);
    ack.windows.insert(
        key,
        Receipt {
            revision: 1,
            answered: true,
            ..Default::default()
        },
    );
    index.gate.clear(&mut s.counts, &ack, false);
    assert_eq!(s.counts[0].units.len(), 1);
    index.gate.clear(&mut s.counts, &ack, true);
    assert!(s.counts[0].units.is_empty());
    assert_eq!(s.counts[0].floor, 11);
}

#[test]
fn clock_back_between_passes_keeps_unsent_units() {
    let (mut index, mut s) = counted();
    index.begin_counts(&mut s, Mode::RestartAtEnd, 40, 40, None, 2, 2);
    index.gate.clear(&mut s.counts, &UploadAck::default(), true);
    assert_eq!(s.counts[0].units[&10].1.head[0], 1);
    assert!(s.counts[1].generation > s.counts[0].generation);
}

#[test]
fn withheld_tools_merge_after_masking() {
    let (_, mut state) = enabled();
    state.counts[0].withheld = true;
    with_sink(|out| assert!(!out.counter_labels(&state)));
    let mut sums = DaySums::default();
    for name in ["alpha", "beta"] {
        let mut cells = [0; 11];
        cells[0] = 1;
        sums.windows.push((
            123,
            vec![(
                Key("addon".into(), Some(name.into()), None, None),
                None,
                cells,
            )],
        ));
        sums.tools.push((name.into(), 20, 1));
    }
    let masked = Receipt {
        withheld: true,
        ..Default::default()
    }
    .project(&sums)
    .0;
    assert_eq!(masked.tools, vec![("other".into(), 40, 2)]);
    assert_eq!(masked.wire_rows().len(), 1);
    assert_eq!(masked.windows[0].1[0].2[0], 2);
}

mod readers;
