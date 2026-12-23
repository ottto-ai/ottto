//! Synthetic accounting events and checkpoint transitions.
use super::super::aggregate::{self, Sink};
use super::super::checkpoint::{Checkpoint, Status, StoredParse};
use super::super::file::Names;
use super::super::reader::{LineEvent, LineReader};
use super::FirstRead::Born;
use super::*;
use crate::context_counter::Key;
use serde_json::Value;
use std::io::Write;

const DAY: i64 = 86_400_000;

impl From<Hint> for FetchedHint {
    fn from(hint: Hint) -> Self {
        Self {
            server_time: Some(hint.at),
            settings: Some(hint),
        }
    }
}

fn hint(name: &str, day: i64) -> Hint {
    Hint {
        destination: name.to_owned(),
        at: day * DAY * 1_000_000,
        labels_on_since: Some(0),
        ..Default::default()
    }
}

impl Gate {
    fn observe(&mut self, h: Hint, now: i64) {
        self.update(h.into(), ClockSample::Known(now), now);
    }
}

/// An answer older than one already seen for the account is marked: the
/// daily upload then treats the labels switch time as unknown.
#[test]
fn an_older_answer_is_marked_stale() {
    let mut gate = Gate::default();
    gate.observe(hint("a", 12), 1);
    assert!(!gate.stale_hint);
    gate.observe(hint("a", 11), 2);
    assert!(gate.stale_hint);
}

/// An answer that names no account is still compared with the times seen, and
/// gives the server's day.
#[test]
fn an_answer_without_an_account_is_compared_too() {
    let nanos = |day: i64| day * DAY * 1_000_000;
    let epoch =
        crate::context_composition::v2::aggregate::day_of(OffsetDateTime::UNIX_EPOCH.date());
    let mut gate = Gate::default();
    gate.observe(hint("a", 12), 1);
    gate.answered(None);
    assert_eq!((gate.stale_hint, gate.names_through), (false, None));
    gate.answered(Some(nanos(12)));
    assert_eq!(
        (gate.stale_hint, gate.names_through),
        (false, Some(12 + epoch))
    );
    gate.answered(Some(nanos(12) - 1));
    assert_eq!(
        (gate.stale_hint, gate.names_through),
        (true, Some(11 + epoch))
    );
}

pub(in crate::context_composition::v2) fn enabled() -> (Index, ParseState) {
    let mut index = Index::new(0);
    index.gate.era = Some(1);
    index.gate.observe(hint("a", 12), 1);
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    index
        .begin_counts(&mut state, Mode::Forward, 0, 30, Some(Born(2)), 1, 100)
        .unwrap();
    (index, state)
}

fn with_sink<T>(f: impl FnOnce(&mut LineSink<'_>) -> T) -> T {
    f(&mut LineSink {
        names_all_days: true,
        names_through: None,
        replay: Default::default(),
        replay_seed: None,
        history_cutoff: None,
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
    index
        .begin_counts(&mut s, Mode::Full, 0, 0, None, 2, 100)
        .unwrap();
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
    gate.observe(hint("a", 9), 2);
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
    index
        .begin_counts(&mut s, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    request(&mut s, 12);
    request(&mut s, 500);
    with_sink(|out| out.counter(&mut s, false).unwrap().suspect_request());
    let s = save(&mut s, 2, 60);
    let units = &s.counts[0].units;
    assert_eq!(units.len(), 1);
    assert_eq!(units[&13].1.head[0], 3);
    assert_eq!(units[&13].1.head[8], 1);
}

fn gap(middle: Option<Hint>, last: Hint) {
    let (mut index, mut s) = counted();
    index.gate.observe(middle.unwrap_or_default(), 2);
    index.gate.observe(last, 3);
    index
        .begin_counts(&mut s, Mode::Forward, 30, 70, None, 2, 101)
        .unwrap();
    with_sink(|out| {
        out.compacted(&mut s, false, None, None);
        assert!(out.counter(&mut s, false).is_none());
    });
    let mut s = save(&mut s, 2, 70);
    assert_eq!(s.counts[0].units[&10].1.head[0], 1);
    assert!(s.counts[0].window.is_none());
    assert_eq!(s.counts[1].start, 70);
    index
        .begin_counts(&mut s, Mode::Forward, 70, 90, None, 3, 102)
        .unwrap();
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

fn response(changed: &str, labels: Value) -> Hint {
    let decoded = crate::snapshot_client::decode_activity_hint(json!({
        "source":"claude_code", "server_time":"1970-01-13T00:00:00Z",
        "record_count_15m":0, "record_count_24h":0,
        "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
        "recommended_scan_after":"1970-01-13T00:05:00Z",
        "context_footprint_harvest_enabled":true,
        "session_titles_enabled":true, "workspace_labels_enabled":true,
        "context_composition_session_days_contract":"context_composition_session_days:v2",
        "window_counts_changed_at":changed, "window_labels_on_since":labels,
    }))
    .unwrap();
    FetchedHint::from_response(decoded, || Ok(Some("a".into())))
        .unwrap()
        .settings
        .unwrap()
}

#[test]
fn unseen_receiver_restart_preserves_names_and_generation() {
    let stamp = json!("1970-01-01T00:00:00Z");
    let before = response("1970-01-01T00:00:00Z", stamp.clone());
    let after = response("1970-01-12T00:00:00Z", stamp);
    assert_eq!(before, after);
    let mut e = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("visible_tool".into(), 5, 1));
    });
    e.relay.live = Some(before);
    e.relay.status = 500;
    e.pass(true);
    e.relay.live = Some(after);
    e.relay.status = 200;
    e.pass(true);
    assert_eq!(e.index.gate.epoch, 1);
    assert_eq!(e.relay.bodies.len(), 2);
    marker::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
    assert_eq!(
        e.relay.bodies[1]["units"][0]["tools"],
        json!([["visible_tool", 5, 1]])
    );
}

#[test]
fn deferred_first_read_masks_only_lines_before_labels_or_without_time() {
    // The server boundary is one nanosecond later than local confirmation.
    deferred_read(
        "1970-01-11T00:00:01.000000001Z",
        10 * DAY * 1_000_000 + 1_000_000_000,
    );
}

#[test]
fn five_minute_fast_clock_masks_off_period_but_keeps_names_after_confirmation() {
    // The server switches on at 23:55:01. The Mac already wrote before_tool
    // at 00:00:01, one nanosecond before seeing that change at 00:00:01.000000001.
    deferred_read(
        "1970-01-10T23:55:01.000000001Z",
        10 * DAY * 1_000_000 + 1_000_000_001,
    );
}

fn deferred_read(server_since: &str, confirmed: i64) {
    let mut index = Index::new(0);
    index.gate.era = Some(1);
    let born = 10 * DAY * 1_000_000;
    index.gate.observe(
        Hint {
            labels_on_since: None,
            ..hint("a", 9)
        },
        born - 1,
    );
    let live = response(server_since, json!(server_since));
    // The file was born between observations. Even the first read was
    // deferred until after the server had re-enabled labels.
    let server_time = OffsetDateTime::parse(server_since, &Rfc3339)
        .unwrap()
        .unix_timestamp_nanos();
    index.gate.observe(
        Hint {
            at: server_time.try_into().unwrap(),
            ..live.clone()
        },
        confirmed,
    );
    index.gate.observe(live.clone(), 12 * DAY * 1_000_000);
    assert_eq!(index.gate.labels_confirmed_at, Some(confirmed));
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    index
        .begin_counts(&mut state, Mode::Forward, 0, 30, Some(Born(born)), 1, 100)
        .unwrap();
    with_sink(|out| {
        // Each subsequent request must grow to credit the preceding call.
        for (name, at, input) in [
            ("before_tool", Some("1970-01-11T00:00:01Z"), 100),
            ("boundary_tool", Some("1970-01-11T00:00:01.000000001Z"), 200),
            ("undated_tool", None, 300),
            ("after_tool", Some("1970-01-11T00:00:02Z"), 400),
        ] {
            let mut line = json!({"type":"assistant","message":{"id":name,
                "usage":{"input_tokens":input}, "content":[{"type":"tool_use","id":name,"name":name,"input":{}}]}});
            if name == "before_tool" {
                line["message"]["content"].as_array_mut().unwrap().push(json!({
                    "type":"tool_use","id":"shell","name":"Bash","input":{"command":"git status --short"}
                }));
            }
            if let Some(at) = at {
                line["timestamp"] = json!(at);
            }
            super::super::claude::handle_line(out, &mut state, line.to_string().as_bytes());
        }
    });
    finish(&mut state.counts, 1, true);
    let mut e = Example::new(|r| *r = state.counts.remove(0));
    write_json(
        &install_path(&e.dir, SOURCE.label()),
        &InstallRecord {
            gate: index.gate,
            ..Default::default()
        },
    )
    .unwrap();
    e.relay.live = Some(live);
    e.pass(true);
    let unit = &e.relay.bodies[0]["units"][0];
    assert_eq!(unit["start_offset"], 0);
    assert_eq!(unit["requests"], 4);
    assert_eq!(unit["names_withheld"], false);
    let rows = unit["rows"].as_array().unwrap();
    assert!(rows
        .iter()
        .any(|row| row[1] == "Bash" && row[2] == "git status"));
    for name in ["other", "boundary_tool", "after_tool"] {
        assert!(rows.iter().any(|row| row[1] == name), "{unit}");
    }
    for name in ["before_tool", "undated_tool"] {
        assert!(!unit.to_string().contains(name));
    }
}

fn instant(nanos: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(nanos.into()).unwrap()
}

fn saved_mark(dir: &Path) -> i64 {
    read_json::<ClockMark>(&dir.join(CLOCK_FILE))
        .unwrap()
        .unwrap()
        .nanos
}

fn clock_state(nanos: i64) -> ScratchDir {
    let dir = ScratchDir::new("window-clock");
    write_json(&dir.join(CLOCK_FILE), &ClockMark { nanos }).unwrap();
    install(&dir, SOURCE, 0, true).unwrap();
    dir
}

fn refresh_at(dir: &Path, source: Source, now: i64, fetched: impl Into<FetchedHint>) -> Gate {
    refresh_with_stats(dir, source, now, fetched, &mut SourceStats::default())
}

fn refresh_with_stats(
    dir: &Path,
    source: Source,
    now: i64,
    fetched: impl Into<FetchedHint>,
    stats: &mut SourceStats,
) -> Gate {
    Gate::refresh(
        (dir, &PassClock::default()),
        || instant(now),
        source,
        fetched.into(),
        None,
        None,
        stats,
    )
    .unwrap()
}

#[test]
fn interrupted_worker_keeps_high_across_slots_and_products() {
    use super::super::harvest::begin_run;
    let start = server_nanos("1970-01-11T07:58:00Z").unwrap();
    let fast = server_nanos("1970-01-11T08:05:00Z").unwrap();
    let corrected = server_nanos("1970-01-11T08:02:00Z").unwrap();
    for (next, run_record) in [
        (SOURCE, "reserved"),
        (Source::Codex, "missing"),
        (Source::Codex, "corrupt"),
    ] {
        let dir = clock_state(start - 1);
        install(&dir, Source::Codex, 0, true).unwrap();
        let legacy = install_path(&dir, next.label());
        let mut old = read_json::<Value>(&legacy).unwrap().unwrap();
        old["gate"]["wall_clock"] = json!(fast + 1);
        write_json(&legacy, &old).unwrap();
        let run_path = dir.join("run.json");
        assert!(begin_run(&dir, instant(start), &PassClock::default())
            .unwrap()
            .is_some());
        assert_eq!(saved_mark(&dir), start);
        let off = Hint {
            labels_on_since: None,
            at: start,
            ..hint("a", 10)
        };
        refresh_at(&dir, SOURCE, start, off.clone());
        let reserved = fs::read(&run_path).unwrap();
        let install_path = install_path(&dir, SOURCE.label());
        let before = fs::read(&install_path).unwrap();
        refresh_at(&dir, SOURCE, fast, off);
        assert_eq!(saved_mark(&dir), fast);
        assert_eq!(fs::read(&install_path).unwrap(), before);
        assert_eq!(fs::read(&run_path).unwrap(), reserved);
        // No end save. Only the next product visits its install record.
        match run_record {
            "missing" => fs::remove_file(&run_path).unwrap(),
            "corrupt" => fs::write(&run_path, b"{").unwrap(),
            _ => {}
        }
        assert!(begin_run(&dir, instant(corrected), &PassClock::default())
            .unwrap()
            .is_some());
        let on = Hint {
            at: corrected,
            labels_on_since: Some(i128::from(corrected - 60_000_000_000)),
            ..hint("a", 10)
        };
        let gate = refresh_at(&dir, next, corrected, on);
        let saved = read_json::<Value>(&legacy).unwrap().unwrap();
        assert!(saved["gate"].get("wall_clock").is_none());
        assert_eq!(gate.labels_confirmed_at, Some(fast));
        assert_deferred_names(
            gate,
            corrected,
            "1970-01-11T08:04:00Z",
            "1970-01-11T08:05:30Z",
            "1970-01-11T08:06:00Z",
        );
    }
}

#[test]
fn first_install_uses_local_time_even_far_ahead_or_behind() {
    let now = server_nanos("1970-01-11T12:00:00Z").unwrap();
    let six_hours = 6 * 60 * 60 * 1_000_000_000_i64;
    for skew in [-six_hours, -3_000_000_000, 0, six_hours] {
        let dir = ScratchDir::new("first-clock");
        install(&dir, SOURCE, 0, false).unwrap();
        if skew == 0 {
            install(&dir, Source::Codex, 0, false).unwrap();
        }
        let on = Hint {
            at: now - skew,
            ..hint("a", 10)
        };
        let mut stats = SourceStats::default();
        let gate = refresh_with_stats(&dir, SOURCE, now, on, &mut stats);
        assert_eq!(stats.windows["clock_first_install"], 1);
        assert!(!stats.windows.contains_key("clock_recovered"));
        assert_eq!(saved_mark(&dir), now);
        assert_eq!(gate.labels_confirmed_at, Some(now));
        assert_eq!(gate.since_nanos, now);
        assert_deferred_names(
            gate,
            now + 1,
            "1970-01-11T11:59:59Z",
            "1970-01-11T12:00:01Z",
            "1970-01-11T12:00:02Z",
        );
    }
}

#[test]
fn first_install_keeps_fast_sample_even_after_pass_without_server_time() {
    use super::super::harvest::begin_run;
    let start = server_nanos("1970-01-11T07:58:00Z").unwrap();
    let corrected = server_nanos("1970-01-11T08:02:00Z").unwrap();
    let born = server_nanos("1970-01-11T08:04:00Z").unwrap();
    let fast = server_nanos("1970-01-11T08:30:00.000000001Z").unwrap();
    for next_pass in [false, true] {
        let dir = ScratchDir::new("first-correction");
        // Ordinary composition already ran. Discovery can read the new file from zero.
        let scan = instant(start).unix_timestamp() - 60;
        install(&dir, SOURCE, scan, false).unwrap();
        let mut index = Index::new(scan);
        index.last_scan_started = Some(scan);
        write_json(&index_path(&dir, SOURCE), &index).unwrap();

        let mut clock = PassClock::default();
        let record = begin_run(&dir, instant(start), &clock).unwrap().unwrap();
        assert_eq!(saved_mark(&dir), start);
        clock.sample_clock(&dir, instant(fast));
        assert_eq!(saved_mark(&dir), fast);
        let mut stats = SourceStats::default();
        if next_pass {
            let gate = Gate::refresh(
                (&dir, &clock),
                || instant(fast),
                SOURCE,
                FetchedHint::default(),
                None,
                None,
                &mut stats,
            )
            .unwrap();
            assert_eq!(gate.labels_confirmed_at, None);
            write_json(&dir.join("run.json"), &record).unwrap();
            clock = PassClock::default();
            assert!(begin_run(&dir, instant(corrected), &clock)
                .unwrap()
                .is_some());
        }
        clock.sample_clock(&dir, instant(corrected));
        let on = Hint {
            at: corrected,
            ..hint("a", 10)
        };
        let gate = Gate::refresh(
            (&dir, &clock),
            || instant(corrected),
            SOURCE,
            on.into(),
            None,
            None,
            &mut stats,
        )
        .unwrap();
        assert!(!stats.windows.contains_key("clock_recovered"));
        assert_eq!(saved_mark(&dir), fast);
        assert_eq!(gate.labels_confirmed_at, Some(fast));
        assert!(born > gate.since_nanos);
        // The file and its 08:30 line predate confirmation on the fast clock.
        assert_deferred_names(
            gate,
            born,
            "1970-01-11T08:30:00Z",
            "1970-01-11T08:30:01Z",
            "1970-01-11T08:30:02Z",
        );
    }
}

#[test]
fn leftover_without_mark_waits_for_server_then_recovers() {
    let on = hint("a", 10);
    let dir = ScratchDir::new("first-recovery");
    install(&dir, SOURCE, 0, true).unwrap();
    let temp = dir.join("wall-clock.json.123.4.tmp");
    fs::write(&temp, b"{").unwrap();
    PassClock::default().sample_clock(&dir, instant(on.at));
    assert!(!dir.join(CLOCK_FILE).exists());
    assert!(temp.exists());
    let mut stats = SourceStats::default();
    let gate = refresh_with_stats(&dir, SOURCE, on.at, on.clone(), &mut stats);
    assert_eq!(stats.windows["clock_recovered"], 1);
    assert!(!stats.windows.contains_key("clock_first_install"));
    assert_eq!(saved_mark(&dir), clock_limit(on.at));
    assert_eq!(gate.labels_confirmed_at, Some(clock_limit(on.at)));
    assert!(!temp.exists());
}

#[test]
fn lost_mark_recovers_after_other_product_confirmed_even_after_logout() {
    let on = hint("b", 12);
    for logged_out in [false, true] {
        let mut e = Example::new(|_| {});
        assert!(e.pass(true));
        let saved = read_json::<InstallRecord>(&install_path(&e.dir, SOURCE.label()))
            .unwrap()
            .unwrap();
        assert!(saved.gate.confirmed);
        if logged_out {
            logout(&e.dir);
        }
        install(&e.dir, Source::Codex, 0, true).unwrap();
        fs::remove_file(e.dir.join(CLOCK_FILE)).unwrap();
        let mut stats = SourceStats::default();
        refresh_with_stats(&e.dir, Source::Codex, on.at, on.clone(), &mut stats);
        assert_eq!(stats.windows["clock_recovered"], 1);
        assert_eq!(saved_mark(&e.dir), clock_limit(on.at));
    }
}

#[test]
fn missing_install_recovers_from_counting_index_without_any_scopes() {
    let on = hint("b", 12);
    for next in [Source::Codex, SOURCE] {
        let dir = clock_state(on.at);
        let mut gate = refresh_at(&dir, SOURCE, on.at, hint("a", 12));
        let mut index = Index::new(0);
        gate.restore_check(&mut index);
        assert!(index.window_check_era.is_some());
        write_json(&index_path(&dir, SOURCE), &index).unwrap();
        fs::remove_file(install_path(&dir, SOURCE.label())).unwrap();
        fs::remove_file(dir.join(CLOCK_FILE)).unwrap();
        PassClock::default().sample_clock(&dir, instant(on.at));
        assert!(!dir.join(CLOCK_FILE).exists());
        install(&dir, next, 0, false).unwrap();
        let mut stats = SourceStats::default();
        let gate = refresh_with_stats(&dir, next, on.at, on.clone(), &mut stats);
        assert_eq!(stats.windows["clock_recovered"], 1);
        assert!(!stats.windows.contains_key("clock_first_install"));
        assert_eq!(saved_mark(&dir), clock_limit(on.at));
        assert_eq!(gate.labels_confirmed_at, Some(clock_limit(on.at)));
    }
}

#[test]
fn missing_install_and_index_recover_when_peer_checkpoints_survive() {
    let mut e = Example::new(|_| {});
    assert!(e.pass(true));
    assert!(!index_path(&e.dir, SOURCE).exists());
    fs::remove_file(install_path(&e.dir, SOURCE.label())).unwrap();
    fs::remove_file(e.dir.join(CLOCK_FILE)).unwrap();
    install(&e.dir, Source::Codex, 0, false).unwrap();
    let on = hint("b", 12);
    let mut stats = SourceStats::default();
    refresh_with_stats(&e.dir, Source::Codex, on.at, on.clone(), &mut stats);
    assert_eq!(stats.windows["clock_recovered"], 1);
    assert_eq!(saved_mark(&e.dir), clock_limit(on.at));
}

#[test]
fn missing_or_corrupt_mark_waits_for_server_and_masks_off_period() {
    let now = server_nanos("1970-01-11T08:02:00Z").unwrap();
    let tomorrow = now + CLOCK_LEAD_LIMIT_NS;
    for corrupt in [false, true] {
        let dir = clock_state(now);
        let path = dir.join(CLOCK_FILE);
        if corrupt {
            fs::write(&path, br#"{"nanos":123"#).unwrap();
        } else {
            let mut off = hint("a", 10);
            off.labels_on_since = None;
            refresh_at(&dir, SOURCE, now, off);
            fs::remove_file(&path).unwrap();
        }
        PassClock::default().sample_clock(&dir, instant(now - 1));
        let on = Hint {
            at: now,
            ..hint("a", 10)
        };
        let mut stats = SourceStats::default();
        let gate = refresh_with_stats(&dir, SOURCE, now, on, &mut stats);
        assert_eq!(stats.windows["clock_recovered"], 1);
        assert_eq!(saved_mark(&dir), tomorrow);
        assert_eq!(gate.labels_confirmed_at, Some(tomorrow));
        assert_deferred_names(
            gate,
            now,
            "1970-01-11T08:04:00Z",
            "1970-01-12T08:02:01Z",
            "1970-01-12T08:02:02Z",
        );
    }
}

#[test]
fn interrupted_clock_write_waits_for_recovery_and_preserves_a_higher_mark() {
    use super::super::checkpoint::SYNCED_DIRS;
    let now = server_nanos("1970-01-11T08:02:00Z").unwrap();
    let tomorrow = now + CLOCK_LEAD_LIMIT_NS;
    for previous in [now, tomorrow + 1] {
        let dir = clock_state(previous);
        let temp = dir.join("wall-clock.json.123.4.tmp");
        let unrelated = dir.join("wall-clock.json.backup.tmp");
        fs::write(&temp, b"{").unwrap();
        fs::write(&unrelated, b"keep").unwrap();
        PassClock::default().sample_clock(&dir, instant(now + 1));
        assert!(temp.exists());
        assert_eq!(saved_mark(&dir), previous);

        let mut stats = SourceStats::default();
        SYNCED_DIRS.with(|dirs| dirs.borrow_mut().clear());
        let gate = Gate::refresh(
            (&dir, &PassClock::default()),
            || instant(now),
            SOURCE,
            Hint {
                at: now,
                ..hint("a", 10)
            }
            .into(),
            None,
            None,
            &mut stats,
        )
        .unwrap();
        assert_eq!(stats.windows["clock_recovered"], 1);
        assert_eq!(saved_mark(&dir), previous.max(tomorrow));
        assert_eq!(gate.labels_confirmed_at, Some(tomorrow));
        assert!(!temp.exists());
        assert!(unrelated.exists());
        // One directory sync for cleanup, one for the gate, one per mark rise.
        let syncs = 2 + usize::from(previous < tomorrow);
        assert_eq!(
            SYNCED_DIRS.with(|dirs| dirs.take()),
            vec![dir.to_path_buf(); syncs]
        );
        assert_deferred_names(
            gate,
            now,
            "1970-01-11T08:04:00Z",
            "1970-01-12T08:02:01Z",
            "1970-01-12T08:02:02Z",
        );
    }
}

#[test]
fn unreadable_clock_defers_confirmation_and_masks_lines_until_readable() {
    let on = hint("a", 10);
    let now = on.at;
    let dir = clock_state(now);
    let path = dir.join(CLOCK_FILE);
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(CLOCK_FILE, &path).unwrap();
    let gate = refresh_at(&dir, SOURCE, now, on.clone());
    assert_eq!(gate.labels_confirmed_at, None);
    assert_eq!(fs::read_link(&path).unwrap(), Path::new(CLOCK_FILE));

    fs::remove_file(&path).unwrap();
    write_json(&path, &ClockMark { nanos: now + 1 }).unwrap();
    let gate = refresh_at(&dir, SOURCE, now, on.clone());
    assert_eq!(gate.labels_confirmed_at, Some(now + 1));

    // Exercise an error during the read itself with a confirmed gate.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let mut index = Index::new(0);
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    for readable in [false, true] {
        if readable {
            fs::remove_dir(&path).unwrap();
            write_json(&path, &ClockMark { nanos: now + 3 }).unwrap();
        }
        index.gate = refresh_at(&dir, SOURCE, now, on.clone());
        assert_eq!(index.gate.labels_confirmed_at, Some(now + 1));
        index
            .begin_counts(&mut state, Mode::Forward, 0, 30, Some(Born(now)), 1, 100)
            .unwrap();
        with_sink(|out| {
            assert!(out.counter(&mut state, false).is_some());
            assert_eq!(out.counter_labels(&state, Some(instant(now + 2))), readable);
        });
    }
}

#[test]
fn dangling_mark_and_failed_leftover_removal_defer_confirmation() {
    let on = hint("a", 10);
    let dir = clock_state(on.at);
    let path = dir.join(CLOCK_FILE);
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("missing", &path).unwrap();
    let gate = refresh_at(&dir, SOURCE, on.at, on.clone());
    assert!(gate.clock_unreadable);
    assert_eq!(gate.labels_confirmed_at, None);
    assert_eq!(fs::read_link(&path).unwrap(), Path::new("missing"));

    fs::remove_file(&path).unwrap();
    let leftover = dir.join("wall-clock.json.1.2.tmp");
    fs::create_dir(&leftover).unwrap();
    let gate = refresh_at(&dir, SOURCE, on.at, on);
    assert!(gate.clock_unreadable);
    assert_eq!(gate.labels_confirmed_at, None);
    assert!(leftover.is_dir());
}

#[test]
fn failed_clock_write_masks_both_products_even_after_a_successful_sample() {
    let on = hint("a", 10);
    let now = on.at;
    let dir = clock_state(now);
    install(&dir, Source::Codex, 0, true).unwrap();
    let confirmed = refresh_at(&dir, SOURCE, now, on.clone());
    assert_eq!(confirmed.labels_confirmed_at, Some(now));

    let mut clock = PassClock {
        write_path: Some(dir.join(CLOCK_FILE).join("blocked")),
        ..Default::default()
    };
    clock.sample_clock(&dir, instant(now + 1));
    assert!(clock.unreadable.get());
    assert_eq!(saved_mark(&dir), now);
    clock.write_path = None;

    for source in [SOURCE, Source::Codex] {
        let mut index = Index::new(0);
        index.gate = Gate::refresh(
            (&dir, &clock),
            || instant(now + 2),
            source,
            on.clone().into(),
            None,
            None,
            &mut SourceStats::default(),
        )
        .unwrap();
        assert_eq!(saved_mark(&dir), now + 2);
        assert_eq!(
            index.gate.labels_confirmed_at,
            (source == SOURCE).then_some(now)
        );
        let mut state = ParseState {
            session: "session".into(),
            ..Default::default()
        };
        let first = Some(Born(now + 2));
        index
            .begin_counts(&mut state, Mode::Forward, 0, 30, first, 1, 100)
            .unwrap();
        with_sink(|out| {
            assert!(out.counter(&mut state, false).is_some());
            assert!(!out.counter_labels(&state, Some(instant(now + 3))));
        });
    }
    let next = refresh_at(&dir, Source::Codex, now + 4, on);
    assert_eq!(next.labels_confirmed_at, Some(now + 4));
}

#[test]
fn unreadable_clock_masks_a_frozen_readable_retry() {
    let mut e = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1));
    });
    e.relay.status = 500;
    e.pass(true);
    let first = &e.relay.bodies[0]["units"][0];
    assert_eq!(first["tools"], json!([["private_tool", 7, 1]]));
    let revision = first["revision"].as_u64().unwrap();

    let path = e.dir.join(CLOCK_FILE);
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(CLOCK_FILE, &path).unwrap();
    e.relay.status = 200;
    let stats = e.execute(false, Some(true)).0;
    assert_eq!(stats.windows["clock_unreadable"], 2);
    assert!(!stats.windows.contains_key("clock_recovered"));
    assert_eq!(fs::read_link(&path).unwrap(), Path::new(CLOCK_FILE));
    assert_eq!(e.relay.bodies.len(), 2);
    let retry = &e.relay.bodies[1];
    assert!(!retry.to_string().contains("private_tool"));
    let unit = &retry["units"][0];
    assert_eq!(unit["tools"], json!([["other", 7, 1]]));
    assert_eq!(unit["names_withheld"], true);
    assert!(unit["revision"].as_u64().unwrap() > revision);
}

#[test]
fn stale_hint_cannot_lower_the_other_products_confirmation() {
    let now = server_nanos("1970-01-11T08:02:00Z").unwrap();
    let minute = 60_000_000_000;
    let fast = now + CLOCK_LEAD_LIMIT_NS - minute;
    let dir = clock_state(now);
    install(&dir, Source::Codex, 0, true).unwrap();
    let off = Hint {
        at: now,
        labels_on_since: None,
        ..hint("a", 10)
    };
    refresh_at(&dir, SOURCE, fast, off);
    assert_eq!(saved_mark(&dir), fast);
    let stale = Hint {
        at: now - 5 * minute,
        ..hint("a", 10)
    };
    let rejected = refresh_at(&dir, SOURCE, now, stale);
    assert_eq!(rejected.labels_confirmed_at, None);
    assert_eq!(saved_mark(&dir), fast);

    let on = Hint {
        at: now,
        ..hint("a", 10)
    };
    let gate = refresh_at(&dir, Source::Codex, now, on);
    assert_eq!(gate.labels_confirmed_at, Some(fast));
    assert_eq!(saved_mark(&dir), fast);
    assert_deferred_names(
        gate,
        now,
        "1970-01-12T08:00:00Z",
        "1970-01-12T08:01:30Z",
        "1970-01-12T08:02:00Z",
    );
}

#[test]
fn backward_correction_before_confirmation_masks_deferred_name() {
    let noon = server_nanos("1970-01-11T12:00:00Z").unwrap();
    let minute = 60 * 1_000_000_000;
    let dir = clock_state(noon - 1);
    let off = Hint {
        labels_on_since: None,
        at: noon,
        ..hint("a", 10)
    };
    refresh_at(&dir, SOURCE, noon - 1, off.clone());
    // The fast clock is sampled one nanosecond after the 12:05 line.
    let fast = noon + 5 * minute + 1;
    refresh_at(&dir, SOURCE, fast, off);
    let on = Hint {
        labels_on_since: Some(i128::from(noon + minute)),
        at: noon + 2 * minute,
        ..hint("a", 10)
    };
    let gate = refresh_at(&dir, SOURCE, on.at, on.clone());
    assert_eq!(gate.labels_confirmed_at, Some(fast));
    assert_eq!(saved_mark(&dir), fast);
    let read = noon + 6 * minute;
    let gate = refresh_at(&dir, SOURCE, read, Hint { at: read, ..on });
    assert_eq!(gate.labels_confirmed_at, Some(fast));
    assert_deferred_names(
        gate,
        noon,
        "1970-01-11T12:05:00Z",
        "1970-01-11T12:05:30Z",
        "1970-01-11T12:06:00Z",
    );
}

fn assert_deferred_names(gate: Gate, born: i64, before: &str, after: &str, last: &str) {
    let mut index = Index::new(0);
    index.gate = gate;
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    index
        .begin_counts(&mut state, Mode::Forward, 0, 30, Some(Born(born)), 1, 100)
        .unwrap();
    with_sink(|out| {
        for (name, at, input) in [
            ("before_tool", before, 100),
            ("after_tool", after, 200),
            ("last_tool", last, 300),
        ] {
            let line = json!({"type":"assistant","timestamp":at,"message":{"id":name,
                "usage":{"input_tokens":input}, "content":[{"type":"tool_use","id":name,"name":name,"input":{}}]}});
            super::super::claude::handle_line(out, &mut state, line.to_string().as_bytes());
        }
    });
    finish(&mut state.counts, 1, true);
    let counts = serde_json::to_string(&state.counts).unwrap();
    assert!(!counts.contains("before_tool"));
    assert!(counts.contains("after_tool"));
    assert!(counts.contains("other"));
}

#[test]
fn corrected_clock_caps_a_year_ahead_only_at_first_confirmation() {
    let mut index = Index::new(0);
    let gate = &mut index.gate;
    let live = response("1970-01-12T12:00:00Z", json!("1970-01-12T12:00:00Z"));
    let now = live.at;
    let tomorrow = now + 86_400_000_000_000;
    let ahead = now + 365 * 86_400_000_000_000;
    let dir = clock_state(now);
    PassClock::default().sample_clock(&dir, instant(ahead));
    PassClock::default().sample_clock(&dir, instant(now));
    assert_eq!(saved_mark(&dir), ahead);
    let bytes = fs::read(dir.join(CLOCK_FILE)).unwrap();
    *gate = refresh_at(&dir, SOURCE, now, live.clone());
    assert_eq!(fs::read(dir.join(CLOCK_FILE)).unwrap(), bytes);
    assert_eq!(gate.labels_confirmed_at, Some(tomorrow));
    let earlier = Hint {
        at: now - 1,
        ..live.clone()
    };
    *gate = refresh_at(&dir, SOURCE, now, earlier);
    assert_eq!(fs::read(dir.join(CLOCK_FILE)).unwrap(), bytes);
    assert_eq!(gate.labels_confirmed_at, Some(tomorrow));
    let later = tomorrow + 1;
    *gate = refresh_at(&dir, SOURCE, later, Hint { at: later, ..live });
    assert_eq!(gate.labels_confirmed_at, Some(tomorrow));
    assert_eq!(fs::read(dir.join(CLOCK_FILE)).unwrap(), bytes);
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    index
        .begin_counts(&mut state, Mode::Forward, 0, 30, Some(Born(now)), 1, 100)
        .unwrap();
    with_sink(|out| {
        let visible = |at: i64| {
            out.counter_labels(
                &state,
                OffsetDateTime::from_unix_timestamp_nanos(at.into()).ok(),
            )
        };
        assert!(!visible(tomorrow - 1));
        assert!(visible(later));
    });
}

#[test]
fn every_rise_syncs_file_and_directory_and_unchanged_clock_writes_only_the_marker() {
    use super::super::checkpoint::{IO_BYTES, SYNCED_DIRS};
    let now = 1_800_000_000_000_000_000;
    let dir = ScratchDir::new("clock-sync");
    for next in [now, now + 1, now + 600_000_000_000, now + 600_000_000_001] {
        SYNCED_DIRS.with(|dirs| dirs.borrow_mut().clear());
        let before = IO_BYTES.with(|io| io.get().1);
        PassClock::default().sample_clock(&dir, instant(next));
        assert_eq!(saved_mark(&dir), next);
        assert_eq!(fs::metadata(dir.join(CLOCK_FILE)).unwrap().len(), 29);
        // write_atomic credits bytes only after the temporary file sync.
        assert_eq!(
            IO_BYTES.with(|io| io.get().1) - before,
            fs::metadata(dir.join(CLOCK_FILE)).unwrap().len()
        );
        assert_eq!(SYNCED_DIRS.with(|dirs| dirs.take()), [dir.to_path_buf()]);
    }
    let mut e = Example::new(|_| {});
    hold_clock_above_passes(&e.dir);
    e.relay.status = 500;
    e.pass(true);
    let mark = saved_mark(&e.dir);
    for _ in 0..3 {
        marker::assert_marker_only(&mut e);
        assert_eq!(saved_mark(&e.dir), mark);
    }
}

#[test]
fn labels_off_period_then_on_masks_uncertain_names() {
    for observe_off in [true, false] {
        let (mut index, mut state) = enabled();
        let window = state.counts[0].window.as_mut().unwrap();
        window.tool_list([("private_tool".into(), 21), ("Read".into(), 30)]);
        request(&mut state, 10);
        state.counts[0].window.as_mut().unwrap().entered(
            Key(
                "addon".into(),
                Some("pending_name".into()),
                Some("git status".into()),
                None,
            ),
            5,
        );
        let mut state = save(&mut state, 1, 30);
        let generation = state.counts[0].generation;
        let epoch = index.gate.epoch;
        if observe_off {
            index.gate.observe(
                Hint {
                    labels_on_since: None,
                    ..hint("a", 12)
                },
                2,
            );
            index
                .begin_counts(&mut state, Mode::Forward, 30, 30, None, 2, 101)
                .unwrap();
            assert!(state.counts[0].withheld);
        }
        index.gate.observe(
            Hint {
                labels_on_since: Some(1),
                ..hint("a", 12)
            },
            3,
        );
        index
            .begin_counts(&mut state, Mode::Forward, 30, 70, None, 3, 102)
            .unwrap();
        assert_eq!(index.gate.epoch, epoch);
        assert_eq!(
            state.counts[0].labels_on_since,
            index.gate.current.labels_on_since
        );
        assert!(state.counts[0].withheld);
        let bytes = serde_json::to_string(&state.counts).unwrap();
        assert!(bytes.contains("git status"));
        assert!(!bytes.contains("pending_name") && !bytes.contains("private_tool"));
        request(&mut state, 10);
        let state = save(&mut state, 3, 70);
        assert_eq!(state.counts.len(), 1);
        let record = &state.counts[0];
        assert_eq!((record.generation, record.start), (generation, 0));
        assert_eq!(record.units[&10].1.head[0], 2);
        assert_eq!(
            record.units[&10].1.tools,
            vec![("other".into(), 21, 1), ("Read".into(), 30, 1)]
        );
    }
}

#[test]
fn cold_compact_keeps_owed_sums() {
    let (mut index, mut s) = enabled();
    request(&mut s, 11);
    s.counts[0].through = 30;
    let mut cp = checkpoint(&s);
    assert!(cp.compact(3));
    assert!(cp.parse.counts[0].window.is_none());
    assert_eq!(cp.parse.counts[0].units[&11].0, 3);
    assert_eq!(cp.parse.counts[0].units[&11].1.head[0], 1);
    let generation = cp.parse.counts[0].generation;
    let mut resumed = cp.parse.into_state().unwrap();
    index
        .begin_counts(&mut resumed, Mode::Forward, cp.offset, 60, None, 4, 102)
        .unwrap();
    with_sink(|out| out.compacted(&mut resumed, false, None, None));
    request(&mut resumed, 11);
    let resumed = save(&mut resumed, 4, 60);
    assert_eq!(resumed.counts.len(), 1);
    let record = &resumed.counts[0];
    assert_eq!((record.generation, record.start), (generation, 0));
    assert_eq!(record.units[&11].1.head[0], 2);
    let mut e = Example::new(|_| {});
    rewrite_scope(&mut e, SCOPE, &resumed);
    e.pass(false);
    let unit = &e.relay.bodies[0]["units"][0];
    assert_eq!(unit["start_offset"], 0);
    assert_eq!(unit["requests"], 2);
}

#[test]
fn restart_at_end_keeps_old_generation_units() {
    let (mut index, s) = counted();
    let mut restarted = checkpoint(&s).parse.restart_state();
    index
        .begin_counts(&mut restarted, Mode::RestartAtEnd, 100, 100, None, 2, 105)
        .unwrap();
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
    index.gate.observe(hint("b", 12), 2);
    index
        .begin_counts(&mut s, Mode::Forward, 30, 50, None, 2, 101)
        .unwrap();
    index
        .begin_counts(&mut s, Mode::Forward, 50, 60, None, 3, 102)
        .unwrap();
    with_sink(|out| out.compacted(&mut s, false, None, None));
    request(&mut s, 12);
    let mut s = save(&mut s, 3, 60);
    index.gate.observe(hint("a", 12), 4);
    index
        .begin_counts(&mut s, Mode::Forward, 60, 90, None, 4, 103)
        .unwrap();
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
    later.epoch = 3;
    s.counts.extend([b, later]);
    index.gate.erased_through.insert("other".into(), 2);
    index.gate.erase(&mut s.counts);
    assert_eq!(s.counts.len(), 3);
    index.gate.erased_through.insert("a".into(), 2);
    index.gate.erase(&mut s.counts);
    assert_eq!(s.counts.len(), 2);
    assert_eq!(s.counts[0].destination, "b");
    assert_eq!(s.counts[1].epoch, 3);
}

#[test]
fn invalid_unit_in_same_shape_waits_for_build_change() {
    let mut receipt = Receipt::default();
    receipt.answer(&[Answer::Invalid], 1, "one");
    assert!(!receipt.owed(1, "one", false));
    assert!(receipt.owed(1, "two", false));
    receipt.answer(&[Answer::Invalid], 1, "two");
    assert!(!receipt.owed(1, "two", false));
}

#[test]
fn split_unit_all_or_nothing() {
    let mut receipt = Receipt {
        revision: 3,
        ..Default::default()
    };
    receipt.answer(&[Answer::Accepted], 2, "one");
    assert!(receipt.owed(3, "one", false));
    assert!(answers(&["duplicate".into(), "unexpected".into()], 2).is_none());
    assert!(receipt.owed(3, "one", false));
    assert!(receipt.answer(&[Answer::Accepted, Answer::Accepted], 2, "one"));
    assert!(!receipt.owed(3, "one", false));
    assert!(receipt.owed(4, "one", false));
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
    let (index, mut s) = enabled();
    request(&mut s, 10);
    s.counts[0]
        .window
        .as_mut()
        .unwrap()
        .measured(crate::context_counter::Usage {
            input: Some(4),
            ..Default::default()
        });
    let mut s = save(&mut s, 1, 30);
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
    index
        .begin_counts(&mut s, Mode::RestartAtEnd, 40, 40, None, 2, 2)
        .unwrap();
    index.gate.clear(&mut s.counts, &UploadAck::default(), true);
    assert_eq!(s.counts[0].units[&10].1.head[0], 1);
    assert!(s.counts[1].generation > s.counts[0].generation);
}

#[test]
fn withheld_tools_merge_after_masking() {
    let (_, mut state) = enabled();
    state.counts[0].withheld = true;
    with_sink(|out| assert!(!out.counter_labels(&state, Some(OffsetDateTime::UNIX_EPOCH))));
    let mut sums = DaySums::default();
    for name in ["alpha", "beta"] {
        let mut cells = [0; 11];
        cells[0] = 1;
        sums.windows.push((
            123,
            vec![(
                Key(
                    "addon".into(),
                    Some(name.into()),
                    Some("gh pr".into()),
                    None,
                ),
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
    assert_eq!(json!(masked.wire_rows())[0][2], "gh pr");
    assert_eq!(masked.windows[0].1[0].2[0], 2);
}

use super::super::harvest::SourceStats;
use super::super::scope::{save_scope, shard_id, GitScopeResolver, Handed, Scope};
use super::super::upload::{upload_scope, UploadReceipt, Uploader};
use crate::test_scratch::ScratchDir;
use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::time::{Duration, Instant};

const SOURCE: Source = Source::Claude;
const SCOPE: &str = "example";
const KEY: &str = "sample.jsonl";

type Pause = (u32, Box<dyn FnOnce()>);

thread_local! {
    static LOGOUT: Cell<bool> = const { Cell::new(false) };
    static PAUSE: Cell<Option<Pause>> = const { Cell::new(None) };
}

pub(super) fn before_transport(attempt: u32) {
    if let Some((on, pause)) = PAUSE.take() {
        if attempt == on {
            pause();
        } else {
            PAUSE.set(Some((on, pause)));
        }
    }
}

pub(super) fn body_prepared(run: &Run) {
    if LOGOUT.replace(false) {
        let (ack, _) = receipts(run, SOURCE, SCOPE);
        assert!(ack.windows.is_empty());
        let marker = scope_path(&run.state_dir, SOURCE, SCOPE).with_extension("committed");
        assert_eq!(read_json::<u64>(&marker).unwrap(), Some(2));
        logout(&run.state_dir);
    }
}

// Apply the durable logout transition without touching any real account.
pub(in crate::context_composition::v2) fn logout(dir: &Path) {
    let _guard =
        credential_change(dir, true, false, || Ok(Some("a".into())), ADMISSION_LIMIT).unwrap();
}

// Both durable steps of an account change, without touching any real account.
pub(in crate::context_composition::v2) fn change_account(dir: &Path) {
    for resumed_only in [false, true] {
        drop(credential_change(dir, false, resumed_only, || Ok(None), ADMISSION_LIMIT).unwrap());
    }
}

struct Relay {
    live: Option<Hint>,
    replies: VecDeque<Value>,
    bodies: Vec<Value>,
    last_body: Vec<u8>,
    compositions: Vec<Value>,
    status: u16,
    fail_after: Option<usize>,
    interrupt_first: bool,
    finished: Option<std::sync::mpsc::Sender<()>>,
}

impl Uploader for Relay {
    fn window_hint(&mut self) -> Result<FetchedHint> {
        Ok(self.live.clone().map(FetchedHint::from).unwrap_or_default())
    }

    fn upload(&mut self, body: &Value) -> Result<UploadReceipt> {
        self.compositions.push(body.clone());
        Ok(UploadReceipt::default())
    }

    fn post_windows(&mut self, body: &[u8]) -> Result<Reply> {
        if self.fail_after == Some(self.bodies.len()) {
            anyhow::bail!("synthetic timeout");
        }
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SnapshotApiClient::new(format!("http://{}", listener.local_addr().unwrap()));
        let scripted = self.replies.pop_front();
        let status = self.status;
        let interrupt_first = self.interrupt_first;
        let server = std::thread::spawn(move || {
            if interrupt_first {
                drop(listener.accept().unwrap());
            }
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut headers).unwrap() > 0);
            }
            assert!(headers.starts_with("POST /api/v1/context-composition/session-days "));
            assert!(headers
                .to_ascii_lowercase()
                .contains("content-encoding: gzip"));
            let len = headers
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            let mut data = vec![0; len];
            reader.read_exact(&mut data).unwrap();
            let bytes: Value =
                serde_json::from_reader(flate2::read::GzDecoder::new(&data[..])).unwrap();
            let units = bytes["units"].as_array().unwrap();
            assert!(!units.is_empty() && units.len() <= 2000);
            let reply = scripted
                .unwrap_or_else(|| json!({"accepted":true,"results":vec!["stored";units.len()]}))
                .to_string();
            write!(reader.get_mut(), "HTTP/1.1 {status} Synthetic\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",reply.len()).unwrap();
            bytes
        });
        if body.len() > POST_BYTES {
            token_types::check_large_body(body);
        }
        self.last_body = body.to_vec();
        let result = post(&client, "synthetic-relay", body);
        self.bodies.push(server.join().unwrap());
        if let Some(done) = self.finished.take() {
            done.send(()).unwrap();
        }
        result
    }
}

struct Example {
    _support: ScratchDir,
    dir: PathBuf,
    index: Index,
    relay: Relay,
    now: OffsetDateTime,
    handed: Handed,
}

fn info() -> ScopeInfo {
    ScopeInfo {
        workspace_hash: "a".repeat(64),
        workspace_path: String::new(),
        identity: Default::default(),
        common_dir: None,
    }
}

impl Example {
    fn new(edit: impl FnOnce(&mut Record)) -> Self {
        let (mut index, mut state) = counted();
        edit(&mut state.counts[0]);
        let support = ScratchDir::new("window-sender");
        let dir = state_dir(&support);
        let path = scope_path(&dir, SOURCE, SCOPE);
        let mut scope = Scope::new(SCOPE, info());
        scope.generation = 1;
        let mut cp = checkpoint(&state);
        cp.path = dir.join(KEY).to_string_lossy().into_owned();
        scope.files.insert(KEY.into(), cp);
        scope
            .save_shard(&path, shard_id(KEY), 1, |_, _| {})
            .unwrap();
        save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
        write_json(&path.with_extension("committed"), &1u64).unwrap();
        index.scope_generations.insert(SCOPE.into(), 1);
        index.owed_windows.insert(SCOPE.into());
        let relay = Relay {
            live: Some(index.gate.current.clone()),
            replies: Default::default(),
            bodies: Vec::new(),
            last_body: Vec::new(),
            compositions: Vec::new(),
            status: 200,
            fail_after: None,
            interrupt_first: false,
            finished: None,
        };
        let record = InstallRecord {
            gate: index.gate.clone(),
            ..Default::default()
        };
        write_json(&install_path(&dir, SOURCE.label()), &record).unwrap();
        Self {
            _support: support,
            dir,
            index,
            relay,
            now: OffsetDateTime::from_unix_timestamp(12 * 86400).unwrap(),
            handed: Handed::default(),
        }
    }

    // Exercise the sender directly when a test needs to pause a pass.
    fn run(&mut self, cut: bool) -> SourceStats {
        self.execute(cut, None).0
    }

    fn pass(&mut self, advertised: bool) -> bool {
        self.execute(false, Some(advertised)).1
    }

    fn execute(&mut self, cut: bool, advertised: Option<bool>) -> (SourceStats, bool) {
        let run = Run {
            roster: None,
            clock: &Default::default(),
            state_dir: self.dir.to_path_buf(),
            now: self.now,
            deadline: Instant::now() + Duration::from_secs(60),
            resolver: &mut GitScopeResolver,
            repair_left: 0,
            repair_budget: 0,
            large_turn: None,
            large_set_aside: None,
            start_verdicts: crate::snapshots::start_verdict_store::load(&self.dir, "synthetic", 0),
        };
        let mut target = UploadTarget {
            uploader: &mut self.relay,
            machine_id: "test-machine",
            destination: "test-device",
            policy: Default::default(),
            details_enabled: false,
            names_withheld: false,
            labels_switched: crate::snapshot_client::LabelsSwitch::Never,
            account_since: None,
            start: None,
        };
        let mut stats = SourceStats {
            cut,
            ..Default::default()
        };
        if let Some(advertised) = advertised {
            target.details_enabled = advertised;
            self.index.gate =
                Gate::begin_pass(&run, SOURCE, Some(&mut target), &mut self.index, &mut stats)
                    .unwrap();
            let path = scope_path(&self.dir, SOURCE, SCOPE);
            let scope = super::super::scope::load_scope(&path, SOURCE, SCOPE)
                .unwrap()
                .unwrap();
            let window = aggregate::Window::ending(aggregate::day_of(run.now.date()));
            let result = upload_scope(&self.dir, SOURCE, &scope, &mut target, run.now, window);
            stats.record_ack(result.ack);
        }
        let (index, handed) = (&mut self.index, &mut self.handed);
        send(&run, SOURCE, index, &mut target, handed, &mut stats);
        (stats, target.details_enabled)
    }

    fn ack(&self) -> UploadAck {
        read_json(&ack_path(&self.dir, SOURCE, SCOPE))
            .unwrap()
            .unwrap_or_default()
    }
}

fn rows(n: usize, width: usize) -> DaySums {
    let mut sums = DaySums {
        day: 10,
        ..Default::default()
    };
    for i in 0..n {
        if i % 100 == 0 {
            sums.windows.push(((i as i64) + 1000, Vec::new()));
        }
        let mut key = Key::part("addon");
        key.1 = Some(format!("tool_{i:0width$}").into());
        let mut cells = crate::context_counter::Cells::default();
        cells[0] = 1;
        sums.windows.last_mut().unwrap().1.push((key, None, cells));
    }
    sums
}

#[test]
fn logout_after_commit_sends_nothing_for_a() {
    let mut e = Example::new(|_| {});
    logout(&e.dir);
    let stats = e.run(false);
    assert_eq!(stats.windows["fenced"], 1);
    assert!(e.relay.bodies.is_empty());
}

#[test]
fn logout_counts_an_admission_timeout_and_keeps_the_erase_boundary() {
    let mut e = Example::new(|_| {});
    // A separate open file description simulates another process.
    let path = admission_path(&e.dir).unwrap();
    let _handle = admission(&path).unwrap();
    let busy = File::open(path).unwrap();
    busy.lock_shared().unwrap();
    let before = ADMISSION_FAILED.load(Ordering::Relaxed);
    let limit = Duration::from_millis(50);
    let start = Instant::now();
    drop(credential_change(&e.dir, true, false, || Ok(Some("a".into())), limit).unwrap());
    assert!(start.elapsed() >= limit);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(ADMISSION_FAILED.load(Ordering::Relaxed) > before);
    drop(busy);
    let saved = read_json::<InstallRecord>(&install_path(&e.dir, SOURCE.label()))
        .unwrap()
        .unwrap();
    assert_eq!(saved.gate.erased_through["a"], 1);
    assert_eq!(saved.gate.epoch, 2);
    assert_eq!(e.run(false).windows["fenced"], 1);
    assert!(e.relay.bodies.is_empty());
}

#[test]
fn logout_drains_both_the_replacement_and_the_displaced_lock() {
    for hold_replacement in [true, false] {
        let e = Example::new(|_| {});
        let path = admission_path(&e.dir).unwrap();
        let (cached, _) = admission(&path).unwrap();
        let old = File::open(&path).unwrap();
        old.lock_shared().unwrap();
        fs::remove_file(&path).unwrap();
        let replacement = File::create(&path).unwrap();
        if hold_replacement {
            old.unlock().unwrap();
            replacement.lock_shared().unwrap();
        }
        let limit = Duration::from_millis(50);
        // Exercise logout on the replacement and both switch fences on the old file.
        for (erase, resumed_only) in [(hold_replacement, false), (false, true)] {
            let before = ADMISSION_FAILED.load(Ordering::Relaxed);
            let start = Instant::now();
            drop(
                credential_change(&e.dir, erase, resumed_only, || Ok(Some("a".into())), limit)
                    .unwrap(),
            );
            assert!(start.elapsed() >= limit);
            assert!(start.elapsed() < Duration::from_secs(5));
            assert!(ADMISSION_FAILED.load(Ordering::Relaxed) > before);
            let files = admission_cache().unwrap();
            assert_eq!(files[&path].pending.len(), 1);
            assert!(Arc::ptr_eq(&files[&path].pending[0], &cached));
        }
        let (current, replaced) = admission(&path).unwrap();
        assert!(!replaced);
        assert!(!Arc::ptr_eq(&cached, &current));
        assert_eq!(
            current.identity,
            file_identity(&replacement.metadata().unwrap())
        );
        drop(old);
        drop(replacement);
        let _guard = lock(&e.dir).unwrap();
        wait_for_upload(&e.dir, ADMISSION_LIMIT).unwrap();
        assert!(admission_cache().unwrap()[&path].pending.is_empty());
    }
}

#[test]
fn replaced_admission_fences_one_upload_and_refreshes_the_handle() {
    let mut e = Example::new(|_| {});
    let path = admission_path(&e.dir).unwrap();
    let (old, _) = admission(&path).unwrap();
    fs::remove_file(&path).unwrap();
    File::create(&path).unwrap();
    assert_eq!(e.run(false).windows["fenced"], 1);
    assert!(e.relay.bodies.is_empty());
    let (current, replaced) = admission(&path).unwrap();
    assert!(!replaced);
    assert!(Arc::ptr_eq(
        &admission_cache().unwrap()[&path].pending[0],
        &old
    ));
    assert!(!Arc::ptr_eq(&old, &current));
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);

    // A second refresh must not overwrite the first pending handle.
    fs::remove_file(&path).unwrap();
    File::create(&path).unwrap();
    assert!(admission(&path).unwrap().1);
    assert_eq!(admission_cache().unwrap()[&path].pending.len(), 2);
    logout(&e.dir);
    assert!(admission_cache().unwrap()[&path].pending.is_empty());
}

#[test]
fn logout_waits_at_transport_entry_on_both_attempts() {
    assert_eq!(POST_ATTEMPTS, 2);
    assert_eq!(ADMISSION_LIMIT, Duration::from_secs(31));
    for attempt in 1..=2 {
        paused_logout(attempt);
    }
}

fn paused_logout(attempt: u32) {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    let dir = e.dir.to_path_buf();
    let (done, returned) = std::sync::mpsc::channel();
    let (resume, admitted) = std::sync::mpsc::channel();
    let (finished, completion) = std::sync::mpsc::channel();
    e.relay.finished = Some(finished);
    e.relay.interrupt_first = attempt == 2;
    let worker = std::thread::spawn(move || {
        admitted.recv_timeout(Duration::from_secs(10)).unwrap();
        logout(&dir);
        completion
            .try_recv()
            .expect("logout returned before POST ended");
        let _ = done.send(());
    });
    let dir = e.dir.to_path_buf();
    PAUSE.set(Some((
        attempt,
        Box::new(move || {
            // A POST owns only the shared admission lock. Wait for logout's
            // epoch write so a slow thread cannot look like a blocked logout.
            File::open(&dir).unwrap().try_lock().unwrap();
            let path = admission_path(&dir).unwrap();
            assert!(File::open(&path).unwrap().try_lock().is_err());
            let (handle, _) = admission(&path).unwrap();
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(&path, permissions).unwrap();
            assert!(Arc::ptr_eq(&handle, &admission(&path).unwrap().0));
            resume.send(()).unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                let saved = read_json::<InstallRecord>(&install_path(&dir, SOURCE.label()))
                    .unwrap()
                    .unwrap();
                if saved.gate.epoch == 2 {
                    assert_eq!(saved.gate.erased_through["a"], 1);
                    break;
                }
                assert!(Instant::now() < until);
                std::thread::yield_now();
            }
            assert!(matches!(
                returned.recv_timeout(Duration::from_millis(100)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ));
        }),
    )));
    assert_eq!(e.run(false).windows["fenced"], 1);
    worker.join().unwrap();
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.relay.bodies[0]["units"][0]["pieces"].as_u64().unwrap() > 1);
    assert_eq!(e.run(false).windows["fenced"], 1);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn logout_after_body_prepared_sends_nothing_for_a() {
    let mut e = Example::new(|_| {});
    LOGOUT.set(true);
    assert_eq!(e.run(false).windows["fenced"], 1);
    assert!(e.relay.bodies.is_empty());
    assert!(!LOGOUT.get());
}

#[test]
fn changed_stamp_masks_before_freezing() {
    let mut e = Example::new(|r| {
        for name in ["masked_name", "another"] {
            r.units
                .get_mut(&10)
                .unwrap()
                .1
                .tools
                .push((name.into(), 1, 2));
        }
    });
    let live = e.relay.live.as_mut().unwrap();
    live.labels_on_since = Some(1);
    let stats = e.run(false);
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let mut scope = super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let id = shard_id(KEY);
    let shard = path.with_extension(format!("s{id:03}.{}.zst", scope.shards[&id].generation));
    assert_eq!(
        stats.session_writes.session_shards,
        fs::metadata(shard).unwrap().len()
    );
    scope.load_shard(&path, id).unwrap();
    assert_eq!(
        stats.session_writes.counts_all_uncompressed,
        serde_json::to_vec(&scope.files[KEY].parse.counts)
            .unwrap()
            .len() as u64
    );
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(!e.relay.bodies[0].to_string().contains("masked_name"));
    assert_eq!(
        e.relay.bodies[0]["units"][0]["tools"],
        json!([["other", 2, 4]])
    );
    let mut masked = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("masked_name".into(), 1, 2));
    });
    masked.index.gate.current.labels_on_since = None;
    masked.relay.live = Some(masked.index.gate.current.clone());
    masked.pass(false);
    let body = &masked.relay.bodies[0];
    assert!(!body.to_string().contains("masked_name"));
    assert_eq!(body["units"][0]["tools"][0][0], "other");
}

#[test]
fn retry_resends_identical_rows_with_a_new_revision() {
    let mut e = Example::new(|r| {
        let mut s = rows(3, 5);
        s.windows[0].1[0].1 = Some("bad\nmodel".into());
        r.units.insert(10, (1, s));
    });
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":[]}));
    assert_eq!(e.run(false).windows["nulled"], 1);
    let ack = e.ack();
    assert!(ack.windows.is_empty());
    assert_eq!(e.run(false).windows["nulled"], 1);
    marker::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
    assert!(!e.relay.bodies[1].to_string().contains("bad"));
    assert!(e.ack().windows.values().next().unwrap().frozen.is_empty());
}

#[test]
fn owed_unit_retries_with_file_absent() {
    let mut e = Example::new(|_| {});
    let file = e.dir.join(KEY);
    std::fs::write(&file, b"synthetic").unwrap();
    e.relay.replies.push_back(json!({"accepted":false}));
    e.run(false);
    std::fs::remove_file(file).unwrap();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
    marker::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
    assert_eq!(
        e.relay.bodies[1]["contract"],
        "context_composition_session_days:v2"
    );
}

fn pieces(s: DaySums) -> Vec<Value> {
    let (_, state) = counted();
    let mut a = Receipt {
        revision: 27,
        ..Default::default()
    };
    a.freeze(&state.counts[0], &s, KEY, &info()).unwrap();
    a.frozen
        .iter()
        .map(|v| {
            assert!(v.get().len() <= PIECE_BYTES);
            serde_json::from_str(v.get()).unwrap()
        })
        .collect()
}

#[test]
fn piece_zero_with_many_tools_stays_under_the_limit() {
    let mut s = rows(2500, 50);
    s.tools = (0..8000)
        .map(|i| (format!("tool_{i:055}").into(), 1, 1))
        .collect();
    let p = pieces(s);
    assert!(p.len() > 1);
    assert_eq!(p[0]["tools"].as_array().unwrap().len(), 8000);
    assert!(p[1].get("tools").is_none());
    assert!(p[1].get("suspect_requests").is_none());
}

#[test]
fn piece_bytes_include_their_header() {
    let mut s = rows(5000, 58);
    for (_, rows) in &mut s.windows {
        for (_, model, _) in rows {
            *model = Some("model-name-version-12345".into());
        }
    }
    let p = pieces(s);
    assert!(p.len() > 1);
    assert!(p[0]["rows"].as_array().unwrap().len() < 5000);
    assert_eq!(
        p.iter()
            .map(|v| v["rows"].as_array().unwrap().len())
            .sum::<usize>(),
        5000
    );
}

#[test]
fn unsent_changed_file_stays_owed_after_cut_pass() {
    let mut e = Example::new(|r| r.units.get_mut(&10).unwrap().0 = 2);
    let generation = e.index.last_window_ms;
    assert!(generation > 0);
    e.run(true);
    assert!(e.relay.bodies.is_empty());
    e.run(false);
    assert_eq!(e.relay.bodies[0]["units"][0]["revision"], 2);
}

#[test]
fn split_pieces_share_revision_and_resend_whole() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    e.relay.replies.extend([
        json!({"accepted":true,"results":["stored"]}),
        json!({"accepted":true,"results":["unknown"]}),
    ]);
    assert!(e.pass(true));
    let first = std::mem::take(&mut e.relay.bodies);
    assert!(first.len() >= 2);
    let units = first
        .iter()
        .flat_map(|v| v["units"].as_array().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(units[0]["pieces"], units.len());
    assert_eq!(units[0]["rows"].as_array().unwrap().len(), 5000);
    for (i, u) in units.iter().enumerate() {
        assert_eq!(u["revision"], 7);
        assert_eq!(u["piece"], i);
        assert_eq!(u.get("pieces").is_some(), i == 0);
    }
    assert!(e.ack().windows.is_empty());
    assert!(e.pass(true));
    assert_eq!(e.relay.bodies.len(), first.len());
    for (original, retry) in first.iter().zip(&e.relay.bodies) {
        marker::assert_retry(original, retry);
    }
    assert!(!e.pass(true));
    assert_eq!(e.relay.bodies.len(), first.len());
}

fn days(r: &mut Record) {
    for day in 11..=13 {
        r.units.insert(
            day,
            (
                1,
                DaySums {
                    day,
                    ..Default::default()
                },
            ),
        );
    }
}

#[test]
fn answers_map_in_body_order() {
    let mut e = Example::new(days);
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["stored","invalid","replaced"]}));
    let stats = e.run(false);
    assert_eq!(stats.windows["invalid"], 1);
    let ack = e.ack();
    for u in e.relay.bodies[0]["units"].as_array().unwrap() {
        let day = u["day"].as_str().unwrap()[8..].parse::<i32>().unwrap() - 1;
        let a = &ack.windows[&format!("a/{}/{day}", u["generation"])];
        assert_eq!(a.answered, day != 11);
        assert_eq!(a.invalid_build.is_some(), day == 11);
    }
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn stale_and_expired_are_final() {
    let mut e = Example::new(days);
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["stale","expired","duplicate"]}));
    let stats = e.run(false);
    assert_eq!(stats.windows["expired"], 1);
    assert_eq!(stats.windows["stale"], 1);
    assert_eq!(stats.windows["duplicate"], 1);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn detail_lists_stop_after_first_confirmed_v2() {
    for word in ["stored", "replaced", "duplicate"] {
        let mut example = Example::new(|_| {});
        example
            .relay
            .replies
            .push_back(json!({"accepted":true, "results":[word]}));
        assert!(example.pass(true));
        assert!(!example.pass(true));
        assert!(!example.pass(true));
        let uploads = &example.relay.compositions;
        assert_eq!(uploads.len(), 2);
        assert!(uploads[0].get("sessions_7d").is_some());
        assert!(uploads[1].get("sessions_7d").is_none());
        assert_eq!(example.relay.bodies.len(), 1);
    }
}

#[test]
fn detail_lists_resume_when_sending_off() {
    for erase in [false, true] {
        let mut example = Example::new(|_| {});
        assert!(example.pass(true));
        assert!(!example.pass(true));
        if erase {
            logout(&example.dir);
        } else {
            example.relay.live = Some(Hint::default());
        }
        hold_clock_above_passes(&example.dir);
        let (stats, details) = example.execute(false, Some(true));
        assert!(details);
        if !erase {
            // Opting out updates the install gate and ordinary composition
            // saves the old receipts again when its detail lists resume.
            let install = fs::metadata(install_path(&example.dir, SOURCE.label()))
                .unwrap()
                .len();
            let ack = example.ack();
            assert!(!ack.windows.is_empty());
            assert!(ack.windows.values().all(|r| r.frozen.is_empty()));
            let receipts = serde_json::to_vec(&ack.windows).unwrap().len() as u64;
            let total = install + receipts;
            assert!(stats.session_days(SOURCE).starts_with(&format!(
                "session_days source=Claude feature_bytes={total} counts_shared_uncompressed=0 session_shards=0 frozen_uncompressed=0 receipts_uncompressed={receipts} install={install} clock=0 "
            )));
        }
        let uploads = &example.relay.compositions;
        assert_eq!(uploads.len(), 3);
        assert!(uploads[2].get("sessions_7d").is_some());
        example.relay.live = Some(hint("a", 12));
        assert!(example.pass(true));
        assert_eq!(example.relay.bodies.len(), 1);
    }
}

#[test]
fn detail_lists_stay_on_until_confirmed() {
    for response in [
        json!({"accepted":false, "reason":"receiver_disabled"}),
        json!({"accepted":true, "results":["invalid"]}),
        json!({"accepted":true, "results":["expired"]}),
        json!({"accepted":true, "results":["stale"]}),
        json!({"accepted":true, "results":["stored", "invalid"]}),
        json!({"accepted":true, "results":["unknown"]}),
    ] {
        let mut example = Example::new(|_| {});
        example.relay.replies.push_back(response);
        assert!(example.pass(true));
        assert!(example.pass(true));
    }
    let mut example = Example::new(|_| {});
    example.relay.status = 500;
    assert!(example.pass(true));
    assert!(example.pass(true));
    assert!(!example.pass(false));
}

#[test]
fn detail_lists_resume_only_on_whole_refusal_after_confirmation() {
    for status in [400, 403, 413, 500, 200] {
        let mut example = Example::new(days);
        assert!(example.pass(true));
        example.relay.status = status;
        example.relay.live = Some(hint("a", 13));
        example
            .relay
            .replies
            .push_back(json!({"accepted":true, "results":["invalid"]}));
        assert!(!example.pass(true));
        assert_eq!(example.relay.bodies.len(), 2);
        assert_eq!(example.pass(true), matches!(status, 400 | 403 | 413));
    }
}

#[test]
fn detail_lists_resume_on_changed_settings_or_older_day() {
    for next in [
        hint("b", 12),
        Hint {
            labels_on_since: None,
            ..hint("a", 12)
        },
        Hint {
            labels_on_since: Some(1),
            ..hint("a", 12)
        },
        hint("a", 11),
    ] {
        let mut example = Example::new(|_| {});
        assert!(example.pass(true));
        assert!(!example.pass(true));
        example.relay.live = Some(next);
        assert!(example.pass(true));
        example.relay.live = Some(hint("a", 12));
        assert!(example.pass(true));
    }
}

#[test]
fn piece_over_post_bound_goes_alone() {
    let mut example = Example::new(|record| {
        days(record);
        record.units.insert(10, (7, rows(5000, 56)));
    });
    example.run(false);
    let bodies = &example.relay.bodies;
    assert_eq!(bodies.len(), 2);
    let first = bodies[0]["units"].as_array().unwrap();
    assert_eq!(first.len(), 1);
    assert!(first[0].to_string().len() > POST_BYTES);
    assert!(first[0].to_string().len() <= PIECE_BYTES);
    assert_eq!(bodies[1]["units"].as_array().unwrap().len(), 2);
    example.run(false);
    assert_eq!(example.relay.bodies.len(), 2);
}

#[test]
fn batch_respects_envelope_commas_and_unit_count() {
    let bytes = to_raw_value(&json!({"piece": 0})).unwrap().get().len();
    let pair_bytes = 2 * bytes + 1;
    let lengths = || std::iter::repeat_n(bytes, 2001);
    assert_eq!(batch(lengths(), 100), 2000);
    assert_eq!(batch(lengths(), POST_BYTES - pair_bytes), 2);
    assert_eq!(batch(lengths(), POST_BYTES - pair_bytes + 1), 1);
}

#[test]
fn model_ids_follow_the_shared_list() {
    let list: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/context_counter/model_ids.json"
    )))
    .unwrap();
    for (key, expected) in [("pass", true), ("refuse", false)] {
        for id in list[key].as_array().unwrap() {
            let id = id.as_str().unwrap();
            assert_eq!(model_id_ok(id), expected, "{key}: {id}");
        }
    }
}

pub(in crate::context_composition::v2) mod marker;
pub(in crate::context_composition::v2) mod pieces;
mod readers;
mod registration;
mod shards;
mod token_types;
mod vectors;
mod write_bytes;

fn rewrite_scope(e: &mut Example, id: &str, state: &ParseState) {
    let path = scope_path(&e.dir, SOURCE, id);
    let mut scope = Scope::new(id, info());
    scope.generation = 1;
    scope.files.insert(KEY.into(), checkpoint(state));
    scope
        .save_shard(&path, shard_id(KEY), 1, |_, _| {})
        .unwrap();
    save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
    assert!(mark_committed(&path, 1, &mut SourceStats::default()));
    e.index.scope_generations.insert(id.into(), 1);
    e.index.owed_windows.insert(id.into());
}

#[test]
fn logout_covers_unreadable_manifest_and_reset_preserves_gate() {
    let mut e = Example::new(|_| {});
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"{").unwrap();
    logout(&e.dir);
    std::fs::write(&path, bytes).unwrap();
    install(&e.dir, SOURCE, 1234, true).unwrap();
    let record = read_json::<InstallRecord>(&install_path(&e.dir, SOURCE.label()))
        .unwrap()
        .unwrap();
    assert_eq!(record.cutoff, 1234);
    assert_eq!(record.gate.epoch, 2);
    assert_eq!(record.gate.day("a"), 12);
    assert_eq!(record.gate.erased_through["a"], 1);
    e.pass(true);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.is_empty());

    // After quarantine the manifest starts at one again. Its new epoch wins.
    super::super::scope::set_aside(&e.dir, "old", &super::super::scope::scope_files(&path))
        .unwrap();
    let (_, mut state) = counted();
    state.counts[0].epoch = e.index.gate.epoch;
    rewrite_scope(&mut e, SCOPE, &state);
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 1);
    assert_eq!(e.relay.bodies[0]["units"][0]["requests"], 1);
}

#[test]
fn repeated_recovery_with_clock_rollback_erases_prior_era() {
    let mut e = Example::new(|_| {});
    let path = install_path(&e.dir, SOURCE.label());
    std::fs::write(&path, b"{").unwrap();
    logout(&e.dir);
    e.pass(true);
    assert!(e.relay.bodies.is_empty());
    let first = e.index.gate.clone();
    let (_, mut state) = counted();
    state.counts[0].era = first.era;
    state.counts[0].epoch = first.epoch;
    rewrite_scope(&mut e, SCOPE, &state);
    e.relay.status = 500;
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.index.owed_windows.contains(SCOPE));
    e.now -= time::Duration::days(10);
    std::fs::write(&path, b"{").unwrap();
    logout(&e.dir);
    e.relay.status = 200;
    e.relay.bodies.clear();
    e.pass(true);
    assert_ne!(e.index.gate.era, first.era);
    assert_eq!(e.index.gate.epoch, first.epoch);
    assert!(!e.index.gate.same_pass(&first));
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.is_empty());
}

#[test]
fn logout_preserves_second_destination_debt() {
    let mut e = Example::new(|r| r.destination = "b".into());
    logout(&e.dir);
    e.pass(true);
    assert!(e.relay.bodies.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));
    e.relay.live = Some(hint("b", 12));
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.index.owed_windows.is_empty());
}

#[test]
fn failed_hint_preserves_counting_and_stale_hint_blocks_retry() {
    let mut e = Example::new(|_| {});
    e.relay.status = 500;
    e.pass(true);
    let epoch = e.index.gate.epoch;
    e.relay.live = None;
    e.relay.status = 200;
    e.index.window_check = None;
    let path = install_path(&e.dir, SOURCE.label());
    let mut saved = read_json::<InstallRecord>(&path).unwrap().unwrap();
    saved.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp() - MAX_HINT_AGE_SECS - 1;
    write_json(&path, &saved).unwrap();
    assert!(e.pass(true));
    assert_eq!(e.relay.bodies.len(), 1);
    assert_eq!(e.index.gate.epoch, epoch);
    let (_, mut state) = counted();
    e.index
        .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    request(&mut state, 10);
    let state = save(&mut state, 2, 60);
    assert_eq!(state.counts[0].units[&10].1.head[0], 2);
    e.relay.live = Some(Hint::default());
    e.pass(true);
    assert!(!e.index.gate.counting());
    assert_eq!(e.index.gate.epoch, epoch + 1);
}

#[test]
fn timeout_never_freezes_a_new_projection() {
    let mut e = Example::new(|_| {});
    e.index.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp();
    e.index.gate.fresh_hint = false;
    e.relay.live = None;
    e.run(false);
    assert!(e.ack().windows.is_empty());
    assert!(e.relay.bodies.is_empty());
    e.relay.live = Some(hint("a", 12));
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 1);
}

#[test]
fn file_born_before_first_confirmed_hint_starts_at_end() {
    let mut index = Index::new(0);
    let pass_start = 10;
    let born = pass_start + 1;
    index.gate.observe(
        Hint {
            labels_on_since: Some(1),
            ..hint("a", 12)
        },
        born + 1,
    );
    let mut state = ParseState {
        session: "session".into(),
        ..Default::default()
    };
    index
        .begin_counts(&mut state, Mode::Forward, 0, 42, Some(Born(born)), 1, 100)
        .unwrap();
    assert_eq!(state.counts[0].start, 42);
    assert!(state.counts[0].window.is_none());
    // Even a timestamp ahead of confirmation cannot make the skipped bytes eligible.
    with_sink(|out| assert!(!out.counter_labels(&state, Some(instant(born + 2)))));
    let mut fresh = ParseState {
        session: "new".into(),
        ..Default::default()
    };
    let first = Some(Born(born + 1));
    index
        .begin_counts(&mut fresh, Mode::Forward, 0, 42, first, 1, 101)
        .unwrap();
    assert_eq!(fresh.counts[0].start, 0);
    assert!(fresh.counts[0].window.is_some());
}

#[test]
fn empty_repair_regrows_additively_and_preserves_prior_day() {
    let (mut index, mut state) = counted();
    index
        .begin_counts(&mut state, Mode::Full, 0, 0, None, 2, 101)
        .unwrap();
    let mut state = save(&mut state, 2, 0);
    index
        .begin_counts(&mut state, Mode::Forward, 0, 12, None, 3, 102)
        .unwrap();
    with_sink(|out| {
        out.compacted(&mut state, false, None, None);
        assert!(out.counter(&mut state, false).is_none());
    });
    let mut state = save(&mut state, 3, 12);
    index
        .begin_counts(&mut state, Mode::Forward, 12, 45, None, 4, 103)
        .unwrap();
    with_sink(|out| out.compacted(&mut state, false, None, None));
    request(&mut state, 12);
    let state = save(&mut state, 4, 45);
    let mut e = Example::new(|_| {});
    rewrite_scope(&mut e, SCOPE, &state);
    e.pass(true);
    let units = e.relay.bodies[0]["units"].as_array().unwrap();
    assert_eq!(units.len(), 2);
    assert_eq!(units[0]["day"], "1970-01-11");
    assert_eq!(units[0]["requests"], 1);
    assert_eq!(units[1]["day"], "1970-01-13");
    assert_eq!(units[1]["start_offset"], 12);
    assert!(units[1]["generation"].as_u64() > units[0]["generation"].as_u64());
}

#[test]
fn older_hint_holds_future_days_through_real_upload() {
    let mut e = Example::new(days);
    e.relay.live = Some(hint("a", 9));
    e.pass(true);
    assert_eq!(e.index.gate.epoch, 1);
    assert!(e.relay.bodies.is_empty());
    e.relay.live = Some(hint("a", 12));
    e.pass(true);
    let units = e.relay.bodies[0]["units"].as_array().unwrap();
    assert_eq!(units.len(), 3);
    assert_eq!(units[2]["day"], "1970-01-13");
    assert!(e.index.owed_windows.contains(SCOPE));
    e.relay.live = Some(hint("a", 13));
    e.pass(true);
    assert_eq!(e.relay.bodies[1]["units"][0]["day"], "1970-01-14");
}

#[test]
fn split_timeout_keeps_details_until_complete() {
    let mut e = Example::new(|r| {
        r.units.insert(10, (7, rows(11000, 56)));
    });
    e.relay.fail_after = Some(1);
    assert!(e.pass(true));
    assert_eq!(e.relay.bodies.len(), 1);
    assert!(e.ack().windows.is_empty());
    assert!(e.index.owed_windows.contains(SCOPE));

    // The next pass starts a fresh revision, even for the first POST
    // whose pieces reached the server before the timeout.
    e.relay.fail_after = None;
    assert!(e.pass(true));
    marker::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
    let pieces: Vec<_> = e.relay.bodies[1..]
        .iter()
        .flat_map(|body| body["units"].as_array().unwrap())
        .collect();
    assert!(pieces.len() > 1);
    assert_eq!(pieces[0]["pieces"], pieces.len());
    for (i, piece) in pieces.iter().enumerate() {
        assert_eq!(piece["piece"], i);
        assert_eq!(piece["revision"], pieces[0]["revision"]);
    }
    let ack = e.ack();
    let receipt = ack.windows.values().next().unwrap();
    assert!(receipt.answered && receipt.revision == 7);
    let uploads = &e.relay.compositions;
    assert!(uploads.last().unwrap().get("sessions_7d").is_some());

    let posts = e.relay.bodies.len();
    assert!(!e.pass(true));
    let uploads = &e.relay.compositions;
    assert!(uploads.last().unwrap().get("sessions_7d").is_none());
    assert_eq!(e.relay.bodies.len(), posts);
}

#[test]
fn lost_ack_or_changed_mask_uses_higher_revision_without_source() {
    for loss in ["missing", "damaged", "intact"] {
        let mut e = Example::new(|r| {
            let mut sums = rows(11000, 56);
            // Keep keys distinct after masking.
            for (_, rows) in &mut sums.windows {
                for (i, (_, model, _)) in rows.iter_mut().enumerate() {
                    *model = Some(format!("model-{i}").into());
                }
            }
            r.units.insert(10, (7, sums));
        });
        assert!(!e.dir.join(KEY).exists());
        e.relay.fail_after = Some(1);
        e.pass(true);
        let first = e.relay.bodies.pop().unwrap();
        let revision = first["units"][0]["revision"].as_u64().unwrap();
        let ack = ack_path(&e.dir, SOURCE, SCOPE);
        match loss {
            "missing" => std::fs::remove_file(ack).unwrap(),
            "damaged" => std::fs::write(ack, b"{").unwrap(),
            _ => {}
        }
        e.relay.fail_after = None;
        e.relay.live.as_mut().unwrap().labels_on_since = None;
        e.pass(true);
        let units: Vec<_> = e
            .relay
            .bodies
            .iter()
            .flat_map(|body| body["units"].as_array().unwrap())
            .collect();
        assert!(units.len() > 1);
        let next = units[0]["revision"].as_u64().unwrap();
        assert!(next > revision);
        assert_eq!(units[0]["pieces"], units.len());
        for piece in units {
            assert_eq!(piece["revision"], next);
            assert_eq!(piece["names_withheld"], true);
            assert!(!piece.to_string().contains("tool_000"));
        }
    }
}

#[test]
fn damaged_later_shard_bounds_mask_retries_without_touching_receipts() {
    for existing in [false, true] {
        let mut e = Example::new(|_| {});
        e.relay.status = 500;
        if existing {
            e.pass(true);
        } else {
            e.run(false);
        }
        let path = scope_path(&e.dir, SOURCE, SCOPE);
        let ack = ack_path(&e.dir, SOURCE, SCOPE);
        let read_receipt = || match fs::read(&ack) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => panic!("{err}"),
        };
        let receipt = read_receipt();
        assert_eq!(receipt.is_some(), existing);
        let mut scope = super::super::scope::load_scope(&path, SOURCE, SCOPE)
            .unwrap()
            .unwrap();
        let other = (0..100)
            .map(|i| format!("absent-{i}.jsonl"))
            .find(|name| shard_id(name) != shard_id(KEY))
            .unwrap();
        assert!(!e.dir.join(KEY).exists() && !e.dir.join(&other).exists());
        let id = shard_id(&other);
        let (_, state) = counted();
        scope.files.insert(other, checkpoint(&state));
        scope.save_shard(&path, id, 1, |_, _| {}).unwrap();
        save_scope(&path, SOURCE, &scope, &mut 0).unwrap();
        let first = path.with_extension(format!("s{:03}.1.zst", id.min(shard_id(KEY))));
        let healthy = std::fs::read(&first).unwrap();
        let last = path.with_extension(format!("s{:03}.1.zst", id.max(shard_id(KEY))));
        let original = fs::read(&last).unwrap();
        fs::write(&last, b"damaged").unwrap();
        let files = || super::super::scope::scope_files(&path).len();
        let initial = files();
        e.relay.live.as_mut().unwrap().labels_on_since = None;
        let mut published = None;
        for attempt in 0..5 {
            let stats = e.run(false);
            assert_eq!(stats.windows["shard_failed"], 1);
            assert!(!stats.windows.contains_key("scope_failed"));
            assert_eq!(files(), initial);
            assert_eq!(fs::read(&last).unwrap(), b"damaged");
            assert_eq!(read_receipt(), receipt);
            assert_eq!(e.relay.bodies.len(), attempt + 2);
            let units = e.relay.bodies.last().unwrap()["units"].as_array().unwrap();
            assert_eq!(units.len(), 1);
            assert_eq!(units[0]["names_withheld"], true);
            assert!(e.index.owed_windows.contains(SCOPE));

            // The healthy mask publishes once. Retries create no extra versions.
            let current = fs::read(&path).unwrap();
            assert_eq!(*published.get_or_insert_with(|| current.clone()), current);
            let saved = super::super::scope::load_scope(&path, SOURCE, SCOPE)
                .unwrap()
                .unwrap();
            let good = id.min(shard_id(KEY));
            let generation = saved.shards[&good].generation;
            assert!(generation > 1);
            assert_ne!(
                fs::read(path.with_extension(format!("s{good:03}.{generation}.zst"))).unwrap(),
                healthy
            );
            assert_eq!(saved.shards[&id.max(shard_id(KEY))].generation, 1);
        }
        e.relay.status = 200;
        assert_eq!(e.run(false).windows["stored"], 1);
        assert_eq!(
            e.index.owed_shards[SCOPE],
            BTreeSet::from([id.max(shard_id(KEY))])
        );
        fs::write(last, original).unwrap();
        assert_eq!(e.run(false).windows["stored"], 1);
        assert!(!e.index.owed_windows.contains(SCOPE));
    }
}

#[test]
fn damaged_scope_does_not_block_healthy_debt_or_prune_receipts() {
    let mut e = Example::new(|_| {});
    let (_, state) = counted();
    let id = "broken";
    rewrite_scope(&mut e, id, &state);
    let path = scope_path(&e.dir, SOURCE, id);
    let shard = path.with_extension(format!("s{:03}.1.zst", shard_id(KEY)));
    std::fs::write(shard, b"damaged").unwrap();
    let file = ack_path(&e.dir, SOURCE, id);
    let mut ack = UploadAck::default();
    ack.windows.insert("prior".into(), Receipt::default());
    ack.save(&file).unwrap();
    let bytes = std::fs::read(&file).unwrap();
    let stats = e.run(false);
    assert_eq!(stats.windows["scopes_loaded"], 2);
    assert_eq!(stats.windows["shard_failed"], 1);
    assert_eq!(std::fs::read(file).unwrap(), bytes);
    assert_eq!(e.relay.bodies.len(), 1);
    assert_eq!(e.run(false).windows["scopes_loaded"], 1);
    assert!(e.index.owed_windows.contains(id));
    assert!(!e.index.owed_windows.contains(SCOPE));
}

// Keep the real clock from adding unrelated writes during synthetic retries.
fn hold_clock_above_passes(dir: &Path) {
    let ahead = OffsetDateTime::now_utc() + time::Duration::days(1);
    write_json(
        &dir.join(CLOCK_FILE),
        &ClockMark {
            nanos: ahead.unix_timestamp_nanos().try_into().unwrap(),
        },
    )
    .unwrap();
}

#[test]
fn counted_writes_match_atomic_bytes_on_retry_and_refresh() {
    let mut e = Example::new(|_| {});
    hold_clock_above_passes(&e.dir);
    e.relay.status = 500;
    for pass in 0..4 {
        if pass == 2 {
            e.now += time::Duration::days(8);
        }
        if pass == 3 {
            e.relay.status = 200;
        }
        if pass == 1 {
            marker::assert_marker_only(&mut e);
            continue;
        }
        let before = super::super::checkpoint::IO_BYTES.with(|io| io.get().1);
        let stats = e.execute(false, Some(true)).0;
        let after = super::super::checkpoint::IO_BYTES.with(|io| io.get().1);
        assert_eq!(stats.state_bytes, after - before);
        assert!(stats.state_bytes > 0);
        assert_eq!(stats.session_writes.frozen_uncompressed, 0);
        assert_eq!(stats.session_writes.ack_packed > 0, pass == 3);
        assert_eq!(stats.session_writes.receipts_uncompressed > 0, pass == 3);
    }
    assert!(!e.run(false).windows.contains_key("scopes_loaded"));
}

#[test]
fn fresh_worker_retries_owed_scope_without_source() {
    use super::super::harvest::{index_path, run_source};
    let mut e = Example::new(|_| {});
    e.relay.status = 500;
    e.pass(true);
    assert!(e.index.owed_windows.contains(SCOPE));
    let path = index_path(&e.dir, SOURCE);
    write_json(&path, &e.index).unwrap();
    e.relay.status = 200;
    let mut run = Run {
        roster: None,
        clock: &Default::default(),
        state_dir: e.dir.to_path_buf(),
        now: e.now,
        deadline: Instant::now() + Duration::from_secs(60),
        resolver: &mut GitScopeResolver,
        repair_left: 0,
        repair_budget: 0,
        large_turn: None,
        large_set_aside: None,
        start_verdicts: crate::snapshots::start_verdict_store::load(&e.dir, "synthetic", 0),
    };
    let target = UploadTarget {
        uploader: &mut e.relay,
        machine_id: "test-machine",
        destination: "test-device",
        policy: Default::default(),
        details_enabled: true,
        names_withheld: false,
        labels_switched: crate::snapshot_client::LabelsSwitch::Never,
        account_since: None,
        start: None,
    };
    let stats = run_source(&mut run, SOURCE, &[], Some(target), None);
    assert_eq!(stats.files_read, 0);
    assert_eq!(stats.windows["scopes_loaded"], 1);
    assert_eq!(e.relay.bodies.len(), 2);
    marker::assert_retry(&e.relay.bodies[0], &e.relay.bodies[1]);
    assert!(read_json::<Index>(&path)
        .unwrap()
        .unwrap()
        .owed_windows
        .is_empty());
}

#[test]
fn failed_fence_reloads_only_prior_counts_and_applies_erase() {
    let e = Example::new(|_| {});
    let path = scope_path(&e.dir, SOURCE, SCOPE);
    let id = shard_id(KEY);
    let mut scope = super::super::scope::load_scope(&path, SOURCE, SCOPE)
        .unwrap()
        .unwrap();
    let prior = scope.shards.clone();
    scope.load_shard(&path, id).unwrap();
    let cp = scope.files.get_mut(KEY).unwrap();
    let mut second = cp.parse.counts[0].clone();
    second.destination = "b".into();
    cp.parse.counts.push(second);
    cp.parse.cache_counted.insert("prior".into());
    scope.save_shard(&path, id, 2, |_, _| {}).unwrap();
    let original = scope.shards.clone();
    let cp = scope.files.get_mut(KEY).unwrap();
    cp.offset = 120;
    cp.parse.cache_counted.insert("discarded".into());
    cp.parse
        .skill_links
        .insert("call".into(), "Skill/demo".into());
    cp.parse.counts[1].units.get_mut(&10).unwrap().1.head[0] = 4;
    scope.save_shard(&path, id, 3, |_, _| {}).unwrap();
    logout(&e.dir);
    let run = Run {
        roster: None,
        clock: &Default::default(),
        state_dir: e.dir.to_path_buf(),
        now: e.now,
        deadline: Instant::now() + Duration::from_secs(60),
        resolver: &mut GitScopeResolver,
        repair_left: 0,
        repair_budget: 0,
        large_turn: None,
        large_set_aside: None,
        start_verdicts: crate::snapshots::start_verdict_store::load(&e.dir, "synthetic", 0),
    };
    let mut stats = SourceStats::default();
    let guard = e
        .index
        .gate
        .fence_commit(
            &run,
            SOURCE,
            &mut scope,
            &path,
            3,
            Some(original),
            &mut stats,
        )
        .unwrap()
        .unwrap();
    scope.load_shard(&path, id).unwrap();
    let cp = &scope.files[KEY];
    assert_eq!(cp.offset, 120);
    assert!(cp.parse.cache_counted.is_empty());
    assert!(cp.parse.skill_links.is_empty());
    assert_eq!(cp.parse.counts.len(), 1);
    assert_eq!(cp.parse.counts[0].destination, "b");
    assert_eq!(cp.parse.counts[0].units[&10].1.head[0], 1);
    assert!(stats.state_bytes > 0);
    let packed = fs::metadata(path.with_extension(format!("s{id:03}.3.zst")))
        .unwrap()
        .len();
    let counts = serde_json::to_vec(&cp.parse.counts).unwrap().len();
    assert_eq!(stats.session_days(SOURCE), format!(
        "session_days source=Claude feature_bytes={packed} counts_shared_uncompressed=0 session_shards={packed} frozen_uncompressed=0 receipts_uncompressed=0 install=0 clock=0 state_bytes={packed} counts_all_uncompressed={counts} ack_packed=0 upload_cpu_ms=0 counted_bytes=0 read_cpu_ms_est=0.000 counts={{}}"
    ));
    drop(guard);
    std::fs::remove_file(path.with_extension(format!("s{id:03}.1.zst"))).unwrap();
    assert!(e
        .index
        .gate
        .fence_commit(&run, SOURCE, &mut scope, &path, 3, Some(prior), &mut stats)
        .is_none());
}

#[test]
fn inaccessible_ack_isolated_from_next_scope() {
    let mut e = Example::new(|_| {});
    let (_, state) = counted();
    rewrite_scope(&mut e, "blocked", &state);
    let file = ack_path(&e.dir, SOURCE, "blocked");
    std::fs::create_dir(&file).unwrap();
    let stats = e.run(false);
    assert_eq!(stats.windows["scope_failed"], 1);
    assert!(file.is_dir());
    assert_eq!(e.relay.bodies.len(), 1);
    assert_eq!(e.index.owed_windows.len(), 1);
    assert!(e.index.owed_windows.contains("blocked"));
}

#[test]
fn both_logout_writes_failed_counts_failure_and_leaves_old_debt() {
    let mut e = Example::new(|_| {});
    let path = install_path(&e.dir, SOURCE.label());
    let before = CREDENTIAL_FENCE_FAILED.load(Ordering::Relaxed);
    let mut attempts = 0;
    update_install(&path, true, false, Some("a"), |_, _| {
        attempts += 1;
        Err(std::io::Error::other("storage unavailable"))
    });
    assert_eq!(attempts, 2);
    assert!(CREDENTIAL_FENCE_FAILED.load(Ordering::Relaxed) > before);
    e.pass(false);
    assert_eq!(e.relay.bodies.len(), 1);
    assert_eq!(e.relay.bodies[0]["units"][0]["requests"], 1);
}

#[test]
fn sender_mask_survives_ack_loss_and_a_return_to_the_original_stamp() {
    let mut e = Example::new(|record| {
        record
            .units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1));
    });
    e.relay.status = 500;
    e.relay.live.as_mut().unwrap().labels_on_since = None;
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 1);
    std::fs::remove_file(ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
    e.relay.live = Some(hint("a", 12));
    e.relay.status = 200;
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 2);
    for body in &e.relay.bodies {
        assert_eq!(body["units"][0]["tools"], json!([["other", 7, 1]]));
        assert_eq!(body["units"][0]["names_withheld"], true);
    }
}

#[test]
fn legacy_confirmation_uses_load_time_once_and_masks_existing_names() {
    let mut e = Example::new(|r| {
        r.labels_confirmed_at = None;
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("old_name".into(), 7, 1));
    });
    let path = install_path(&e.dir, SOURCE.label());
    let mut saved = read_json::<InstallRecord>(&path).unwrap().unwrap();
    saved.gate.labels_confirmed_at = None;
    write_json(&e.dir.join(CLOCK_FILE), &ClockMark { nanos: 1 }).unwrap();
    write_json(&path, &saved).unwrap();
    let start = OffsetDateTime::now_utc().unix_timestamp_nanos();
    e.relay.live = None;
    e.pass(false);
    let confirmed = e.index.gate.labels_confirmed_at.unwrap();
    let migrated = read_json::<InstallRecord>(&path).unwrap().unwrap();
    assert_eq!(migrated.gate.labels_confirmed_at, Some(confirmed));
    assert!(saved_mark(&e.dir) >= confirmed);
    assert!(
        (start..=OffsetDateTime::now_utc().unix_timestamp_nanos()).contains(&i128::from(confirmed))
    );
    assert!(e.relay.bodies.is_empty());
    e.relay.live = Some(hint("a", 12));
    e.pass(false);
    assert_eq!(e.index.gate.labels_confirmed_at, Some(confirmed));
    let unit = &e.relay.bodies[0]["units"][0];
    assert_eq!(unit["names_withheld"], true);
    assert_eq!(unit["tools"], json!([["other", 7, 1]]));
}

#[test]
fn new_local_confirmation_of_same_server_time_permanently_masks_record() {
    let (mut index, mut state) = counted();
    let original = index.gate.clone();
    index.gate.observe(
        Hint {
            labels_on_since: None,
            ..hint("a", 12)
        },
        2,
    );
    index.gate.observe(hint("a", 12), 3);
    assert_eq!(index.gate.current, original.current);
    assert!(state.counts[0].apply_labels(&index.gate));
    assert!(state.counts[0].withheld);
    assert_eq!(state.counts[0].labels_confirmed_at, Some(3));
    assert!(state.counts[0].apply_labels(&original));
    assert!(state.counts[0].withheld);
}

#[test]
fn older_install_acquires_one_durable_era() {
    let mut e = Example::new(|_| {});
    let path = install_path(&e.dir, SOURCE.label());
    write_json(
        &path,
        &json!({"schema":super::super::STATE_SCHEMA,"cutoff":34}),
    )
    .unwrap();
    e.pass(false);
    let saved = read_json::<InstallRecord>(&path).unwrap().unwrap();
    assert_eq!(saved.cutoff, 34);
    assert!(saved.gate.era.is_some());
    assert_eq!(saved.gate.era, e.index.gate.era);
    e.pass(false);
    assert_eq!(saved.gate.era, e.index.gate.era);
}

#[test]
fn masking_pending_definitions_keeps_sizes_and_loads() {
    let (mut index, mut state) = enabled();
    state.counts[0]
        .window
        .as_mut()
        .unwrap()
        .tool_list([("first_private".into(), 20), ("second_private".into(), 30)]);
    let mut state = save(&mut state, 1, 30);
    index.gate.observe(
        Hint {
            labels_on_since: None,
            ..hint("a", 12)
        },
        2,
    );
    index
        .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    let mut state = save(&mut state, 2, 60);
    index
        .begin_counts(&mut state, Mode::Forward, 60, 90, None, 3, 102)
        .unwrap();
    let mut compacted = state.clone();
    with_sink(|out| out.compacted(&mut compacted, false, None, None));
    compacted.counts[0]
        .window
        .as_mut()
        .unwrap()
        .tool_list([("other".into(), 70)]);
    request(&mut compacted, 10);
    let compacted = save(&mut compacted, 3, 90);
    assert_eq!(
        compacted.counts[0].units[&10].1.tools,
        vec![("other".into(), 70, 1)]
    );

    request(&mut state, 10);
    let mut state = save(&mut state, 3, 90);
    assert_eq!(
        state.counts[0].units[&10].1.tools,
        vec![("other".into(), 50, 2)]
    );
    index
        .begin_counts(&mut state, Mode::Forward, 90, 120, None, 4, 103)
        .unwrap();
    state.counts[0].window.as_mut().unwrap().listed(
        aggregate::stable_hash(b"first_private"),
        "other".into(),
        25,
    );
    request(&mut state, 10);
    let state = save(&mut state, 4, 120);
    assert_eq!(
        state.counts[0].units[&10].1.tools,
        vec![("other".into(), 55, 2)]
    );
}

#[test]
fn failed_presend_hint_cannot_freeze_names_from_the_start_hint() {
    let mut e = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1));
    });
    e.index.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp();
    e.index.gate.fresh_hint = true;
    e.index.window_check = Some((e.index.gate.epoch, e.index.gate.checked_at));
    e.index.window_check_era = e.index.gate.era;
    e.relay.live = None;
    e.run(false);
    assert!(e.ack().windows.is_empty());
    assert!(e.relay.bodies.is_empty());
    e.relay.live = Some(Hint {
        labels_on_since: Some(1),
        ..hint("a", 12)
    });
    e.pass(true);
    assert_eq!(
        e.relay.bodies[0]["units"][0]["tools"],
        json!([["other", 7, 1]])
    );
}

mod skills_cache;
