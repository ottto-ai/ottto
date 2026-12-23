//! Claude Code history written into its transcript again: the replayed
//! requests are counted in `replay_suspect_requests`, and nothing else in the
//! reading changes.

use super::*;

/// RFC 3339 time `minutes` after 10:00 on 2026-10-01.
fn at(minutes: i64) -> String {
    let start = OffsetDateTime::parse(
        "2026-10-01T10:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    (start + time::Duration::minutes(minutes))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn user(n: u32, minutes: i64) -> Value {
    json!({"type":"user","uuid":format!("u{n}"),"sessionId":"s1","timestamp":at(minutes),
        "message":{"role":"user","content":format!("prompt {n}")}})
}

/// One request: an assistant line with message id `m{n}`.
fn reply(n: u32, minutes: i64) -> Value {
    json!({"type":"assistant","uuid":format!("a{n}"),"sessionId":"s1","timestamp":at(minutes),
        "message":{"id":format!("m{n}"),"role":"assistant","content":[{"type":"text","text":format!("answer {n}")}]}})
}

/// A second line of the same response (same message id).
fn reply_part(n: u32, minutes: i64) -> Value {
    json!({"type":"assistant","uuid":format!("a{n}-2"),"sessionId":"s1","timestamp":at(minutes),
        "message":{"id":format!("m{n}"),"role":"assistant","content":[{"type":"text","text":"more"}]}})
}

/// Turns `first..=last`, a minute apart from `start`.
fn turns(first: u32, last: u32, start: i64) -> Vec<Value> {
    (first..=last)
        .flat_map(|n| {
            let minute = start + i64::from(n - first);
            [user(n, minute), reply(n, minute)]
        })
        .collect()
}

fn write(name: &str, records: &[Value]) -> (PathBuf, PathBuf) {
    let dir = scratch(name);
    let path = dir.join("s1.jsonl");
    write_records(&path, records);
    (dir, path)
}

/// Reading of `records` whole, and in two pieces at every line end.
fn counts(name: &str, records: &[Value]) -> (Reading, Vec<u64>) {
    let (dir, path) = write(name, records);
    let whole = read_whole(Source::Claude, &[&path]);
    let pieces = cut_points(&path)
        .into_iter()
        .map(|cut| {
            let mut split = Reading::default();
            split.read(Source::Claude, &path, 1, &[cut]);
            assert_eq!(split.agg, whole.agg, "cut at {cut}");
            split.stats.replay_suspect_requests
        })
        .collect();
    let _ = fs::remove_dir_all(dir);
    (whole, pieces)
}

#[test]
fn a_replayed_block_is_counted_once_in_any_split() {
    // Turns 1-3 at 10:00, turn 4 at 13:00, then turns 1-3 written again with
    // their old ids and times, then turn 5.
    let mut records = turns(1, 3, 0);
    records.extend(turns(4, 4, 180));
    records.extend(turns(1, 3, 0));
    records.extend(turns(5, 5, 181));
    let (whole, pieces) = counts("composition-replay-block", &records);
    assert_eq!(whole.stats.replay_suspect_requests, 3);
    // A read that starts inside or after the block finds the newest time in
    // the bytes before it (here all within the tail read), nothing saved.
    assert!(pieces.iter().all(|count| *count == 3), "{pieces:?}");

    // The composition totals are those of the same lines read as they are:
    // the count changes nothing.
    let (dir, path) = write("composition-replay-block-rows", &records);
    let mut every_line = Reading::default();
    every_line.read(Source::Claude, &path, 1, &cut_points(&path));
    assert_eq!(every_line.agg, whole.agg);
    assert_eq!(every_line.stats.replay_suspect_requests, 3);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn replayed_rendering_keeps_its_weight_and_file_order_across_cuts() {
    let records = [
        reply(1, 180),
        json!({"type":"attachment","timestamp":at(1),
            "attachment":{"type":"environment","content":"x"},
            "rendered":[{"content":"visible"}]}),
        reply(2, 1),
        json!({"type":"attachment","timestamp":at(181),
            "attachment":{"type":"hook_cancelled","command":"stop"}}),
        reply(3, 181),
    ];
    let (whole, pieces) = counts("composition-replay-rendered", &records);
    assert_eq!(whole.stats.replay_suspect_requests, 1);
    assert!(pieces.iter().all(|count| *count == 1));
    assert_eq!(whole.stats.classifier_skipped, 1);
    assert_eq!(total_tokens(&whole.agg), 2);
}

#[test]
fn a_read_starting_inside_a_long_block_counts_a_lower_bound() {
    // Replayed turns of about 2 KB each: a read that starts after the second
    // of them sees only replayed times in the tail before it, so the third is
    // not counted there. The first two already were.
    let big = |n: u32, minutes: i64| -> Vec<Value> {
        let mut reply = reply(n, minutes);
        reply["message"]["content"][0]["text"] = json!("x".repeat(2000));
        vec![user(n, minutes), reply]
    };
    let mut records: Vec<Value> = (1..=3).flat_map(|n| big(n, i64::from(n))).collect();
    records.extend(turns(4, 4, 180));
    let replayed_from = body(&records).len() as u64;
    records.extend((1..=3).flat_map(|n| big(n, i64::from(n))));
    let (dir, path) = write("composition-replay-long-block", &records);
    let whole = read_whole(Source::Claude, &[&path]);
    assert_eq!(whole.stats.replay_suspect_requests, 3);
    let cut = replayed_from + body(&big(1, 1)).len() as u64 + body(&big(2, 2)).len() as u64;
    let mut split = Reading::default();
    split.read(Source::Claude, &path, 1, &[cut]);
    assert_eq!(split.agg, whole.agg);
    assert_eq!(split.stats.replay_suspect_requests, 2);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_session_resumed_days_later_is_not_counted() {
    let mut records = turns(1, 3, 0);
    records.extend(turns(4, 6, 3 * 24 * 60));
    let (whole, pieces) = counts("composition-replay-resumed", &records);
    assert_eq!(whole.stats.replay_suspect_requests, 0);
    assert!(pieces.iter().all(|count| *count == 0));
}

#[test]
fn late_lines_that_are_not_new_requests_are_not_counted() {
    let mut records = turns(1, 2, 0);
    records.extend(turns(3, 3, 180));
    // A user line (a queued prompt, hook output) written hours late.
    records.push(user(9, 10));
    // A later line of the response just counted, with an old time.
    records.push(reply_part(3, 10));
    // A request only minutes out of order.
    records.extend(turns(4, 4, 170));
    let (whole, pieces) = counts("composition-replay-late-lines", &records);
    assert_eq!(whole.stats.replay_suspect_requests, 0);
    assert!(pieces.iter().all(|count| *count == 0));
}

#[test]
fn copied_history_is_not_counted() {
    // Lines copied from an earlier transcript keep their old times; then the
    // session's own turns.
    let mut records = turns(1, 3, 0);
    records.extend(turns(4, 5, 24 * 60));
    let (dir, path) = write("composition-replay-copied", &records);
    let mut reading = Reading::default();
    let born = OffsetDateTime::parse(
        &at(24 * 60 - 5),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp();
    reading.copied_before.insert(1, born);
    reading.read(Source::Claude, &path, 1, &[]);
    assert_eq!(reading.stats.replay_suspect_requests, 0);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_run_counts_a_block_written_again_after_its_checkpoint() {
    // Only active session-day counting reads the overlap at a checkpoint.
    let mut uploader = counting::enabled();
    let env = Env::new("composition-v2-replay-run");
    let now = base_now();
    let day = now.date();
    let cwd = env.cwd();
    let path = env.root.join("p/s.jsonl");
    let late = |n: u32| -> Vec<Value> {
        claude_turn(&cwd, day, n)
            .into_iter()
            .map(|mut record| {
                record["timestamp"] = json!(format!(
                    "{}T03:00:{:02}Z",
                    super::super::super::measure::date_ymd(day),
                    n
                ));
                record
            })
            .collect()
    };
    let mut first = claude_turn(&cwd, day, 1);
    first.extend(claude_turn(&cwd, day, 2));
    first.extend(late(3));
    write_records(&path, &first);
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(stats.lines.replay_suspect_requests, 0);

    // A later run: turns 1 and 2 written again with their 00:00 times.
    let checkpoint = fs::metadata(&path).unwrap().len();
    append_records(&path, &claude_turn(&cwd, day, 1));
    append_records(&path, &claude_turn(&cwd, day, 2));
    let before = env.scope(Source::Claude).agg;
    let stats = env.run(
        Source::Claude,
        now + time::Duration::hours(1),
        Some(&mut uploader),
    );
    assert_eq!(
        (
            stats.lines.replay_suspect_requests,
            stats.replay_suspect_reread
        ),
        (2, 0)
    );
    // The newest time came from the checkpoint's tail bytes, counted as
    // head bytes read.
    assert_eq!(stats.bytes_head, checkpoint.min(4096));
    assert_ne!(env.scope(Source::Claude).agg, before);

    // A real new turn: nothing counted.
    append_records(&path, &late(4));
    let stats = env.run(
        Source::Claude,
        now + time::Duration::hours(2),
        Some(&mut uploader),
    );
    assert_eq!(stats.lines.replay_suspect_requests, 0);
    env.cleanup();
}

#[test]
fn a_full_re_read_counts_old_replays_apart_from_new_ones() {
    // A re-read of old history is not a new event: what a full read finds
    // goes to `replay_suspect_reread`, never to the alarmed count.
    let env = Env::new("composition-v2-replay-reread");
    let now = base_now();
    let day = now.date();
    let cwd = env.cwd();
    let path = env.root.join("p/s.jsonl");
    let late = |n: u32| -> Vec<Value> {
        claude_turn(&cwd, day, n)
            .into_iter()
            .map(|mut record| {
                record["timestamp"] = json!(format!(
                    "{}T03:00:{:02}Z",
                    super::super::super::measure::date_ymd(day),
                    n
                ));
                record
            })
            .collect()
    };
    write_records(&path, &claude_turn(&cwd, day, 1));
    env.run(Source::Claude, now, None);

    // The file rewritten in place (a new inode), holding a replayed block.
    // Other first bytes, so the checkpoint's fingerprints no longer match.
    let mut records = claude_turn(&cwd, day, 7);
    records.extend(claude_turn(&cwd, day, 8));
    records.extend(late(3));
    records.extend(claude_turn(&cwd, day, 7));
    records.extend(claude_turn(&cwd, day, 8));
    let replacement = env.root.join("p/s.tmp");
    write_records(&replacement, &records);
    fs::rename(&replacement, &path).unwrap();
    let stats = env.run(Source::Claude, now + time::Duration::hours(1), None);
    assert_eq!(stats.bytes_repair, fs::metadata(&path).unwrap().len());
    assert_eq!(
        (
            stats.lines.replay_suspect_requests,
            stats.replay_suspect_reread
        ),
        (0, 2)
    );
    env.cleanup();
}
