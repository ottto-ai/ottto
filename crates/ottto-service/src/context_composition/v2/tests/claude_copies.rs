//! Claude copied history and copy keys, by the main reader's rules.
//!
//! A branch or fork stamps each record it copies with `forkedFrom`: such a
//! record adds residency only, whenever the copy was made. A malformed marker
//! is skipped. Workflow agents of different sessions keep separate keys, and
//! a pin stored under an earlier key rule keeps that key.

use super::super::harvest::index_path;
use super::super::scope::{save_scope, shard_id};
use super::*;

fn at(second: u32) -> String {
    format!("2026-07-19T10:{:02}:{:02}Z", second / 60, second % 60)
}

fn born(second: i64) -> i64 {
    OffsetDateTime::parse(&at(0), &time::format_description::well_known::Rfc3339)
        .unwrap()
        .unix_timestamp()
        + second
}

fn attachment(uuid: &str, session: &str, second: u32) -> Value {
    json!({"type":"attachment","uuid":uuid,"sessionId":session,"timestamp":at(second),
        "attachment":{"content":"same harness text"}})
}

fn turn(uuid: &str, session: &str, id: &str, second: u32) -> Value {
    json!({"type":"assistant","uuid":uuid,"sessionId":session,"timestamp":at(second),
        "message":{"id":id,"content":[]}})
}

/// `records` with `marker` set as each record's `forkedFrom`.
fn marked(records: &[Value], marker: &Value) -> Vec<Value> {
    records
        .iter()
        .cloned()
        .map(|mut record| {
            record["forkedFrom"] = marker.clone();
            record
        })
        .collect()
}

/// Rows and session totals of reading `paths`, each born at its second.
fn totals_of(paths: &[(&Path, i64)]) -> (Rows, BTreeMap<String, u64>) {
    let mut reading = Reading::default();
    for (index, (path, birth)) in paths.iter().enumerate() {
        let id = index as u32 + 1;
        reading
            .copied_before
            .insert(id, born(*birth) - COPIED_SLACK_SECS);
        reading.read(Source::Claude, path, id, &[]);
    }
    (v2_rows(&reading.agg), v2_sessions(&reading.agg))
}

/// [regress] Copies a branch or fork made within a minute were counted
/// again; their `forkedFrom` marker now makes them residency only.
#[test]
fn fork_marked_copies_add_residency_only() {
    let dir = scratch("composition-v2-claude-fork-copies");
    let original = dir.join("original.jsonl");
    write_records(
        &original,
        &[attachment("u1", "A", 1), turn("u2", "A", "m1", 2)],
    );
    let copies = [attachment("u1", "B", 1), turn("u2", "B", "m1", 2)];
    let own = [attachment("u3", "B", 200), turn("u4", "B", "m2", 201)];
    // Copies without a marker, made two minutes later: copied by timestamp.
    let resumed = dir.join("resumed.jsonl");
    write_records(&resumed, &[&copies[..], &own[..]].concat());
    let expected = totals_of(&[(&original, 0), (&resumed, 120)]);

    // The same copies made 30 seconds later carry the marker. A `/branch`
    // file also has a `fork-context-ref` line, which adds nothing.
    for marker in [
        json!({"sessionId":"A","messageUuid":"u1"}),
        json!({"session_id":"A","message_uuid":"u1"}),
    ] {
        let forked = dir.join("forked.jsonl");
        let reference = json!({"type":"fork-context-ref","sessionId":"B",
            "parentSessionId":"A","timestamp":at(30)});
        write_records(
            &forked,
            &[vec![reference], marked(&copies, &marker), own.to_vec()].concat(),
        );
        assert_eq!(totals_of(&[(&original, 0), (&forked, 30)]), expected);
    }
    // Without the marker, the same copies inside the slack are B's own.
    assert_ne!(totals_of(&[(&original, 0), (&resumed, 30)]), expected);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn siblings_share_neither_rendering_evidence_nor_copied_weight() {
    let root = scratch("composition-rendered-siblings");
    let a = root.join("PARENT/subagents/agent-alpha.jsonl");
    let b = root.join("PARENT/subagents/agent-beta.jsonl");
    let mut lines = [
        turn("first", "PARENT", "one", 1),
        json!({"type":"attachment","attachment":{"type":"task_reminder","content":"x"},
            "rendered":[{"content":"shown"}]}),
        json!({"type":"attachment","attachment":{"type":"hook_cancelled","command":"stop"}}),
        json!({"type":"attachment","attachment":{"type":"queued_command",
            "prompt":[{"type":"text","text":"work"}]}}),
        turn("last", "PARENT", "two", 2),
    ];
    write_records(&a, &lines);
    lines[1]["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    write_records(&b, &lines);
    for paths in [[a.as_path(), b.as_path()], [b.as_path(), a.as_path()]] {
        let agg = read_whole(Source::Claude, &paths).agg;
        let sessions = v2_sessions(&agg);
        assert_eq!(sessions["PARENT_agent-alpha"], 3);
        assert_eq!(sessions["PARENT_agent-beta"], 2);
        let part = |name| {
            let (_, b) = agg
                .all_parts
                .iter()
                .find(|(slot, _)| slot.part.as_str() == name)
                .unwrap();
            (b.events, b.tokens, b.residency)
        };
        assert_eq!(part("reminders"), (1, 2, 4));
        assert_eq!(part("hook_output"), (1, 1, 1));
        assert_eq!(part("by_agent"), (2, 2, 2));
    }
    fs::remove_dir_all(root).unwrap();
}

/// [behaviour] A record with a malformed fork marker is skipped, counted
/// as a bad line.
#[test]
fn malformed_fork_markers_are_skipped() {
    let dir = scratch("composition-v2-claude-bad-fork-markers");
    let good = [attachment("u1", "B", 100), turn("u2", "B", "m1", 101)];
    let clean = dir.join("clean.jsonl");
    write_records(&clean, &good);
    let bad: Vec<Value> = [
        json!("A"),
        Value::Null,
        json!({"sessionId":"A"}),
        json!({"sessionId":" ","messageUuid":"u1"}),
    ]
    .iter()
    .enumerate()
    .map(|(n, marker)| {
        let mut record = attachment(&format!("bad-{n}"), "B", 150 + n as u32);
        record["forkedFrom"] = marker.clone();
        record
    })
    .collect();
    let mixed = dir.join("mixed.jsonl");
    write_records(&mixed, &[&good[..], &bad[..]].concat());
    let reading = read_whole(Source::Claude, &[&mixed]);
    assert_eq!((reading.stats.bad_lines, reading.stats.lines), (4, 2));
    assert_eq!(
        v2_rows(&reading.agg),
        v2_rows(&read_whole(Source::Claude, &[&clean]).agg)
    );
    fs::remove_dir_all(dir).unwrap();
}

/// Store the pin and checkpoint of `key` under `earlier`, as a build with
/// another key rule wrote them.
fn store_under_earlier_key(env: &Env, key: &str, earlier: &str) {
    let mut index = read_index(&env.state, Source::Claude);
    let pin = index.files.remove(key).unwrap();
    index.files.insert(earlier.to_string(), pin);
    super::super::checkpoint::write_json(&index_path(&env.state, Source::Claude), &index).unwrap();
    let scope_id = sha256_hex(&[env.cwd().as_str()]);
    let path = scope_path(&env.state, Source::Claude, &scope_id);
    let mut scope = load_scope(&path, Source::Claude, &scope_id)
        .unwrap()
        .unwrap();
    scope.load_all_shards(&path).unwrap();
    let checkpoint = scope.files.remove(key).unwrap();
    assert!(scope.files.is_empty());
    scope.files.insert(earlier.to_string(), checkpoint);
    scope.shards.clear();
    let generation = scope.generation;
    scope
        .save_shard(&path, shard_id(earlier), generation, |_, _| {})
        .unwrap();
    save_scope(&path, Source::Claude, &scope, &mut 0).unwrap();
    scope.clean_shards(&path);
}

/// [format] A pin and checkpoint stored under an earlier key rule keep that
/// key: the file is read forward with its parse state, never again from the
/// start. Another session's workflow agent of the same name, which the
/// earlier rule gave the same key so it was never read, gets its own key.
#[test]
fn new_build_reads_previous_writer_index_with_an_earlier_key() {
    let env = Env::new("composition-v2-earlier-copy-key");
    let now = base_now();
    let cwd = env.cwd();
    let path = env
        .root
        .join("p/s/subagents/workflows/wf-test/agent-x.jsonl");
    write_records(&path, &claude_turn(&cwd, now.date(), 1));
    env.run(Source::Claude, now, None);
    // The earlier rule keyed workflow agents by file name alone.
    store_under_earlier_key(&env, "s/agent-x.jsonl", "agent-x.jsonl");

    let second = claude_turn(&cwd, now.date(), 2);
    append_records(&path, &second);
    let other = env
        .root
        .join("p/s2/subagents/workflows/wf-other/agent-x.jsonl");
    // Written on the day of the next scan: its own records, not copies.
    let second_scan = now + time::Duration::days(1);
    write_records(&other, &claude_turn(&cwd, second_scan.date(), 4));
    let stats = env.run(Source::Claude, second_scan, None);
    assert_eq!(
        stats.bytes_new,
        (body(&second).len() as u64) + fs::metadata(&other).unwrap().len()
    );
    assert_eq!(
        (
            stats.bytes_repair,
            stats.dormant_found,
            stats.checkpoint_restarts,
            stats.duplicates
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        v2_rows(&env.scope(Source::Claude).agg),
        whole_rows_of(&[&path, &other])
    );
    let index = read_index(&env.state, Source::Claude);
    let keys: Vec<&str> = index.files.keys().map(String::as_str).collect();
    assert_eq!(keys, ["agent-x.jsonl", "s2/agent-x.jsonl"]);

    let third = claude_turn(&cwd, now.date(), 3);
    append_records(&path, &third);
    let stats = env.run(Source::Claude, now + time::Duration::days(2), None);
    assert_eq!(stats.bytes_new, body(&third).len() as u64);
    assert_eq!(
        v2_rows(&env.scope(Source::Claude).agg),
        whole_rows_of(&[&path, &other])
    );
    env.cleanup();
}

/// [behaviour] Dividing a message from the reminder in front of it moves
/// tokens of the older estimate between kinds and keeps their sum.
#[test]
fn a_divided_message_keeps_the_sum_of_the_older_estimate() {
    let dir = scratch("divided-message");
    let day = fallback_date();
    let tokens = |origin: &str| {
        let mut records = claude_turn("/work/repo", day, 1);
        records.push(
            json!({"type":"user","uuid":"message","sessionId":"s1","cwd":"/work/repo",
            "timestamp":ts(day, 2),"turnOrigin":origin,"message":{"content":[
                {"type":"text","text":"<system-reminder>A notice.</system-reminder>"},
                {"type":"text","text":"Please fix the failing test."}]}}),
        );
        let path = dir.join(format!("{origin}.jsonl"));
        write_records(&path, &records);
        let rows = whole_rows(&path);
        let kind = |kind| rows.get(&(day_of(day), kind)).map_or(0, |row| row.1);
        let total: u64 = rows.values().map(|row| row.1).sum();
        (kind("your_prompts"), total)
    };
    let (whole, divided) = (tokens("unknown"), tokens("human"));
    assert_eq!(whole.0, 0);
    assert!(divided.0 > 0);
    assert_eq!(whole.1, divided.1);
    fs::remove_dir_all(&dir).unwrap();
}
