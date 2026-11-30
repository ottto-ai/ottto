//! The parity fixtures' one-read results, frozen as JSON values.
use super::*;

/// The Codex fixtures the parity tests read, by file name.
pub(super) fn codex_parity_fixtures() -> Vec<(&'static str, Vec<Value>)> {
    vec![
        ("codex", codex_sess()),
        (
            "mcp",
            vec![
                json!({"type":"session_meta","payload":{"id":"cmcp"}}),
                json!({"type":"response_item","payload":{"type":"mcp_tool_call_end",
                    "invocation":{"server":"chrome_devtools","tool":"take_snapshot"},
                    "result":{"Ok":{"content":[{"type":"text","text":"DOMDATA!!"}]}}}}),
                json!({"type":"response_item","payload":{"type":"function_call","name":"exec","call_id":"k1","arguments":"{}"}}),
                json!({"type":"response_item","payload":{"type":"function_call_output","call_id":"k1","output":"SH"}}),
                json!({"type":"response_item","payload":{"type":"web_search_end","query":"q"}}),
            ],
        ),
        (
            "user",
            vec![
                json!({"type":"session_meta","payload":{"id":"cuser"}}),
                json!({"type":"response_item","payload":{"type":"message","role":"user",
                    "content":[{"type":"input_text","text":"# AGENTS.md instructions for /repo"},
                        {"type":"input_text","text":"typed"},{"type":"input_image","image_url":"x"}],
                    "internal_chat_message_metadata_passthrough":{"content_item_kinds":["agents_md.instructions","user.text","user.image"]}}}),
                json!({"type":"response_item","payload":{"type":"message","role":"user","content":[
                    {"type":"input_text","text":"<environment_context>x</environment_context>"},
                    {"type":"input_text","text":"please"}]}}),
                json!({"type":"response_item","payload":{"type":"agent_message","content":[]}}),
            ],
        ),
        (
            "ordinal-fork",
            vec![
                json!({"type":"session_meta","ordinal":0,"payload":{"id":"child","forked_from_id":"parent","thread_source":"subagent","subagent_history_start_ordinal":4}}),
                json!({"type":"session_meta","ordinal":1,"payload":{"id":"parent"}}),
                json!({"type":"response_item","ordinal":2,"payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"COPIEDDV"}]}}),
                json!({"type":"response_item","ordinal":3,"payload":{"type":"agent_message","content":[]}}),
                json!({"type":"response_item","ordinal":4,"payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"OWNDEVXX"}]}}),
                json!({"type":"response_item","ordinal":5,"payload":{"type":"agent_message","content":[]}}),
            ],
        ),
        (
            "legacy-fork",
            vec![
                json!({"type":"session_meta","payload":{"id":"legacy","forked_from_id":"parent","thread_source":"subagent"}}),
                json!({"type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"COPIEDDV"}]}}),
                json!({"type":"response_item","payload":{"type":"agent_message","content":[]}}),
                json!({"type":"inter_agent_communication_metadata","payload":{"trigger_turn":true}}),
                json!({"type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"OWNDEVXX"}]}}),
                json!({"type":"response_item","payload":{"type":"agent_message","content":[]}}),
            ],
        ),
        (
            "user-fork",
            vec![
                json!({"type":"session_meta","payload":{"id":"userfork","forked_from_id":"parent","thread_source":"user"}}),
                json!({"type":"response_item","payload":{"type":"message","role":"developer","content":[{"type":"input_text","text":"OWNDEVXX"}]}}),
                json!({"type":"response_item","payload":{"type":"agent_message","content":[]}}),
            ],
        ),
    ]
}

// Frozen readings, as `reading_json` writes them. A row is
// `[day, kind, events, tokens, residency, images]` in key order, and day
// 2461241 is the Julian day of 2026-07-19, the fixtures' date.

/// sess_a, sess_b and sess_c read together.
const CLAUDE_SESS_ABC: &str = r#"{"files":{"/Users/x/.claude/projects/-p/memory/MEMORY.md":[1,2],"/proj/app/main.py":[1,2],"/proj/docs/readme.md":[1,2],"/proj/efforts.html":[1,2]},"rows":[[2461241,"automatic_additions",6,10,28,0],[2461241,"command_output",2,5,8,0],[2461241,"files_read",4,8,14,0],[2461241,"other_tools",2,3,2,0],[2461241,"web_and_browser",2,1301,1301,1]],"sessions":{"sessA":1307,"sessB":8,"sessC":12}}"#;
const SESS_A: &str = r#"{"files":{"/proj/app/main.py":[1,2]},"rows":[[2461241,"automatic_additions",1,1,4,0],[2461241,"command_output",1,3,6,0],[2461241,"files_read",1,2,6,0],[2461241,"web_and_browser",2,1301,1301,1]],"sessions":{"sessA":1307}}"#;
/// Also sess_b read in two pieces across a stored checkpoint.
const SESS_B: &str = r#"{"files":{"/Users/x/.claude/projects/-p/memory/MEMORY.md":[1,2]},"rows":[[2461241,"automatic_additions",2,3,6,0],[2461241,"command_output",1,2,2,0],[2461241,"files_read",1,2,2,0],[2461241,"other_tools",1,1,0,0]],"sessions":{"sessB":8}}"#;
const SESS_C: &str = r#"{"files":{"/proj/docs/readme.md":[1,2],"/proj/efforts.html":[1,2]},"rows":[[2461241,"automatic_additions",3,6,18,0],[2461241,"files_read",2,4,6,0],[2461241,"other_tools",1,2,2,0]],"sessions":{"sessC":12}}"#;
/// Each of `codex_parity_fixtures`, in its order.
const CODEX: [(&str, &str); 6] = [
    (
        "codex",
        r#"{"files":{},"rows":[[2461241,"automatic_additions",1,3,6,0],[2461241,"other_tools",2,5,5,0],[2461241,"web_and_browser",1,3,0,0]],"sessions":{"codexS":11}}"#,
    ),
    (
        "mcp",
        r#"{"files":{},"rows":[[2461241,"other_tools",1,1,0,0],[2461241,"web_and_browser",2,13,3,0]],"sessions":{"cmcp":14}}"#,
    ),
    (
        "user",
        r#"{"files":{},"rows":[[2461241,"automatic_additions",3,1323,1323,1]],"sessions":{"cuser":1323}}"#,
    ),
    (
        "ordinal-fork",
        r#"{"files":{},"rows":[[2461241,"automatic_additions",1,2,4,0]],"sessions":{"child":2}}"#,
    ),
    (
        "legacy-fork",
        r#"{"files":{},"rows":[[2461241,"automatic_additions",1,2,4,0]],"sessions":{"legacy":2}}"#,
    ),
    ("user-fork", r#"{"files":{},"rows":[],"sessions":{}}"#),
];
/// The copied Claude records read in creation order.
const CLAUDE_COPIES_CREATION_ORDER: &str =
    r#"{"files":{},"rows":[[2461241,"automatic_additions",2,10,15,0]],"sessions":{"A":5,"B":5}}"#;

/// The daily rows, files and sessions of a reading as one JSON value.
fn reading_json(reading: &Reading) -> Value {
    let rows: Vec<Value> = v2_rows(&reading.agg)
        .into_iter()
        .map(|((day, kind), (events, tokens, residency, images))| {
            json!([day, kind, events, tokens, residency, images])
        })
        .collect();
    json!({
        "rows": rows,
        "files": v2_files(&reading.agg),
        "sessions": v2_sessions(&reading.agg),
    })
}

fn assert_frozen(name: &str, reading: &Reading, frozen: &str) {
    let read = reading_json(reading);
    let frozen: Value = serde_json::from_str(frozen).unwrap();
    assert_eq!(read, frozen, "{name} reads {read}");
}

/// Read `path` in two pieces ending at `cut`, passing the parse state
/// between them as the JSON bytes of its stored form.
fn read_through_stored_json(source: Source, path: &Path, cut: u64) -> Reading {
    let mut reading = Reading::default();
    let len = fs::metadata(path).unwrap().len();
    let mut state = new_parse_state(source, path, 0).0;
    let mut offset = 0u64;
    let mut skipping = false;
    let base = Aggregate::default();
    for end in [cut, len] {
        let bytes = serde_json::to_vec(&StoredParse::from_state(&state)).unwrap();
        state = serde_json::from_slice::<StoredParse>(&bytes)
            .unwrap()
            .into_state()
            .unwrap();
        let contribution = reading.contributions.entry(1).or_default();
        let mut out = LineSink {
            sink: Sink {
                base: &base,
                agg: &mut reading.agg,
                contribution,
                window: wide(),
                generation: 1,
            },
            copied_before: None,
            fallback_day: day_of(fallback_date()),
            stats: &mut reading.stats,
            kinds: reading.kinds,
            names: Names::Raw,
        };
        let read = read_lines(
            File::open(path).unwrap(),
            offset,
            end.max(offset),
            skipping,
            source,
            &mut state,
            &mut out,
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap();
        out.sink.session_start(&state.session, state.min_ts);
        offset = read.offset;
        skipping = read.skipping;
    }
    assert_eq!(offset, len, "every complete line is consumed");
    reading
}

/// One read of every parity fixture gives its frozen value, and sess_b read
/// across a stored checkpoint just before its compaction record gives the
/// same. Each fixture also matches the kinds_version 1 reader.
#[test]
fn fixture_readings_match_frozen_values() {
    let dir = scratch("composition-v2-fixture-readings");

    let paths = claude_fixture_paths(&dir);
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    assert_matches_v1(&v1_claude(&refs), &read_whole_v1(Source::Claude, &refs));
    assert_frozen(
        "sess_a, sess_b and sess_c",
        &read_whole(Source::Claude, &refs),
        CLAUDE_SESS_ABC,
    );
    for ((name, frozen), path) in [("sess_a", SESS_A), ("sess_b", SESS_B), ("sess_c", SESS_C)]
        .into_iter()
        .zip(refs.iter().copied())
    {
        assert_frozen(name, &read_whole(Source::Claude, &[path]), frozen);
    }
    // sess_b in two pieces, cut just before its compaction record.
    let cut = body(&sess_b()[..6]).len() as u64;
    let compaction = body(&sess_b()[6..7]);
    assert!(fs::read(refs[1]).unwrap()[cut as usize..].starts_with(compaction.as_bytes()));
    let continued = read_through_stored_json(Source::Claude, refs[1], cut);
    assert_frozen("sess_b continued", &continued, SESS_B);
    assert_eq!(
        continued.agg,
        read_whole(Source::Claude, &[refs[1]]).agg,
        "a stored checkpoint before the compaction changes nothing"
    );

    let fixtures = codex_parity_fixtures();
    assert_eq!(fixtures.len(), CODEX.len());
    for ((name, records), (frozen_name, frozen)) in fixtures.into_iter().zip(CODEX) {
        assert_eq!(name, frozen_name);
        let path = dir.join(format!("{name}.jsonl"));
        write_records(&path, &records);
        assert_matches_v1(&v1_codex(&[&path]), &read_whole_v1(Source::Codex, &[&path]));
        assert_frozen(name, &read_whole(Source::Codex, &[&path]), frozen);
    }

    // Copied Claude records read in creation order.
    let at = |second: u32| format!("2026-07-19T10:{:02}:{:02}Z", second / 60, second % 60);
    let attachment = |uuid: &str, session: &str, second: u32| json!({"type":"attachment","uuid":uuid,"sessionId":session,"timestamp":at(second),"attachment":{"content":"same harness text"}});
    let turn = |uuid: &str, session: &str, id: &str, second: u32| json!({"type":"assistant","uuid":uuid,"sessionId":session,"timestamp":at(second),"message":{"id":id,"content":[]}});
    let original = dir.join("original.jsonl");
    write_records(
        &original,
        &[attachment("u1", "A", 1), turn("u2", "A", "m1", 2)],
    );
    let resumed = dir.join("resumed.jsonl");
    write_records(
        &resumed,
        &[
            attachment("u1", "B", 1),
            turn("u2", "B", "m1", 2),
            attachment("u3", "B", 200),
            turn("u4", "B", "m2", 201),
        ],
    );
    let born = |second: i64| {
        OffsetDateTime::parse(&at(0), &time::format_description::well_known::Rfc3339)
            .unwrap()
            .unix_timestamp()
            + second
    };
    let refs = [original.as_path(), resumed.as_path()];
    let births = [born(0), born(120)];
    let copies = |new: fn() -> Reading| {
        let mut reading = new();
        for (index, path) in refs.iter().enumerate() {
            let id = index as u32 + 1;
            reading
                .copied_before
                .insert(id, births[index] - COPIED_SLACK_SECS);
            reading.read(Source::Claude, path, id, &[]);
        }
        reading
    };
    assert_matches_v1(&v1_claude(&refs), &copies(Reading::v1));
    assert_frozen(
        "copies in creation order",
        &copies(Reading::default),
        CLAUDE_COPIES_CREATION_ORDER,
    );
    fs::remove_dir_all(dir).unwrap();
}
