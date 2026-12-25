//! A result names its tool and file only on the day of its call, by the times
//! on both lines.
use super::*;

/// An add-on call and a file read, both named with `BEFORE`: the lines of the
/// calls, and those of their results.
fn calls(source: Source, env: &Env) -> (Vec<Value>, Vec<Value>) {
    let (cwd, tool, file) = (
        env.cwd(),
        format!("mcp__{BEFORE}__lookup"),
        env.file(&format!("{BEFORE}.md")),
    );
    match source {
        Source::Claude => {
            let line = |kind: &str, id: u32, block: Value| {
                json!({"type":kind,"uuid":format!("{kind}-{id}"),"sessionId":"s1","cwd":cwd,
                    "message":{"id":format!("{kind}-m{id}"),"content":[block]}})
            };
            let call = |id: u32, name: &str, input: Value| {
                let block =
                    json!({"type":"tool_use","id":format!("t{id}"),"name":name,"input":input});
                line("assistant", id, block)
            };
            let result = |id: u32| {
                let block = json!({"type":"tool_result","tool_use_id":format!("t{id}"),
                    "content":"several words of output"});
                line("user", id, block)
            };
            (
                vec![
                    call(1, &tool, json!({})),
                    call(2, "Read", json!({"file_path":file})),
                ],
                vec![result(1), result(2)],
            )
        }
        Source::Codex => {
            let item = |payload: Value| json!({"type":"response_item","payload":payload});
            let call = |id: &str, name: &str, input: Value| {
                item(json!({"type":"function_call","name":name,"call_id":id,
                    "arguments":input.to_string()}))
            };
            let result = |id: &str| {
                item(json!({"type":"function_call_output","call_id":id,
                    "output":"several words of output"}))
            };
            (
                vec![
                    json!({"type":"session_meta","payload":{"id":"c1","cwd":cwd}}),
                    call("c1", &tool, json!({})),
                    call("c2", "exec_command", json!({"cmd":format!("cat {file}")})),
                ],
                vec![result("c1"), result("c2")],
            )
        }
    }
}

fn dated(mut lines: Vec<Value>, n: Option<i64>) -> Vec<Value> {
    for (second, line) in lines.iter_mut().enumerate() {
        if let Some(n) = n {
            line["timestamp"] = json!(ts(day(n).date(), second as u32 + 1));
        }
    }
    lines
}

/// The tokens of day `n`, by category.
fn tokens(body: &Value, n: i64) -> Vec<Value> {
    let date = json!(crate::context_composition::measure::date_ymd(day(n).date()));
    let rows = body["daily_aggregates"].as_array().unwrap().iter();
    rows.filter(|row| row["date"] == date && row["tokens_entered_est"] != 0)
        .map(|row| json!([row["category"], row["tokens_entered_est"]]))
        .collect()
}

fn a_later_result(source: Source) {
    let first = day_of(day(3).date());
    for names in [ALL_DAYS, first] {
        let mut same_day = None;
        // The day of the calls and of their results; None is a line without a
        // time, read on day 3. The calls are saved and loaded in between.
        for (called, answered) in [
            (Some(3), Some(3)),
            (Some(0), Some(3)),
            (Some(2), Some(3)),
            (None, Some(3)),
            (Some(3), None),
            (None, None),
        ] {
            let env = Env::new(&format!("names-day-{}", source.label()));
            let path = transcript(&env, source, "first");
            let mut pass = pass_for("a", &Rc::new(Cell::new("a")));
            pass.names = DailyNames::From(names);
            let (call, result) = calls(source, &env);
            write_records(&path, &dated(call, called));
            run_pass(&env, source, called.unwrap_or(3), "device-a", &mut pass);
            append_records(&path, &dated(result, answered));
            run_pass(&env, source, 3, "device-a", &mut pass);
            let body = &pass.sent.last().unwrap().body;
            let tokens = tokens(body, 3);
            assert!(!tokens.is_empty());
            let named = called.is_some() && called == answered;
            for list in ["tools", "parts", "top_files_7d"] {
                let has = body[list].to_string().contains(BEFORE);
                // A file list goes by name once every day in it may.
                let named = named && (list != "top_files_7d" || names == ALL_DAYS);
                assert_eq!(has, named, "{called:?} {answered:?} {list}: {body}");
            }
            assert_eq!(body.to_string().contains(BEFORE), named, "{body}");
            assert_eq!(&tokens, same_day.get_or_insert(tokens.clone()));
            env.cleanup();
        }
    }
}

#[test]
fn a_claude_result_on_a_later_day_counts_without_its_calls_name() {
    a_later_result(Source::Claude);
}

#[test]
fn a_codex_result_on_a_later_day_counts_without_its_calls_name() {
    a_later_result(Source::Codex);
}

/// Codex logs what ran inside a call on a line of its own.
#[test]
fn an_item_from_another_day_leaves_its_call_without_names() {
    for inside in [Some(3), Some(2), None] {
        let env = Env::new("names-day-item");
        let mut pass = pass_for("a", &Rc::new(Cell::new("a")));
        let call = json!({"type":"response_item","payload":{"type":"custom_tool_call",
            "name":"exec","call_id":"c1","input":"run()"}});
        let item = json!({"type":"event_msg","payload":{"type":"item_completed","item":{
            "type":"McpToolCall","server":BEFORE,"tool":"lookup",
            "result":{"content":[{"type":"text","text":"several words"}]}}}});
        let result = json!({"type":"response_item","payload":{"type":"custom_tool_call_output",
            "call_id":"c1","output":"several words"}});
        let meta = json!({"type":"session_meta","payload":{"id":"c1","cwd":env.cwd()}});
        let mut lines = dated(vec![meta, call], Some(3));
        lines.extend(dated(vec![item], inside));
        lines.extend(dated(vec![result], Some(3)));
        write_records(&transcript(&env, Source::Codex, "first"), &lines);
        run_pass(&env, Source::Codex, 3, "device-a", &mut pass);
        let body = &pass.sent.last().unwrap().body;
        assert!(!tokens(body, 3).is_empty());
        assert_eq!(
            body.to_string().contains(BEFORE),
            inside == Some(3),
            "{body}"
        );
        env.cleanup();
    }
}

/// Two calls on day 3 that name no folder. The one their file is in was named
/// by a line of day 3, by one of day 2, or by one without a time, with the
/// state saved in between or not. The file is only in that folder, so its name
/// shows that the call was read there.
fn an_earlier_folder(source: Source) {
    let mut same_day = None;
    for (named, saved) in [
        (Some(3), false),
        (Some(3), true),
        (Some(2), false),
        (Some(2), true),
        (None, false),
    ] {
        let env = Env::new(&format!("names-day-folder-{}", source.label()));
        let path = transcript(&env, source, "first");
        let mut pass = pass_for("a", &Rc::new(Cell::new("a")));
        env.file(&format!("{BEFORE}/notes.md"));
        let folder = |n: u32, cwd: String| match source {
            Source::Claude => json!({"type":"user","uuid":format!("u{n}"),"sessionId":"s1",
                "cwd":cwd,"message":{"role":"user","content":""}}),
            Source::Codex if n == 0 => {
                json!({"type":"session_meta","payload":{"id":"c1","cwd":cwd}})
            }
            Source::Codex => json!({"type":"turn_context","payload":{"cwd":cwd}}),
        };
        let folders = vec![
            folder(0, env.cwd()),
            folder(1, format!("{}/{BEFORE}", env.cwd())),
        ];
        write_records(&path, &dated(folders, named));
        if saved {
            run_pass(&env, source, named.unwrap_or(3), "device-a", &mut pass);
        }
        append_records(&path, &dated(calls_without_folder(source), Some(3)));
        run_pass(&env, source, 3, "device-a", &mut pass);
        let body = &pass.sent.last().unwrap().body;
        let tokens = tokens(body, 3);
        assert!(!tokens.is_empty());
        assert_eq!(&tokens, same_day.get_or_insert(tokens.clone()));
        for word in [AFTER, "notes.md"] {
            let has = body.to_string().contains(word);
            assert_eq!(has, named == Some(3), "{named:?} {saved} {word}: {body}");
        }
        assert!(!body.to_string().contains(BEFORE), "{body}");
        env.cleanup();
    }
}

/// An add-on call named `AFTER` and a read of `notes.md`, with their results.
fn calls_without_folder(source: Source) -> Vec<Value> {
    match source {
        Source::Claude => {
            let line = |kind: &str, id: &str, block: Value| {
                json!({"type":kind,"uuid":format!("{kind}-{id}"),"sessionId":"s1",
                    "message":{"id":format!("{kind}-m{id}"),"content":[block]}})
            };
            let call = |id: &str, name: &str, input: Value| {
                line(
                    "assistant",
                    id,
                    json!({"type":"tool_use","id":id,"name":name,"input":input}),
                )
            };
            let result = |id: &str| {
                line(
                    "user",
                    id,
                    json!({"type":"tool_result","tool_use_id":id,
                        "content":"several words of output"}),
                )
            };
            vec![
                call("t1", &format!("mcp__{AFTER}__lookup"), json!({})),
                call("t2", "Read", json!({"file_path":"notes.md"})),
                result("t1"),
                result("t2"),
            ]
        }
        Source::Codex => {
            let item = |payload: Value| json!({"type":"response_item","payload":payload});
            let call = |id: &str, name: &str, input: Value| {
                item(json!({"type":"function_call","name":name,"call_id":id,
                    "arguments":input.to_string()}))
            };
            let result = |id: &str| {
                item(json!({"type":"function_call_output","call_id":id,
                    "output":"several words of output"}))
            };
            vec![
                call("c1", &format!("mcp__{AFTER}__lookup"), json!({})),
                call("c2", "exec_command", json!({"cmd":"cat notes.md"})),
                result("c1"),
                result("c2"),
            ]
        }
    }
}

#[test]
fn a_claude_call_in_a_folder_named_on_another_day_has_no_names() {
    an_earlier_folder(Source::Claude);
}

#[test]
fn a_codex_call_in_a_folder_named_on_another_day_has_no_names() {
    an_earlier_folder(Source::Codex);
}

/// Reading from the middle takes the folder of the session's first line, whose
/// day is not known there. A file that an install over thirty days old found is
/// read from there.
#[test]
fn a_codex_session_read_from_the_middle_waits_for_a_folder_line() {
    let env = Env::uninstalled("names-day-middle");
    env.file("notes.md");
    let path = transcript(&env, Source::Codex, "first");
    let mut pass = pass_for("a", &Rc::new(Cell::new("a")));
    let meta = |kind: &str| json!({"type":kind,"payload":{"id":"c1","cwd":env.cwd()}});
    write_records(&path, &dated(vec![meta("session_meta")], Some(-30)));
    let stats = run_pass(&env, Source::Codex, -30, "device-a", &mut pass);
    assert_eq!(stats.install_forward_only, 1);
    let calls = dated(calls_without_folder(Source::Codex), Some(3));
    append_records(&path, &calls);
    let stats = run_pass(&env, Source::Codex, 3, "device-a", &mut pass);
    assert_eq!(stats.bytes_new, body(&calls).len() as u64);
    let body = &pass.sent.last().unwrap().body;
    assert!(!tokens(body, 3).is_empty());
    for word in [AFTER, "notes.md"] {
        assert!(!body.to_string().contains(word), "{word}: {body}");
    }
    // The next turn names the folder again.
    append_records(&path, &dated(vec![meta("turn_context")], Some(3)));
    append_records(&path, &calls);
    run_pass(&env, Source::Codex, 3, "device-a", &mut pass);
    let body = &pass.sent.last().unwrap().body;
    for word in [AFTER, "notes.md"] {
        assert!(body.to_string().contains(word), "{word}: {body}");
    }
    env.cleanup();
}

/// A folder saved before its day was kept is from another day, and so is one
/// kept for a reading that starts again. A build that does not know a field of
/// the saved state reads past it.
#[test]
fn a_saved_folder_without_its_day_counts_as_another_day() {
    use crate::composition_kinds::{codex_call, Author, LineCtx, Request1};
    let ctx = LineCtx::v2(Request1::No, None, false, Author::You);
    let state = checkpoint::ParseState {
        cwd: Some("/work".into()),
        cwd_day: Some(7),
        ..Default::default()
    };
    let mut saved = serde_json::to_value(StoredParse::from_state(&state)).unwrap();
    let stored = |saved: &Value| serde_json::from_value::<StoredParse>(saved.clone()).unwrap();
    let day_of_a_call = |mut state: checkpoint::ParseState| {
        state.open_call("c1".into(), codex_call(&ctx, None, ""), true, Some(7));
        state.open_calls["c1"].day
    };
    saved["a_later_field"] = json!(1);
    let state = stored(&saved).into_state().unwrap();
    assert_eq!(day_of_a_call(state), Some(7));
    assert_eq!(day_of_a_call(stored(&saved).restart_state()), None);
    assert_eq!(
        saved.as_object_mut().unwrap().remove("cwd_day"),
        Some(json!(7))
    );
    let state = stored(&saved).into_state().unwrap();
    assert_eq!(state.cwd.as_deref(), Some("/work"));
    assert_eq!(day_of_a_call(state), None);
}

/// A call saved before its day was kept has none, which is never the result's
/// day. A build that does not know a field of a saved call reads past it.
#[test]
fn a_saved_call_without_its_day_counts_as_another_day() {
    use crate::composition_kinds::{codex_call, Author, LineCtx, Request1};
    let ctx = LineCtx::v2(Request1::No, None, false, Author::You);
    let mut state = checkpoint::ParseState::default();
    state.open_call("c1".into(), codex_call(&ctx, None, ""), true, Some(7));
    let mut saved = serde_json::to_value(StoredParse::from_state(&state)).unwrap();
    let call = |saved: &Value| {
        let stored: StoredParse = serde_json::from_value(saved.clone()).unwrap();
        stored.into_state().unwrap().open_calls["c1"].clone()
    };
    saved["open_calls"][0]["a_later_field"] = json!(1);
    assert_eq!((call(&saved).day, call(&saved).labels), (Some(7), true));
    let row = saved["open_calls"][0].as_object_mut().unwrap();
    assert_eq!(row.remove("day"), Some(json!(7)));
    assert_eq!((call(&saved).day, call(&saved).labels), (None, true));
}

/// Without an answer the daily totals wait and the pass line counts it once.
/// The session days have their own check and go on.
#[test]
fn the_daily_totals_wait_without_a_settings_answer() {
    let (env, source) = (Env::uninstalled("names-day-wait"), Source::Claude);
    let path = transcript(&env, source, "first");
    let mut pass = pass_for("a", &Rc::new(Cell::new("a")));
    let waited = |stats: &SourceStats| stats.windows.get(upload::DAILY_WAITED).copied();
    pass.names = DailyNames::Wait;
    write_records(&path, &work(source, &env.cwd(), 0, BEFORE));
    run_pass(&env, source, 0, "device-a", &mut pass);
    append_records(&path, &work(source, &env.cwd(), 1, BEFORE));
    record_opening_verdict(&env, source, &path, day(1), false);
    for _ in 0..2 {
        let stats = run_pass(&env, source, 1, "device-a", &mut pass);
        assert_eq!(waited(&stats), Some(1));
        let line = stats.session_days(source);
        assert!(line.contains(r#""daily_waited_no_answer": 1"#), "{line}");
    }
    assert_eq!(pass.attempts, 0);
    assert!(!pass.days_sent.is_empty(), "session days go on");
    pass.names = DailyNames::From(ALL_DAYS);
    let stats = run_pass(&env, source, 1, "device-a", &mut pass);
    assert_eq!((waited(&stats), pass.sent.len()), (None, 1));
    assert_eq!(has(&pass.sent[0].body, 1, BEFORE), (true, true));
    env.cleanup();
}

/// Totals of every day go to each destination, names only from the day it
/// gives, also when the first destination comes back with a later one.
#[test]
fn a_second_destination_and_a_return_name_only_from_their_day() {
    for source in [Source::Claude, Source::Codex] {
        let env = Env::new(&format!("names-day-return-{}", source.label()));
        let path = transcript(&env, source, "first");
        let signed_in = Rc::new(Cell::new("a"));
        let send = |n: i64, word: &str, device: &str, first: Day| {
            append_records(&path, &work(source, &env.cwd(), n, word));
            let mut pass = pass_for("a", &signed_in);
            pass.names = DailyNames::From(first);
            run_pass(&env, source, n, device, &mut pass);
            pass.sent.pop().unwrap().body
        };
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "").unwrap();
        let from = |n: i64| day_of(day(n).date());
        assert_eq!(
            has(&send(0, BEFORE, "one", ALL_DAYS), 0, BEFORE),
            (true, true)
        );
        let body = send(2, AFTER, "two", from(2));
        assert_eq!(has(&body, 0, BEFORE), (true, false));
        assert_eq!(has(&body, 2, AFTER), (true, true));
        let body = send(4, AGAIN, "one", from(4));
        assert_eq!(has(&body, 2, AFTER), (true, false));
        assert!(!has(&body, 0, BEFORE).1);
        assert_eq!(has(&body, 4, AGAIN), (true, true));
        env.cleanup();
    }
}
