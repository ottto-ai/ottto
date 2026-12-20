//! Synthetic lines through both handlers, with a checkpoint after each line.
use super::*;
use crate::context_composition::tests::PNG;
use crate::context_composition::v2::{
    checkpoint::{CopiedMode, SavedItem},
    claude, codex,
};
use crate::context_counter::CallStatus;
use crate::start_token_meter as meter;
use serde_json::{json, Value};

fn read(
    source: Source,
    lines: impl IntoIterator<Item = String>,
    labels: bool,
    copied: CopiedMode,
) -> DaySums {
    read_since(source, lines, labels, copied, 0, 1, true)
}

fn read_since(
    source: Source,
    lines: impl IntoIterator<Item = String>,
    labels: bool,
    copied: CopiedMode,
    since: i128,
    confirmed: i64,
    checkpoint: bool,
) -> DaySums {
    let (mut index, mut state) = enabled();
    index.gate.current.labels_on_since = Some(since);
    state.counts[0].labels_on_since = Some(since);
    index.gate.labels_confirmed_at = Some(confirmed);
    state.counts[0].labels_confirmed_at = Some(confirmed);
    state.copied = copied;
    state.counts[0].withheld = !labels;
    with_sink(|out| {
        for (n, line) in lines.into_iter().enumerate() {
            match source {
                Source::Claude => claude::handle_line(out, &mut state, line.as_bytes()),
                Source::Codex => codex::handle_line(out, &mut state, line.as_bytes()),
            }
            if !checkpoint {
                continue;
            }
            let offset = n as u64 + 1;
            state = save(&mut state, offset, offset);
            index
                .begin_counts(
                    &mut state,
                    Mode::Forward,
                    offset,
                    offset + 1,
                    None,
                    offset + 1,
                    100,
                )
                .unwrap();
        }
        assert_eq!(out.stats.bad_lines, 0);
    });
    finish(&mut state.counts, 99, true);
    let mut units = state.counts.remove(0).units;
    assert_eq!(units.len(), 1);
    units.pop_first().unwrap().1 .1
}

fn finish_claude(lines: impl IntoIterator<Item = Value>) -> DaySums {
    read(
        Source::Claude,
        lines.into_iter().map(|v| v.to_string()),
        true,
        CopiedMode::Own,
    )
}

fn row<'a>(
    r: &'a DaySums,
    part: &str,
) -> &'a (
    Key,
    crate::context_counter::Model,
    crate::context_counter::Cells,
) {
    r.windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .find(|(key, ..)| &*key.0 == part)
        .unwrap_or_else(|| panic!("missing {part} in {r:?}"))
}
fn reply(id: &str, input: u64) -> Value {
    json!({"type":"assistant","timestamp":"2026-01-01T00:00:00.123Z",
        "message":{"id":id,"usage":{"input_tokens":input},"content":[]}})
}

fn bash() -> Value {
    let mut line = reply("first", 60);
    line["message"]["content"] = json!([{"type":"tool_use","id":"call","name":"Bash",
        "input":{"command":"git status --short"}}]);
    line
}

fn result(text: &str) -> Value {
    json!({"type":"user","timestamp":"2026-01-01T00:00:00.124Z","message":{"content":[
        {"type":"tool_result","tool_use_id":"call","content":text}]}})
}

#[test]
fn bash_call_and_result_balance_with_reply_text_and_thinking() {
    let mut first = bash();
    first["message"]["usage"] = json!({"input_tokens":60,"cache_read_input_tokens":30,
        "cache_creation_input_tokens":10,"output_tokens":12,
        "output_tokens_details":{"thinking_tokens":2}});
    let blocks = first["message"]["content"].as_array_mut().unwrap();
    blocks.push(json!({"type":"thinking","thinking":"sample"}));
    blocks.push(json!({"type":"text","text":"done"}));
    let r = finish_claude([first, result("clean"), reply("second", 140)]);
    assert_eq!((r.head[0], r.head[3]), (2, 100));
    assert_eq!(row(&r, "thinking").2[1], 2);
    assert_eq!(row(&r, "reply_text").2[1], 1);
    for (part, calls, length, tokens) in [("tool_call_text", 0, 9, 9), ("git", 1, 2, 28)] {
        let (key, _, cells) = row(&r, part);
        assert_eq!(key.1.as_deref(), Some("Bash"));
        assert_eq!(key.2.as_deref(), Some("git status"));
        assert_eq!((cells[0], cells[2], cells[1]), (calls, length, tokens));
    }
}

#[test]
fn result_without_a_usable_time_keeps_builtin_counts_and_only_closed_list_commands() {
    for at in [Value::Null, json!("bad")] {
        for (script, part, expected) in [
            ("git status --short", "git", "git status"),
            ("private_program --flag", "other_commands", "other"),
        ] {
            let mut call = bash();
            call["message"]["content"][0]["input"]["command"] = json!(script);
            let mut line = result("clean");
            line["timestamp"] = at.clone();
            let r = finish_claude([call, line, reply("second", 140)]);
            assert_eq!(row(&r, "tool_call_text").0 .2.as_deref(), Some(expected));
            let (key, _, cells) = row(&r, part);
            assert_eq!(key.1.as_deref(), Some("Bash"));
            assert_eq!(key.2.as_deref(), Some(expected));
            assert_eq!(cells[0], 1);
            assert!(!json!(r).to_string().contains("private_program"));
        }
    }
}

#[test]
fn saved_command_name_is_the_name_on_the_result_row() {
    // The open call keeps only the fixed name; the result's key is built
    // from that saved name, so it must come back unchanged.
    let mut mismatches = Vec::new();
    for (script, expected) in [
        ("cat notes.txt", "cat"),
        ("grep -n word notes.txt", "grep"),
        ("sed -n 1,5p notes.txt", "sed"),
        ("python3 run.py", "python3"),
        ("head -3 notes.txt", "head"),
        ("tail -3 notes.txt", "tail"),
        ("ls", "ls"),
        ("find . -name notes.txt", "find"),
        ("rg word", "rg"),
        ("wc -l notes.txt", "wc"),
        ("awk '{print}' notes.txt", "awk"),
        ("jq . data.json", "jq"),
        ("curl -s https://example.com", "curl"),
        ("echo done", "echo"),
        ("date", "date"),
        ("ps aux", "ps"),
        ("sort notes.txt", "sort"),
        ("diff a.txt b.txt", "diff"),
        ("cargo check", "cargo"),
        ("npm test", "npm"),
        ("docker ps", "docker"),
        ("tee out.txt", "tee"),
        ("which cargo", "which"),
        ("git show HEAD", "git show"),
        ("git log -3", "git log"),
        ("git frobnicate", "git other"),
        ("gh pr view 1", "gh pr"),
        ("gh frobnicate", "gh other"),
        ("./tool --flag", "other"),
    ] {
        let mut call = bash();
        call["message"]["content"][0]["input"]["command"] = json!(script);
        let r = finish_claude([call, result("clean")]);
        let on_call = row(&r, "tool_call_text").0 .2.as_deref();
        let on_result = r.windows[0]
            .1
            .iter()
            .find(|item| item.2[0] == 1)
            .unwrap()
            .0
             .2
            .as_deref();
        if (on_call, on_result) != (Some(expected), Some(expected)) {
            mismatches.push(format!("{script}: call {on_call:?}, result {on_result:?}"));
        }
    }
    assert_eq!(mismatches, Vec::<String>::new());
}

#[test]
fn repeated_reply_updates_output_and_leaves_result_for_next_request() {
    let mut last = reply("first", 60);
    last["message"]["usage"]["output_tokens"] = json!(8);
    let r = finish_claude([bash(), result("clean"), last, reply("second", 80)]);
    assert_eq!(r.head[0], 2);
    assert_eq!(row(&r, "tool_call_text").2[1], 8);
    assert_eq!(row(&r, "git").2[1], 12);
}

#[test]
fn replayed_request_counts_as_suspect() {
    let mut first = reply("first", 100);
    first["timestamp"] = json!("2026-01-01T01:00:00.123Z");
    let r = finish_claude([first, reply("second", 120), reply("second", 120)]);
    assert_eq!((r.head[0], r.head[8]), (2, 1));
}
#[test]
fn synthetic_reply_adds_no_request_or_items() {
    let mut synthetic = bash();
    synthetic["message"]["model"] = json!("<synthetic>");
    synthetic["message"]["content"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"text","text":"notice"}));
    let r = finish_claude([reply("own", 10), synthetic]);
    assert_eq!(r, finish_claude([reply("own", 10)]));
}

#[test]
fn only_a_reported_error_without_a_rejection_marks_a_failure() {
    let decision = ("permissionDecision", json!({"decision":"reject"}));
    let typed = ("toolUseResult", json!("User rejected tool use"));
    let other = ("toolUseResult", json!("Error: sample"));
    for (error, marker, failed, unknown) in [
        (Some(true), None, 1, 0),
        (Some(true), Some(decision), 0, 0),
        (Some(true), Some(typed), 0, 0),
        (Some(true), Some(other), 1, 0),
        (Some(false), None, 0, 0),
        (None, None, 0, 0),
    ] {
        let mut line = result("error");
        if let Some(error) = error {
            line["message"]["content"][0]["is_error"] = json!(error);
        }
        if let Some((field, value)) = marker {
            line[field] = value;
        }
        let r = finish_claude([bash(), line]);
        let item = row(&r, "git").2;
        assert_eq!((item[0], item[4], item[7]), (1, failed, unknown));
    }
}

#[test]
fn persisted_output_counts_only_the_hidden_remainder() {
    let r = finish_claude([
        bash(),
        result("<persisted-output>\nOutput too large (40.0KB)"),
    ]);
    let item = row(&r, "git").2;
    assert_eq!((item[2], item[5], item[6]), (11, 1, 10_240 - 11));
}

#[test]
fn persisted_output_uses_only_the_raw_preview_head() {
    let marker = "<persisted-output>";
    let size = "Output too large (1.5 MB)";
    for (text, cut, full) in [
        (format!("{marker}{size}"), 1, 393_216_u64),
        (format!("{marker}{}{size}", "é".repeat(130)), 1, 0),
        (format!("{}{marker}{size}", "x".repeat(39)), 0, 0),
    ] {
        let r = finish_claude([bash(), result(&text)]);
        let item = row(&r, "git").2;
        assert_eq!((item[5], item[6]), (cut, full.saturating_sub(item[2])));
    }
}

fn read_file(path: &str) -> Value {
    let mut first = bash();
    first["message"]["content"][0] =
        json!({"type":"tool_use","name":"Read","id":"call","input":{"file_path":path}});
    first
}

#[test]
fn file_type_set_only_on_file_tool_parts() {
    let r = finish_claude([
        read_file("/work/source.TSX"),
        result("content"),
        reply("two", 100),
    ]);
    assert_eq!(row(&r, "file_tool").0 .3.as_deref(), Some("tsx"));
    assert_eq!(row(&r, "tool_call_text").0 .3, None);
    let wire = json!(r.wire_rows());
    assert!(!wire.to_string().contains("source"));
    assert_eq!(wire[0][3], "tsx");
    let r = finish_claude([bash(), result("ok")]);
    assert_eq!(row(&r, "git").0 .3, None);
}

#[test]
fn file_type_closed_list_and_other() {
    let extensions="rs py ts tsx js jsx mjs json md mdx yml yaml toml go java kt swift sh zsh sql html css scss txt csv xml lock cfg ini env rb php c h cc cpp hpp m mm proto graphql tf ipynb log";
    for ext in extensions.split_ascii_whitespace() {
        let r = finish_claude([read_file(&format!("/work/example.{ext}")), result("")]);
        assert_eq!(row(&r, "file_tool").0 .3.as_deref(), Some(ext));
    }
    for (path, expected) in [
        ("/work/no_extension", "none"),
        ("/work/.hidden", "none"),
        ("/work/file.secret", "other"),
    ] {
        let r = finish_claude([read_file(path), result("")]);
        assert_eq!(row(&r, "file_tool").0 .3.as_deref(), Some(expected));
    }
}

fn image(data: &str) -> Value {
    json!({"type":"image","source":{"type":"base64","data":data}})
}

fn image_result(data: &str, second: &str) -> Value {
    let mut output = result("");
    output["message"]["content"][0]["content"] = json!([image(data), image(second)]);
    output
}

#[test]
fn images_counted_once_per_key_and_kept_by_producing_tool() {
    let mut call = read_file("/work/sample.png");
    call["message"]["model"] = json!("claude-opus-5-5");
    let output = image_result(PNG, PNG);
    let mut copy = output.clone();
    copy["type"] = json!("api-request-blob");
    let r = finish_claude([call, output, copy, reply("two", 4000), reply("three", 4100)]);
    let (key, _, cells) = row(&r, "file_tool");
    assert_eq!(key.1.as_deref(), Some("Read"));
    assert_eq!((cells[0], cells[2], cells[10]), (1, 128, 2));
    assert!(!json!(r).to_string().contains(PNG));
    let rows = json!(r.wire_rows());
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.iter().filter(|r| r[16] == 2).count(), 1);
    assert!(rows.iter().all(|r| r[15].is_number()));
    assert!(rows
        .iter()
        .filter(|r| r[0] != "file_tool")
        .all(|r| r.as_array().unwrap().len() == 16));
}

fn cell_sum(sums: &DaySums, index: usize) -> u64 {
    sums.windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .map(|(_, _, cells)| cells[index])
        .sum()
}

#[test]
fn image_weights_conserve_each_window_and_session_across_checkpoint_and_model_change() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let read_images = |first: &str, second: &str, pasted: &str| {
        let mut call = read_file("/work/sample.png");
        call["message"]["model"] = json!("claude-opus-4-6");
        let mut next = reply("two", 4000);
        next["message"]["model"] = json!("claude-fable-5-2");
        let mut last = reply("four", 90);
        last["timestamp"] = json!("2026-01-01T00:00:02Z");
        let lines = [
            call,
            image_result(first, second),
            next,
            json!({"type":"user","message":{"content":[image(pasted)]}}),
            reply("three", 7100),
            json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"}),
            last,
        ];
        let resumed = finish_claude(lines.clone());
        let whole = read_since(
            Source::Claude,
            lines.iter().map(Value::to_string),
            true,
            CopiedMode::Own,
            0,
            1,
            false,
        );
        // A checkpoint can credit reads sooner. Compare all rows in upload order.
        assert_eq!(resumed.day, whole.day);
        assert_eq!(resumed.head, whole.head);
        assert_eq!(resumed.tools, whole.tools);
        assert_eq!(
            serde_json::to_vec(&resumed.wire_rows()).unwrap(),
            serde_json::to_vec(&whole.wire_rows()).unwrap()
        );
        resumed
    };
    // A 1,400 x 728 header yields 50 x 26 patches in either tier, reproducing
    // the previous fixed weight for all three images through the same reader.
    let fixed = STANDARD.encode(b"GIF89a\x78\x05\xd8\x02");
    let baseline = read_images(&fixed, &fixed, &fixed);
    let large = STANDARD.encode(b"GIF89a\x80\x07\x38\x04");
    let switched = read_images(&large, PNG, &large);
    let small = read_images(PNG, PNG, &large);
    let placed = |s: &DaySums| row(s, "file_tool").2[1];
    assert_ne!(placed(&baseline), placed(&switched));
    assert_ne!(placed(&switched), placed(&small));
    for (sums, result_length, pasted_length) in [
        (baseline, 2600, 1300),
        (switched, 1560 + 64, 2691),
        (small, 128, 2691),
    ] {
        let (key, model, cells) = row(&sums, "file_tool");
        assert_eq!(key.1.as_deref(), Some("Read"));
        assert_eq!(model.as_deref(), Some("claude-fable-5-2"));
        assert_eq!((cells[0], cells[2]), (1, result_length));
        assert_eq!(&cells[4..], &[0, 0, 0, 0, 2, 0, 2]);
        assert_eq!(row(&sums, "by_you").2[2], pasted_length);
        assert_eq!(sums.head, [4, 0, 2, 150, 1, 7100, 0, 0, 0]);
        assert!(sums.tools.is_empty());
        assert_eq!(cell_sum(&sums, 3), 4060);
        assert_eq!(cell_sum(&sums, 9), 3250);
        assert_eq!(cell_sum(&sums, 10), 2);
        let windows: Vec<u64> = sums
            .windows
            .iter()
            .map(|(_, rows)| rows.iter().map(|(_, _, c)| c[1]).sum())
            .collect();
        assert_eq!(windows, [7100, 90]);
        assert_eq!(windows.iter().sum::<u64>(), 7190);
    }
}

fn reminder() -> Value {
    json!({"type":"attachment","attachment":{"type":"task_reminder","content":"base"},
        "rendered":[{"content":"synthetic-marker"}]})
}

#[test]
fn only_tool_search_text_uses_the_search_rate_before_masking() {
    for (name, expected) in [("ToolSearch", 41), ("ToolSearchExtra", 2)] {
        let mut call = bash();
        call["message"]["content"][0]["name"] = json!(name);
        call["message"]["usage"]["output_tokens"] = json!(0);
        let prompt = json!({"type":"user","message":{"content":"x".repeat(164)}});
        let lines = [
            call,
            result("abcd"),
            prompt,
            reply("two", 142),
            reply("three", 142),
        ];
        for labels in [false, true] {
            let sums = read(
                Source::Claude,
                lines.iter().map(Value::to_string),
                labels,
                CopiedMode::Own,
            );
            let cells = row(&sums, "built_in_other").2;
            assert_eq!((cells[0], cells[1], cells[2]), (1, expected, 1));
            assert_eq!((cells[3], cells[9]), (expected, 0));
            assert_eq!(row(&sums, "by_you").2[1], 82 - expected);
            assert_eq!(row(&sums, "by_you").2[2], 41);
            assert_eq!(sums.head[0], 3);
            assert_eq!(cell_sum(&sums, 1), 142);
            assert_eq!(cell_sum(&sums, 3), 202);
        }
    }
}

#[test]
fn image_weights_share_growth_with_text_and_keep_full_lengths_after_resume() {
    let mut call = bash();
    call["message"]["model"] = json!("claude-opus-5-5");
    call["message"]["usage"]["output_tokens"] = json!(0);
    call["message"]["content"][0]["name"] = json!("ToolSearch");
    let mut output = result("");
    let text = json!({"type":"text","text":"abcd"});
    output["message"]["content"][0]["content"] = json!([text, image(PNG)]);
    // The result weighs 41 + 39, the pasted image 39 and the reminder 4.
    let lines = [
        call,
        output,
        json!({"type":"user","message":{"content":[image(PNG)]}}),
        reminder(),
        reply("two", 183),
        reply("three", 183),
        json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"}),
        with(
            reply("four", 50),
            "timestamp",
            json!("2026-01-01T00:00:02Z"),
        ),
    ];
    let whole = read_since(
        Source::Claude,
        lines.iter().map(Value::to_string),
        true,
        CopiedMode::Own,
        0,
        1,
        false,
    );
    let sums = finish_claude(lines);
    assert_eq!(json!(whole.wire_rows()), json!(sums.wire_rows()));
    assert_eq!(whole.head, sums.head);
    let result = row(&sums, "built_in_other").2;
    assert_eq!((result[0], result[10]), (1, 1));
    for (part, weight, length) in [
        ("built_in_other", 80, 65),
        ("by_you", 39, 64),
        ("reminders", 4, 4),
    ] {
        let c = row(&sums, part).2;
        assert_eq!((c[1], c[2], c[3], c[9]), (weight, length, weight, 0));
    }
    let windows: Vec<u64> = sums
        .windows
        .iter()
        .map(|(_, rows)| rows.iter().map(|(_, _, cells)| cells[1]).sum())
        .collect();
    assert_eq!(windows, [183, 50]);
    assert_eq!(sums.head[0], 4);
    assert_eq!(cell_sum(&sums, 1), 233);
    assert_eq!(cell_sum(&sums, 3), 243);
    assert_eq!(cell_sum(&sums, 9), 110);
}

fn cancelled() -> Value {
    json!({"type":"attachment","attachment":{"type":"hook_cancelled","command":"stop",
        "hookEvent":"Stop","hookName":"test","toolUseID":"a","durationMs":3,
        "timedOut":true,"timeoutMs":2}})
}

#[test]
fn rendering_is_complete_bounded_and_rounded_once() {
    let measure = |raw: &str| {
        let prefix = r#"{"type":"attachment","attachment":{"content":"base"},"rendered":"#;
        let line = format!("{prefix}{raw}}}");
        let mut state = ParseState::default();
        with_sink(|out| claude::handle_line(out, &mut state, line.as_bytes()));
        assert_eq!(state.open.len(), 1);
        (state.open[0].2, state.has_outer_rendering)
    };
    // Four scalars plus two newlines. Rounding the three fragments separately gives three.
    let escaped = concat!(
        r#"[{"content":"\ud83d\ude00"},{"content":["#,
        r#"{"type":"text","text":"a"},{"type":"text","text":"b\n"}]}]"#
    );
    assert_eq!(measure(escaped), (2, true));
    for invalid in [
        "null",
        "[]",
        r#"{"content":"bad shape"}"#,
        r#"[{"content":"first part"},{"content":[]}]"#,
        r#"[{"content":"first part"},{"content":"  "}]"#,
        r#"[{"content":"first part"},{"content":"\ud800"}]"#,
        r#"[{"content":"first part","content":"duplicate"}]"#,
        r#"[{"content":"first part"}],"rendered":[{"content":"duplicate"}]"#,
        r#"[{"content":[{"type":"text","text":"first part"},{"type":"image"}]}]"#,
        r#"[{"content":[{"type":"unknown","text":"first part"}]}]"#,
        r#"[{"content":[{"type":"text","text":42}]}]"#,
    ] {
        assert_eq!(measure(invalid), (1, false), "{invalid}");
    }
    let huge = json!([{"content":"x".repeat(256 * 1024)}]);
    assert_eq!(measure(&huge.to_string()), (1, false));
    let mut many = vec![json!({"content":"x"}); 1024];
    assert_eq!(measure(&json!(many).to_string()), (512, true));
    many.push(json!({"content":"y"}));
    assert_eq!(measure(&json!(many).to_string()), (1, false));
}

#[test]
fn truncated_and_random_rendering_bytes_never_panic() {
    let prefix = br#"{"type":"attachment","attachment":{"type":"environment"},"rendered":"#;
    let sample = br#"[{"content":[{"type":"text","text":"\ud83d\ude00\n"}]}]"#;
    let mut seed = 37u32;
    with_sink(|out| {
        let mut feed = |bytes: &[u8]| {
            let line = [prefix.as_slice(), bytes, b"}"].concat();
            claude::handle_line(out, &mut ParseState::default(), &line);
        };
        for cut in 0..=sample.len() {
            feed(&sample[..cut]);
        }
        for _ in 0..512 {
            let mut bytes = *sample;
            for byte in &mut bytes {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                if seed & 15 == 0 {
                    *byte = (seed >> 24) as u8;
                }
            }
            feed(&bytes);
        }
    });
}

#[test]
fn rendered_instructions_keep_the_original_file_weights() {
    // The two stored entries weigh 38 and 19 characters with JSON spacing.
    let addition = json!({"type":"attachment","attachment":{"type":"instructions","files":[
        {"type":"Project","content":"xxxx"},{"type":"AutoMem"}]},
        "rendered":[{"content":"x".repeat(24)}]});
    let r = finish_claude([reply("one", 10), addition, reply("two", 70)]);
    for (part, length) in [("instructions_reloaded", 4), ("memory_reloaded", 2)] {
        let cells = row(&r, part).2;
        assert_eq!((cells[1], cells[2]), (10 * length, length));
    }
}

#[test]
fn cancellation_skip_requires_a_prior_rendering_and_no_output() {
    let mut early = cancelled();
    early["attachment"]["command"] = json!("early");
    let r = finish_claude([
        reply("one", 10),
        early,
        reminder(),
        cancelled(),
        reply("two", 110),
    ]);
    assert_eq!(row(&r, "hook_output").2[2], 2);
    for payload in [
        json!({"type":"hook_success","command":"done"}),
        json!({"type":"hook_cancelled","command":"stop","stdout":"output"}),
        json!({"type":"hook_cancelled","command":"stop","stderr":"error"}),
        json!({"type":"hook_cancelled","command":"stop","unknown":{"data":7}}),
    ] {
        let line = json!({"type":"attachment","attachment":payload});
        let r = finish_claude([reply("one", 10), reminder(), line, reply("two", 110)]);
        assert_eq!(row(&r, "hook_output").2[2], 1);
    }
    let invalid = with(cancelled(), "rendered", Value::Null);
    let r = finish_claude([reply("one", 10), reminder(), invalid, reply("two", 110)]);
    assert_eq!(row(&r, "hook_output").2[2], 1);
}

#[test]
fn opening_renderings_observe_exclusions_and_survive_a_measured_start() {
    let mut state = ParseState {
        start_measured: true,
        ..Default::default()
    };
    with_sink(|out| {
        for kind in ["prompt_snapshot", "deferred_tools_record"] {
            let mut excluded = reminder();
            excluded["attachment"]["type"] = json!(kind);
            claude::handle_line(out, &mut state, excluded.to_string().as_bytes());
        }
        assert!(!state.has_outer_rendering);
        claude::handle_line(out, &mut state, reminder().to_string().as_bytes());
        assert!(state.has_outer_rendering && !state.has_rendered);
        claude::handle_line(out, &mut state, reply("one", 10).to_string().as_bytes());
        claude::handle_line(out, &mut state, cancelled().to_string().as_bytes());
        assert!(state.open.is_empty());
        assert_eq!(out.stats.classifier_skipped, 2);
    });
}

#[test]
fn older_checkpoints_keep_the_nested_rendering_rule_separate() {
    let old: StoredParse = serde_json::from_value(json!({"request1_closed":true})).unwrap();
    let mut state = old.into_state().unwrap();
    assert!(!state.has_outer_rendering);
    let nested = json!({"type":"attachment","attachment":{
        "type":"task_reminder","content":"base","rendered":"legacy"}});
    with_sink(|out| {
        claude::handle_line(out, &mut state, nested.to_string().as_bytes());
        assert!(state.has_rendered && !state.has_outer_rendering);
        claude::handle_line(out, &mut state, reminder().to_string().as_bytes());
        assert_eq!(out.stats.classifier_skipped, 1);
        assert_eq!(state.open[0].2, 1);
    });
}

#[test]
fn queued_images_keep_the_prompt_key_and_count_each_image_once() {
    let mut first = reply("one", 10);
    first["message"]["model"] = json!("claude-opus-5-5");
    for role in [false, true] {
        let cases = [
            (false, false, 128),
            (false, true, 132),
            (true, false, 130),
            (true, true, 132),
        ];
        for (text, rendered, length) in cases {
            let mut blocks = vec![image(PNG), image(PNG)];
            if text {
                blocks.push(json!({"type":"text","text":"ab"}));
                blocks.push(json!({"type":"unknown","text":"x".repeat(300_000)}));
                blocks.push(json!({"type":"text","text":"cd"}));
            }
            let mut line = json!({"type":"attachment","attachment":{
                "type":"queued_command","commandMode":"prompt","prompt":blocks}});
            if role {
                line["renderedRole"] = json!("user");
            }
            if rendered {
                line["rendered"] = reminder()["rendered"].clone();
            }
            let r = finish_claude([first.clone(), line.clone(), reply("two", 1000)]);
            assert_eq!(row(&r, "by_you").2[2], length);
            assert_eq!(cell_sum(&r, 2), length);
            assert!(!json!(r).to_string().contains(PNG));
            // Only tool results carry calls and the optional session-day image cell.
            assert_eq!(cell_sum(&r, 0), 0);
            let rows = json!(r.wire_rows());
            assert!(rows
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row.as_array().unwrap().len() == 16));
            // Without a window model, daily composition uses the per-image fallback.
            for (mut state, expected) in [
                (enabled().1, length),
                (ParseState::default(), length - 128 + 2 * 520),
            ] {
                with_sink(|out| {
                    claude::handle_line(out, &mut state, first.to_string().as_bytes());
                    claude::handle_line(out, &mut state, line.to_string().as_bytes());
                    let bucket = out.sink.agg.days.values().next().unwrap();
                    assert_eq!(
                        (bucket.events, bucket.tokens, bucket.images),
                        (1, expected, 2)
                    );
                });
            }
        }
    }
    let report = json!({"type":"attachment","attachment":{"type":"queued_command",
        "commandMode":"task-notification","prompt":[image(PNG)]}});
    let r = finish_claude([first, report, reply("two", 110)]);
    assert_eq!(row(&r, "background_reports").2[2], 64);
}

#[test]
fn queued_prompt_scales_only_the_combined_image_tokens_when_sharing_growth() {
    let mut first = reply("one", 10);
    first["message"]["model"] = json!("claude-opus-5-5");
    let text = json!({"type":"text","text":"abcd".repeat(4)});
    let queued = json!({"type":"attachment","attachment":{
        "type":"queued_command","commandMode":"prompt",
        "prompt":[text, image(PNG), image(PNG), image(PNG)]}});
    let mut other = reminder();
    other["rendered"][0]["content"] = json!("x".repeat(480));
    // The prompt weighs 4 + round(192 / 1.65) = 120, the same as the reminder.
    let sums = finish_claude([first, queued, other, reply("two", 490), reply("three", 490)]);
    for (part, length) in [("by_you", 196), ("reminders", 120)] {
        let cells = row(&sums, part).2;
        assert_eq!(
            (cells[1], cells[2], cells[3], cells[9]),
            (240, length, 240, 0)
        );
    }
    assert_eq!(sums.head, [3, 0, 1, 10, 0, 0, 0, 0, 0]);
    assert_eq!(cell_sum(&sums, 1), 490);
    assert_eq!(cell_sum(&sums, 3), 500);
}

fn reminder_with_rendering(rendered: bool) -> Value {
    let mut line = reminder();
    if !rendered {
        line.as_object_mut().unwrap().remove("rendered");
    }
    line
}

#[test]
fn rendered_weights_conserve_both_windows_and_session_across_resume() {
    let measure = |rendered: bool, checkpoint: bool| {
        let prompt = json!({"type":"user","message":{"content":"abcd"}});
        let lines = [
            reply("one", 100),
            prompt.clone(),
            reminder_with_rendering(rendered),
            reply("two", 500),
            json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"}),
            with(reply("c", 50), "timestamp", json!("2026-01-01T00:00:02Z")),
            cancelled(),
            prompt,
            with(reply("d", 150), "timestamp", json!("2026-01-01T00:00:03Z")),
        ];
        read_since(
            Source::Claude,
            lines.iter().map(Value::to_string),
            false,
            CopiedMode::Own,
            0,
            1,
            checkpoint,
        )
    };
    let fallback = measure(false, false);
    let whole = measure(true, false);
    let resumed = measure(true, true);
    assert_eq!(whole.day, resumed.day);
    assert_eq!(whole.head, resumed.head);
    assert_eq!(whole.tools, resumed.tools);
    assert_eq!(json!(whole.wire_rows()), json!(resumed.wire_rows()));
    assert!(!json!(resumed).to_string().contains("synthetic-marker"));
    assert_eq!(row(&fallback, "reminders").2[1], 200);
    assert_eq!(row(&whole, "reminders").2[1], 320);
    assert_eq!(row(&fallback, "hook_output").2[2], 1);
    assert!(!json!(whole.wire_rows()).to_string().contains("hook_output"));
    for (sums, exact) in [(fallback, 150), (whole, 250), (resumed, 250)] {
        assert_eq!(sums.head, [4, 0, 2, 150, 1, 500, 0, 0, 0]);
        assert_eq!(cell_sum(&sums, 3), 150);
        assert_eq!(cell_sum(&sums, 9), exact);
        let windows: Vec<u64> = sums
            .windows
            .iter()
            .map(|(_, rows)| rows.iter().map(|(_, _, cells)| cells[1]).sum())
            .collect();
        assert_eq!(windows, [500, 150]);
        assert_eq!(windows.iter().sum::<u64>(), 650);
    }
}

#[test]
fn cancellation_only_growth_stays_measured_without_crediting_a_later_hook_read() {
    for (rendered, placed, unplaced, reads) in [(false, 150, 0, 200), (true, 50, 100, 100)] {
        let mut first = reply("first", 50);
        first["message"]["usage"]["output_tokens"] = json!(0);
        let lines = [
            reminder_with_rendering(rendered),
            first,
            cancelled(),
            reply("second", 150),
            reply("later", 150),
        ];
        let whole = read_since(
            Source::Claude,
            lines.iter().map(Value::to_string),
            true,
            CopiedMode::Own,
            0,
            1,
            false,
        );
        assert_eq!(finish_claude(lines), whole);
        assert_eq!(whole.head, [3, 0, 1, 50, 0, 0, unplaced, 0, 0]);
        assert_eq!(cell_sum(&whole, 1), placed);
        assert_eq!(cell_sum(&whole, 1) + whole.head[6], 150);
        assert_eq!(cell_sum(&whole, 3), reads);
        assert_eq!(cell_sum(&whole, 9), placed);
        if rendered {
            assert!(!json!(whole.wire_rows()).to_string().contains("hook_output"));
        } else {
            assert_eq!(&row(&whole, "hook_output").2[1..4], &[100, 1, 100]);
        }
    }
}

#[test]
fn rendered_reminder_changes_a_tool_share_but_keeps_call_metadata() {
    for (rendered, tool_tokens) in [(false, 50), (true, 20)] {
        let mut call = bash();
        call["message"]["usage"]["output_tokens"] = json!(10);
        let r = finish_claude([
            call,
            result("abcd"),
            reminder_with_rendering(rendered),
            reply("second", 170),
        ]);
        let (key, _, cells) = row(&r, "git");
        assert_eq!(key.1.as_deref(), Some("Bash"));
        assert_eq!(key.2.as_deref(), Some("git status"));
        assert_eq!(*cells, [1, tool_tokens, 1, 0, 0, 0, 0, 0, 2, 0, 0]);
        assert_eq!(row(&r, "reminders").2[1], 100 - tool_tokens);
        assert_eq!(cell_sum(&r, 1), 170);
    }
}

#[test]
fn loaded_tools_skip_deferred_and_mask_at_count_time() {
    let name = "mcp__browser__navigate";
    let shape = json!({"type":"api-request-shape","shape":{"tools":[{"name":"Read"},{"name":name},{"name":"Bash","defer_loading":true}]}});
    let mut call = bash();
    call["message"]["content"][0]["name"] = json!(name);
    let lines = [shape, call, result("done")];
    let r = read(
        Source::Claude,
        lines.iter().map(Value::to_string),
        false,
        CopiedMode::Own,
    );
    assert_eq!(r.tools.len(), 2);
    assert!(r.tools.iter().any(|t| &*t.0 == "other"));
    assert!(!json!(r).to_string().contains("browser"));
}

#[test]
fn compaction_measures_its_own_input_and_starts_another_window() {
    let mut next = reply("second", 20);
    next["timestamp"] = json!("2026-01-01T00:00:02Z");
    let r = finish_claude([
        reply("first", 100),
        json!({"type":"system","subtype":"compact_boundary","uuid":"boundary","compactMetadata":{"preTokens":120}}),
        json!({"type":"user","isCompactSummary":true,"parentUuid":"boundary","message":{"content":"summary"}}),
        next,
    ]);
    assert_eq!(r.windows.len(), 2);
    assert_eq!(&r.head[..6], &[3, 0, 2, 120, 1, 120]);
    assert_eq!(row(&r, "compaction_summary").2[2], 2);
}

#[test]
fn inherited_records_add_nothing_to_the_window() {
    let mut lines = vec![
        bash(),
        result("clean"),
        json!({"type":"system","subtype":"compact_boundary"}),
    ];
    for line in &mut lines {
        line["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    }
    lines.push(reply("own", 10));
    assert_eq!(finish_claude(lines), finish_claude([reply("own", 10)]));
}
/// A line's time: `second` seconds into a fixed minute.
fn at(second: u32) -> String {
    format!("2026-12-01T10:00:{second:02}.000Z")
}

fn item(second: u32, payload: Value) -> String {
    json!({"timestamp": at(second), "type": "response_item", "payload": payload}).to_string()
}

fn event(second: u32, payload: Value) -> String {
    json!({"timestamp": at(second), "type": "event_msg", "payload": payload}).to_string()
}

/// A request's measured record, keys in the order Codex writes them.
fn usage(second: u32, ordinal: u64, input: u64, output: u64, thinking: u64) -> String {
    format!(
        r#"{{"timestamp":"{}","ordinal":{ordinal},"type":"token_usage_record","payload":{}}}"#,
        at(second),
        usage_payload(input, 0, output, thinking)
    )
}

/// The same record with its type after its payload, as another writer could
/// order it: the line-head check does not see it.
fn usage_type_last(second: u32, ordinal: u64, input: u64, cached: u64) -> String {
    format!(
        r#"{{"payload":{},"timestamp":"{}","ordinal":{ordinal},"type":"token_usage_record"}}"#,
        usage_payload(input, cached, 10, 0),
        at(second)
    )
}

fn usage_payload(input: u64, cached: u64, output: u64, thinking: u64) -> String {
    json!({"usage":{"input_tokens":input,"cached_input_tokens":cached,"cache_write_input_tokens":0,
        "output_tokens":output,"reasoning_output_tokens":thinking,"total_tokens":input + output}})
    .to_string()
}

fn says(second: u32, text: &str) -> String {
    item(
        second,
        json!({"type":"message","role":"assistant","content":[{"type":"output_text","text":text}]}),
    )
}

fn cell(second: u32, call_id: &str) -> String {
    item(
        second,
        json!({"type":"custom_tool_call","name":"exec","call_id":call_id,"input":"const r = await tools.exec_command({});","status":"completed"}),
    )
}

fn cell_output(second: u32, call_id: &str, blocks: &[&str]) -> String {
    let blocks: Vec<Value> = blocks
        .iter()
        .map(|text| json!({"type":"input_text","text":text}))
        .collect();
    item(
        second,
        json!({"type":"custom_tool_call_output","call_id":call_id,"output":blocks}),
    )
}

fn inner(second: u32, item: Value) -> String {
    event(second, json!({"type":"item_completed","item":item}))
}

fn command(script: &str, output: &str) -> Value {
    json!({"type":"CommandExecution","id":"i","command":["/bin/zsh","-lc",script],"cwd":"/work","parsed_cmd":[],"aggregated_output":output,"exit_code":0,"status":"completed"})
}

fn with(mut item: Value, key: &str, value: Value) -> Value {
    item[key] = value;
    item
}

fn codex_days(lines: impl IntoIterator<Item = String>) -> DaySums {
    read(Source::Codex, lines, true, CopiedMode::Own)
}

#[test]
fn nameless_results_cannot_reveal_calls_or_inner_items_from_before_opt_in() {
    let boundary = OffsetDateTime::parse(&at(3), &Rfc3339)
        .unwrap()
        .unix_timestamp_nanos();
    check_origin_permissions(boundary, 1, &at(1), &at(2));
    check_origin_permissions(
        boundary - 300_000_000_000,
        boundary.try_into().unwrap(),
        &at(1),
        &at(2),
    );
}

#[test]
fn future_dated_calls_and_inner_items_stay_masked_after_restore() {
    let future = (OffsetDateTime::now_utc() + time::Duration::days(1))
        .format(&Rfc3339)
        .unwrap();
    check_origin_permissions(0, 1, &future, &future);
}

fn check_origin_permissions(since: i128, confirmed: i64, call_at: &str, inner_at: &str) {
    let mut first = bash();
    first["timestamp"] = json!(call_at);
    first["message"]["content"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"tool_use","id":"hidden","name":"private_call","input":{}
        }));
    let mut results = result("clean");
    results["timestamp"] = json!(at(4));
    results["message"]["content"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "type":"tool_result","tool_use_id":"hidden","content":"done"
        }));
    let claude = [
        first,
        results,
        with(reply("next", 200), "timestamp", json!(at(5))),
    ]
    .map(|v| v.to_string());
    let codex = [
        item(
            1,
            json!({"type":"function_call","name":"private_call","call_id":"hidden","arguments":"{}"}),
        ).replace(&at(1), call_at),
        item(
            1,
            json!({"type":"function_call","name":"exec_command","call_id":"shell","arguments":r#"{"cmd":"git status"}"#}),
        ).replace(&at(1), call_at),
        // Only the enclosing call qualifies.
        cell(3, "cell"),
        usage(3, 1, 100, 20, 0),
        inner(
            2,
            json!({"type":"McpToolCall","server":"private_server","tool":"private_inner"}),
        ).replace(&at(2), inner_at),
        cell_output(4, "cell", &["done"]),
        cell_output(4, "hidden", &["done"]),
        cell_output(4, "shell", &["clean"]),
        usage(5, 2, 300, 0, 0),
    ];
    for (source, lines, builtin, masked) in [
        (Source::Claude, claude.as_slice(), "Bash", 1),
        (Source::Codex, codex.as_slice(), "exec_command", 2),
    ] {
        for checkpoint in [false, true] {
            let sums = read_since(
                source,
                lines.iter().cloned(),
                true,
                CopiedMode::Own,
                since,
                confirmed,
                checkpoint,
            );
            assert_eq!(sums.head[0], 2);
            assert!(!json!(sums).to_string().contains("private_"));
            let rows = sums.windows.iter().flat_map(|(_, rows)| rows);
            let calls = |tool: &str| {
                rows.clone()
                    .filter(|(key, ..)| key.1.as_deref() == Some(tool))
                    .map(|(_, _, cells)| cells[0])
                    .sum::<u64>()
            };
            assert_eq!(calls("other"), masked);
            assert_eq!(calls(builtin), 1);
            assert_eq!(row(&sums, "git").0 .2.as_deref(), Some("git status"));
        }
    }
}

#[test]
fn codex_inner_outputs_whole_are_exact() {
    for (text, whole) in [
        ("prefix αβγδ output other true", true),
        ("αβγδ output oth", false),
    ] {
        let r = codex_days([
            json!({"type":"turn_context","payload":{"model":"model-a"}}).to_string(),
            cell(1, "c1"),
            usage(2, 1, 100, 12, 2),
            inner(3, command("git status", "αβγδ")),
            inner(3, command("rg needle", "other")),
            cell_output(4, "c1", &[text]),
            says(5, "done"),
            usage(6, 2, 200, 0, 0),
        ]);
        assert_eq!(r.head[0], 2);
        assert_eq!(row(&r, "thinking").2[1], 2);
        let mut total = 0;
        let mut calls = 0;
        for (part, name) in [("git", "git status"), ("search", "rg")] {
            let (key, model, cells) = row(&r, part);
            assert_eq!(key.2.as_deref(), Some(name));
            assert_eq!(model.as_deref(), Some("model-a"));
            assert_eq!(cells[9], if whole { cells[1] } else { 0 });
            total += cells[1];
            calls += cells[0];
        }
        assert_eq!((total, calls), (88, 1));
    }
}

#[test]
fn codex_whole_cell_images_shift_shares_and_conserve_exact_tokens() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let large = STANDARD.encode(b"GIF89a\x00\x04\x00\x04");
    let mut shares = Vec::new();
    for (format, body, weight) in [("png", PNG, 59), ("gif", large.as_str(), 1229)] {
        let r = codex_days([
            json!({"type":"turn_context","payload":{"model":"gpt-6-astra"}}).to_string(),
            cell(1, "c1"),
            usage(2, 1, 100, 10, 0),
            inner(3, command("git status", "abcd")),
            inner(3, command("rg needle", "efgh")),
            item(
                4,
                json!({"type":"custom_tool_call_output","call_id":"c1","output":[
                {"type":"input_text","text":"abcd efgh"},
                {"type":"input_image","image_url":format!("data:image/{format};base64,{body}")}]}),
            ),
            says(5, "done"),
            usage(6, 2, 2000, 0, 0),
            usage(7, 3, 2000, 0, 0),
        ]);
        let (git_key, _, git) = row(&r, "git");
        let (search_key, _, search) = row(&r, "search");
        assert_eq!(git_key.2.as_deref(), Some("git status"));
        assert_eq!(search_key.2.as_deref(), Some("rg"));
        assert_eq!((git[0], git[2], git[10]), (1, 2 + weight, 1));
        assert_eq!((search[0], search[2], search[10]), (0, 1, 0));
        assert_eq!((git[9], search[9]), (git[1], search[1]));
        assert_eq!(git[1] + search[1], 1890);
        assert_eq!(r.head, [3, 0, 1, 100, 0, 0, 0, 0, 0]);
        assert_eq!(cell_sum(&r, 1), 2000);
        assert_eq!(cell_sum(&r, 3), 2100);
        assert_eq!(cell_sum(&r, 9), 2000);
        shares.push(git[1]);
    }
    assert_ne!(shares[0], shares[1]);
}

#[test]
fn overlapping_inner_outputs_are_not_whole() {
    let r = codex_days([
        cell(1, "c1"),
        usage(2, 1, 10, 0, 0),
        inner(3, command("git status", "same")),
        inner(3, command("rg needle", "same")),
        cell_output(4, "c1", &["same"]),
        usage(5, 2, 30, 0, 0),
    ]);
    assert_eq!(row(&r, "git").2[9], 0);
}

#[test]
fn codex_cut_status_and_hidden_tokens() {
    let kept = "Warning: truncated output (original token count: 5000)\n\nabc";
    let r = codex_days([
        cell(1, "c1"),
        usage(2, 1, 100, 0, 0),
        inner(
            3,
            with(command("rg needle", "matches"), "status", json!("failed")),
        ),
        cell_output(4, "c1", &[kept]),
        usage(5, 2, 200, 0, 0),
    ]);
    let cells = row(&r, "search").2;
    assert_eq!(
        &cells[4..8],
        &[1, 1, 5000 - kept.len().div_ceil(4) as u64, 0]
    );
}

#[test]
fn copied_usage_and_event_copies_add_no_requests() {
    let r = read(
        Source::Codex,
        [
            usage(1, 4, 900, 10, 0),
            usage(2, 10, 100, 10, 0),
            usage_type_last(3, 11, 150, 120),
        ],
        true,
        CopiedMode::BeforeOrdinal(10),
    );
    assert_eq!((r.head[0], r.head[3]), (2, 100));
    let r = codex_days([
        says(1, "done"),
        usage(2, 1, 120, 10, 0),
        event(
            3,
            json!({"type":"agent_message","content":[{"type":"text","text":"done"}]}),
        ),
    ]);
    assert_eq!(r.head[0], 1);
}

#[test]
fn codex_compaction_installs_loaded_tools_once() {
    let r=codex_days([usage(1,1,500,10,0),
        json!({"timestamp":at(2),"type":"compacted","payload":{"replacement_history":[
        {"type":"additional_tools","tools":[{"name":"mcp__browser","tools":[{"name":"navigate"},{"name":"skip","defer_loading":true}]}]}]}}).to_string(),
        event(3,json!({"type":"context_compacted"})),usage(4,2,100,10,0)]);
    assert_eq!(&r.head[..6], &[2, 0, 2, 600, 1, 500]);
    assert_eq!(r.tools.len(), 1);
    assert_eq!(&*r.tools[0].0, "browser/navigate");
    assert_eq!(r.tools[0].2, 1);
}

#[test]
fn codex_connector_uses_product_and_status() {
    let r = codex_days([
        cell(1, "c1"),
        usage(2, 1, 200, 10, 0),
        inner(
            3,
            json!({"type":"McpToolCall","server":"codex_apps","tool":"github_fetch_file","appName":"GitHub","status":"declined"}),
        ),
        cell_output(4, "c1", &["declined"]),
        usage(5, 2, 230, 0, 0),
    ]);
    let (key, _, cells) = row(&r, "connector");
    assert_eq!(key.1.as_deref(), Some("GitHub/fetch_file"));
    assert_eq!((cells[0], cells[4], cells[7]), (1, 0, 0));
}

#[test]
fn disabled_counter_saves_no_new_fields() {
    let mut state = ParseState::default();
    with_sink(|out| {
        claude::handle_line(out, &mut state, bash().to_string().as_bytes());
        assert!(state.open_calls["call"].command.is_none());
        codex::handle_line(out, &mut state, cell(1, "c1").as_bytes());
        codex::handle_line(out, &mut state, inner(3, command("ls", "test")).as_bytes());
    });
    assert!(state.counts.is_empty());
    let written = json!(state.open_calls["c1"].items).to_string();
    assert!(!written.contains("status") && !written.contains("fingerprint"));
    assert!(!json!(StoredParse::from_state(&state))
        .to_string()
        .contains("labels"));
}

#[test]
fn saved_items_without_a_status_load_as_unknown() {
    let old = r#"[{"Command":{"cwd":null,"command":"ls","parsed":[],"output_chars":2}},
        {"Mcp":{"server":"notes","tool":"search","output_chars":3}}]"#;
    let items: Vec<SavedItem> = serde_json::from_str(old).unwrap();
    assert!(matches!(
        &items[0],
        SavedItem::Command {
            status: CallStatus::Unknown,
            ..
        }
    ));
    assert!(matches!(
        &items[1],
        SavedItem::Mcp {
            status: CallStatus::Unknown,
            app: None,
            ..
        }
    ));
    // Nothing new is written for them, so an earlier build reads it back.
    let written = serde_json::to_string(&items).unwrap();
    assert!(!written.contains("status") && !written.contains("app"));
}

#[test]
fn codex_image_view_keeps_images_after_an_inner_command() {
    let r = codex_days([
        json!({"type":"turn_context","payload":{"model":"gpt-6-astra"}}).to_string(),
        cell(1, "c1"),
        usage(2, 1, 100, 10, 0),
        inner(3, command("rg needle", "yes")),
        inner(3, json!({"type":"ImageView","path":"/work/hidden.png"})),
        item(
            4,
            json!({"type":"custom_tool_call_output","call_id":"c1","output":[{"type":"input_text","text":"yes"},
                {"type":"input_image","image_url":format!("data:image/png;base64,{PNG}")}]}),
        ),
        usage(5, 2, 2000, 0, 0),
    ]);
    let (key, _, cells) = row(&r, "file_tool");
    assert_eq!(key.1.as_deref(), Some("view_image"));
    assert_eq!(key.3.as_deref(), Some("other"));
    assert_eq!((cells[0], cells[2], cells[10]), (1, 59, 1));
    assert_eq!(row(&r, "search").2[10], 0);
    assert_eq!(row(&r, "search").2[2], 1);
    assert!(!json!(r).to_string().contains(PNG));
    assert!(!json!(r.wire_rows()).to_string().contains("hidden"));
}

#[test]
fn codex_missing_turn_model_keeps_pending_request_attribution_across_restore() {
    let missing = json!({"type":"turn_context","payload":{}}).to_string();
    let r = codex_days([
        json!({"type":"turn_context","payload":{"model":"model-a"}}).to_string(),
        missing.clone(),
        usage(1, 1, 100, 0, 0),
        json!({"type":"turn_context","payload":{"model":"model-b"}}).to_string(),
        missing,
        item(
            2,
            json!({"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}),
        ),
        usage(3, 2, 120, 0, 0),
    ]);
    assert_eq!(row(&r, "opening").1.as_deref(), Some("model-a"));
    let (_, model, cells) = row(&r, "by_you");
    assert_eq!(model.as_deref(), Some("model-b"));
    assert_eq!(cells[1], 20);
}

#[test]
fn codex_closed_record_cannot_size_daily_images_after_restore() {
    let (mut index, mut state) = enabled();
    with_sink(|out| {
        for line in [
            json!({"type":"turn_context","payload":{"model":"gpt-6-astra"}}).to_string(),
            usage(1, 1, 100, 0, 0),
        ] {
            codex::handle_line(out, &mut state, line.as_bytes());
        }
    });
    let mut state = save(&mut state, 1, 30);
    index.gate = Gate::default();
    index
        .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    let record = &state.counts[0];
    assert!(record.has_units() && record.window.is_none());
    assert_eq!(record.next_model.as_deref(), Some("gpt-6-astra"));
    let line = json!({"type":"response_item","payload":{"type":"message","role":"user",
        "content":[{"type":"input_image","image_url":format!("data:image/png;base64,{PNG}")}]}});
    with_sink(|out| {
        codex::handle_line(out, &mut state, line.to_string().as_bytes());
        assert_eq!(out.sink.agg.days.len(), 1);
        let bucket = out.sink.agg.days.values().next().unwrap();
        assert_eq!((bucket.events, bucket.tokens, bucket.images), (1, 1040, 1));
        assert_eq!(out.sink.agg.sessions.len(), 1);
    });
}

#[test]
fn codex_missing_turn_model_falls_back_without_reusing_the_last_image_rule() {
    let r = codex_days([
        json!({"type":"turn_context","payload":{"model":"gpt-6-astra"}}).to_string(),
        usage(1, 1, 100, 0, 0),
        json!({"type":"turn_context","payload":{}}).to_string(),
        item(
            2,
            json!({"type":"mcp_tool_call_end","invocation":{"server":"test","tool":"snapshot"},
            "result":{"Ok":{"content":[{"type":"image","data":PNG}]}}}),
        ),
        usage(3, 2, 2000, 0, 0),
    ]);
    let image = r
        .windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .find(|(_, _, c)| c[10] == 1)
        .unwrap();
    assert_eq!(image.1.as_deref(), Some("gpt-6-astra"));
    assert_eq!(image.2[2], 1040);
}

#[test]
fn codex_compaction_counts_classified_images_once() {
    let block = json!({"type":"input_image","image_url":format!("data:image/png;base64,{PNG}")});
    let r = codex_days([
        json!({"type":"turn_context","payload":{"model":"gpt-6.1-sol"}}).to_string(),
        says(1, "ok"),
        usage(2, 1, 200, 10, 0),
        json!({"timestamp":at(3),"type":"compacted","payload":{"replacement_history":[
            {"type":"message","role":"user","content":[block]},
            {"type":"function_call_output","output":[block]},
            {"type":"agent_message","content":[block]}]}})
        .to_string(),
        usage(4, 2, 500, 0, 0),
    ]);
    assert_eq!(row(&r, "by_you").2[2], 59);
    assert_eq!(row(&r, "compaction_summary").2[2], 118);
}

#[test]
fn codex_no_inner_items_keeps_combined_names_across_resume() {
    let script = "git status --short && rg private_pattern";
    for payload in [
        json!({"type":"function_call","name":"exec_command","call_id":"id","arguments":json!({"cmd":script}).to_string()}),
        json!({"type":"custom_tool_call","name":"exec","call_id":"id","input":format!("await tools.exec_command({{cmd:'{script}'}})")}),
    ] {
        let lines = [
            item(1, payload),
            usage(2, 1, 100, 10, 0),
            cell_output(3, "id", &["matches"]),
            usage(4, 2, 220, 0, 0),
        ];
        let masked = read(Source::Codex, lines.clone(), false, CopiedMode::Own);
        for part in ["tool_call_text", "git + search"] {
            assert_eq!(row(&masked, part).0 .2.as_deref(), Some("git status + rg"));
        }
        let r = codex_days(lines);
        let (key, _, cells) = row(&r, "git + search");
        assert_eq!(key.2.as_deref(), Some("git status + rg"));
        assert_eq!((cells[0], cells[1], cells[9]), (1, 110, 110));
        assert!(!json!(r.wire_rows()).to_string().contains("private_pattern"));
    }
}

#[test]
fn codex_screen_capture_is_kept_by_the_computer_tool() {
    let r = codex_days([
        cell(1, "c1"),
        usage(2, 1, 100, 10, 0),
        inner(3, command("rg needle", "yes")),
        inner(
            3,
            json!({"type":"McpToolCall","server":"computer_use","tool":"screenshot","status":"completed"}),
        ),
        item(
            4,
            json!({"type":"custom_tool_call_output","call_id":"c1","output":[{"type":"input_text","text":"yes"},{"type":"input_image"}]}),
        ),
        usage(5, 2, 2000, 0, 0),
    ]);
    let (key, _, cells) = row(&r, "screenshots");
    assert_eq!(key.1.as_deref(), Some("computer_use/screenshot"));
    assert_eq!((cells[0], cells[10]), (1, 1));
}

#[test]
fn codex_model_is_checked_after_checkpoint_restore() {
    let r = codex_days([
        json!({"type":"turn_context","payload":{"model":"unsafe\nmodel"}}).to_string(),
        usage(1, 1, 100, 10, 0),
    ]);
    let (sums, hidden) = Receipt::default().project(&r);
    assert_eq!(hidden, 1);
    assert_eq!(row(&sums, "opening").1, None);
}

#[test]
fn waiting_counter_opens_only_for_an_owned_compaction() {
    let (_, mut state) = enabled();
    state.counts[0].window = None;
    with_sink(|out| {
        let mut boundary = json!({"type":"system","subtype":"compact_boundary","uuid":"first","forkedFrom":{"sessionId":"parent","messageUuid":"copy"}});
        claude::handle_line(out, &mut state, boundary.to_string().as_bytes());
        assert!(state.counts[0].window.is_none());
        boundary.as_object_mut().unwrap().remove("forkedFrom");
        boundary["uuid"] = json!("second");
        claude::handle_line(out, &mut state, boundary.to_string().as_bytes());
        assert!(state.counts[0].window.is_some());
    });
}

#[test]
fn checkpointed_partial_line_resumes_once() {
    use crate::context_composition::v2::file::read_lines;
    let dir = ScratchDir::new("resume-counted-line");
    let path = dir.join(KEY);
    let first = format!("{}\n", reply("first", 10));
    let text = format!("{first}{}\n", reply("second", 20));
    std::fs::write(&path, &text).unwrap();
    let (mut index, mut state) = enabled();
    state.copied = CopiedMode::Own;
    let mut offset = 0;
    let partial = text.len() as u64 - 3;
    for (n, end) in [partial, partial, text.len() as u64]
        .into_iter()
        .enumerate()
    {
        if n > 0 {
            index
                .begin_counts(
                    &mut state,
                    Mode::Forward,
                    offset,
                    end,
                    None,
                    n as u64 + 1,
                    100,
                )
                .unwrap();
        }
        offset = with_sink(|out| {
            read_lines(
                File::open(&path).unwrap(),
                offset,
                end,
                Source::Claude,
                &mut state,
                out,
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap()
            .offset
        });
        state = save(&mut state, n as u64 + 1, offset);
        assert_eq!(offset, if n == 2 { text.len() } else { first.len() } as u64);
        assert_eq!(
            state.counts[0].units.values().next().unwrap().1.head[0],
            if n == 2 { 2 } else { 1 }
        );
    }
}

fn codex_pages(lines: &[String], split: usize) -> DaySums {
    use crate::context_composition::v2::file::read_lines;
    let dir = ScratchDir::new("codex-weights");
    let path = dir.join(KEY);
    let text = lines.join("\n") + "\n";
    fs::write(&path, &text).unwrap();
    let (mut index, mut state) = enabled();
    let mut offset = 0;
    let boundary: u64 = lines[..split].iter().map(|s| s.len() as u64 + 1).sum();
    for end in [boundary, text.len() as u64] {
        if end == offset {
            continue;
        }
        if offset > 0 {
            index
                .begin_counts(&mut state, Mode::Forward, offset, end, None, 2, 100)
                .unwrap();
        }
        offset = with_sink(|out| {
            read_lines(
                File::open(&path).unwrap(),
                offset,
                end,
                Source::Codex,
                &mut state,
                out,
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap()
            .offset
        });
        assert_eq!(offset, end);
        assert!(!meter::lent_for_test());
        state = save(&mut state, 1, offset);
    }
    finish(&mut state.counts, 3, true);
    state.counts.remove(0).units.pop_first().unwrap().1 .1
}

#[test]
fn codex_wrappers_apply_once_per_record_and_survive_resume() {
    let lines = [
        cell(1, "c"),
        usage(2, 1, 100, 0, 0),
        inner(3, command("git status", "ok")),
        cell_output(4, "c", &["ok"]),
        item(
            5,
            json!({"type":"message","role":"user","content":[
                {"type":"input_text","text":"ok"},{"type":"input_text","text":"ok"}],
                "internal_chat_message_metadata_passthrough":{"content_item_kinds":["user","hooks"]}}),
        ),
        item(
            6,
            json!({"type":"message","role":"developer","content":[{"type":"input_text","text":"ok"}]}),
        ),
        usage(7, 2, 124, 0, 0),
        usage(8, 3, 124, 0, 0),
    ];
    let plain = codex_days(lines.clone());
    let weighted = codex_pages(&lines, 0);
    for split in [6, 7] {
        assert_eq!(weighted, codex_pages(&lines, split));
    }
    assert_eq!(plain.head, weighted.head);
    for i in [0, 1, 2, 3, 9] {
        assert_eq!(cell_sum(&plain, i), cell_sum(&weighted, i));
    }
    assert_eq!(cell_sum(&weighted, 1), 124);
    assert_eq!(cell_sum(&weighted, 3), 224);
    assert_eq!(cell_sum(&weighted, 9), 100);
    for (part, share) in [("git", 11), ("by_you", 7), ("hook_output", 1), ("other", 5)] {
        let old = row(&plain, part).2;
        assert_eq!((old[1], old[3]), (6, 6));
        let cells = row(&weighted, part).2;
        assert_eq!((cells[1], cells[2], cells[3]), (share, 1, share));
    }
}

#[test]
fn codex_whole_cell_counts_only_contained_tokens_in_original_item_order() {
    // The token " two" crosses the start of "two". Encoding the slice
    // separately would give that command a token.
    let lines = [
        cell(1, "c"),
        usage(2, 1, 100, 0, 0),
        inner(3, command("git status", "two")),
        inner(3, command("rg needle", "one")),
        cell_output(4, "c", &["one two"]),
        usage(5, 2, 112, 0, 0),
        usage(6, 3, 112, 0, 0),
    ];
    let plain = codex_days(lines.clone());
    let weighted = codex_pages(&lines, 0);
    // Resume with pending fingerprints, pending shares or placed shares.
    for split in [4, 5, 6] {
        assert_eq!(weighted, codex_pages(&lines, split));
    }
    for sums in [&plain, &weighted] {
        assert_eq!(cell_sum(sums, 1), 112);
        assert_eq!(cell_sum(sums, 3), 212);
        assert_eq!(cell_sum(sums, 9), 112);
    }
    for (part, share) in [("git", 0), ("search", 12)] {
        let old = row(&plain, part).2;
        assert_eq!((old[1], old[3]), (6, 6));
        let cells = row(&weighted, part).2;
        assert_eq!((cells[1], cells[3], cells[9]), (share, share, share));
        assert_eq!(cells[2], 1);
    }
}

#[test]
fn codex_only_builds_on_owned_supported_visible_input() {
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    let (_, mut state) = enabled();
    let before = counts();
    meter::with_test_lend(|| {
        with_sink(|out| {
            let result =
                |output: Value| item(1, json!({"type":"function_call_output","output":output}));
            for output in [
                json!(""),
                json!("data:image/png;base64,AAAA"),
                json!([{"type":"unknown","text":"ok"}]),
            ] {
                codex::handle_line(out, &mut state, result(output).as_bytes());
            }
            let line = result(json!("ok"));
            state.copied = CopiedMode::UntilTrigger;
            codex::handle_line(out, &mut state, line.as_bytes());
            state.copied = CopiedMode::Own;
            codex::handle_line(out, &mut state, says(2, "ok").as_bytes());
            codex::handle_line(out, &mut ParseState::default(), line.as_bytes());
            assert_eq!(counts()[0], before[0]);
            codex::handle_line(out, &mut state, line.as_bytes());
        });
    });
    assert_eq!(counts()[0], before[0] + 1);
    assert_eq!(counts()[2], before[2] + 1);
    assert_eq!(meter::take_high_water(), 1);
}

#[test]
fn codex_read_error_after_a_count_drops_the_built_meter() {
    use crate::context_composition::v2::{file::read_lines, reader::FAIL_LINE_AT};
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    let dir = ScratchDir::new("codex-read-error");
    let path = dir.join(KEY);
    let first = cell_output(1, "c", &["ok"]) + "\n";
    let text = format!("{first}{}\n", usage(2, 1, 100, 0, 0));
    fs::write(&path, &text).unwrap();
    let (_, mut state) = enabled();
    let before = counts();
    FAIL_LINE_AT.set(Some(first.len() as u64));
    let error = with_sink(|out| {
        read_lines(
            File::open(&path).unwrap(),
            0,
            text.len() as u64,
            Source::Codex,
            &mut state,
            out,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap_err()
    });
    assert_eq!(error.bytes, first.len() as u64);
    assert_eq!(counts()[0], before[0] + 1);
    assert_eq!(counts()[2], before[2] + 1);
    assert!(!meter::lent_for_test());
}

#[test]
fn codex_read_lend_ends_on_cut_error_and_unwind_and_respects_outer_owner() {
    use crate::context_composition::v2::file::read_lines;
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    let dir = ScratchDir::new("codex-lend");
    let path = dir.join(KEY);
    let text = cell_output(1, "c", &["ok"]) + "\n";
    fs::write(&path, &text).unwrap();
    let page = |file, deadline| {
        let (_, mut state) = enabled();
        with_sink(|out| {
            read_lines(
                file,
                0,
                text.len() as u64,
                Source::Codex,
                &mut state,
                out,
                deadline,
            )
        })
    };
    let open = || File::open(&path).unwrap();
    let later = || Instant::now() + Duration::from_secs(30);
    assert!(page(open(), Instant::now()).unwrap().cut);
    assert!(!meter::lent_for_test());
    let write_only = File::options().write(true).open(&path).unwrap();
    assert!(page(write_only, later()).is_err());
    assert!(!meter::lent_for_test());
    let before = counts();
    let unwind = std::panic::catch_unwind(|| {
        let _guard = meter::Lend::for_composition().unwrap();
        assert_eq!(meter::count("ok"), Some(1));
        panic!("interrupted read");
    });
    assert!(unwind.is_err());
    assert!(!meter::lent_for_test());
    assert_eq!(counts()[2], before[2] + 1);
    meter::with_test_lend(|| {
        assert_eq!(meter::count("ok"), Some(1));
        let built = counts();
        page(open(), later()).unwrap();
        assert!(meter::lent_for_test());
        assert_eq!(counts()[0], built[0]);
        assert_eq!(counts()[2], built[2]);
    });
}

#[test]
fn codex_unavailable_counts_keep_length_without_a_wrapper() {
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    // One piece over the merge limit. The second result is an inline image
    // string and therefore also keeps its length.
    let before = counts();
    let large = "q".repeat(1024 * 1024 + 1);
    let lines = [
        cell(1, "c"),
        usage(2, 1, 100, 0, 0),
        inner(3, command("git status", "ok")),
        item(
            4,
            json!({"type":"function_call_output","call_id":"c","output":large}),
        ),
        item(
            5,
            json!({"type":"message","role":"user","content":[
                {"type":"input_text","text":"data:image/png;base64,AAAA"}]}),
        ),
        usage(6, 2, 1_000_100, 0, 0),
    ];
    let metered = codex_pages(&lines, 0);
    assert_eq!(counts()[10], before[10] + 1);
    assert_eq!(
        json!(metered.wire_rows()),
        json!(codex_days(lines).wire_rows())
    );
}
