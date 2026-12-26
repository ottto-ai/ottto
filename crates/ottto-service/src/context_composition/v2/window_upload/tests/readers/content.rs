//! Estimated counts of visible Claude text as split weights.
use super::*;
use crate::start_token_meter::with_test_lend;

const MODEL: Option<&str> = Some("claude-opus-5-5");

/// A count in the split's own unit (see `split_weight`).
fn unit(tokens: u64) -> u64 {
    (tokens * 100 + 82) / 165
}

fn step(model: Option<&str>, items: Vec<Value>, growth: u64) -> Vec<Value> {
    let mut first = bash();
    first["message"]["usage"]["output_tokens"] = json!(0);
    let mut last = reply("next", 60 + growth);
    if let Some(id) = model {
        first["message"]["model"] = json!(id);
        last["message"]["model"] = json!(id);
    }
    [vec![first], items, vec![last]].concat()
}

/// The tokens each part got, after checking that they add up.
fn shares(model: Option<&str>, items: Vec<Value>, growth: u64, parts: [&str; 2]) -> [u64; 2] {
    let sums = finish_claude(step(model, items, growth));
    assert_eq!(cell_sum(&sums, 1), 60 + growth);
    assert_eq!(sums.head[6], 0);
    parts.map(|part| row(&sums, part).2[1])
}

fn prompt() -> Value {
    json!({"type":"user","message":{"content":"word"}})
}

fn blocks(content: Value) -> Value {
    let mut line = result("");
    line["message"]["content"][0]["content"] = content;
    line
}

/// Two one-token texts. As lengths they weigh 2, with the prompt at 1.
fn pair() -> Value {
    blocks(json!([{"type":"text","text":"one"},{"type":"text","text":"two"}]))
}

/// [behaviour] Python's counts, plus one frame per item, set the split, with
/// a checkpoint after every line.
#[test]
fn python_counts_set_the_split_through_the_reader() {
    let samples = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/snapshots/session_start/start_token_meter/ctok/tests/fixtures.jsonl"
    ));
    with_test_lend(|| {
        for sample in samples.lines() {
            let (text, times, expected): (String, usize, u64) =
                serde_json::from_str(sample).unwrap();
            let want = [unit(expected + 5), unit(1 + 4)];
            let items = vec![result(&text.repeat(times)), prompt()];
            let got = shares(MODEL, items, want[0] + want[1], ["git", "by_you"]);
            assert_eq!(got, want);
        }
    });
}

/// [behaviour] Every model is counted with the one vocabulary: a new release,
/// a name never seen, a gateway's spelling, an older model and no name at all.
#[test]
fn an_unknown_model_is_counted_with_the_newest_vocabulary() {
    let split = |id| shares(id, vec![pair(), prompt()], 7, ["git", "by_you"]);
    with_test_lend(|| {
        for id in [
            MODEL,
            Some("claude-opus-5-6"),
            Some("claude-next-9"),
            Some("global.anthropic.claude-fable-5-2"),
            Some("claude-sonnet-4-6"),
            Some("unknown"),
            None,
        ] {
            assert_eq!(split(id), [4, 3], "{id:?}");
        }
    });
    assert_eq!(split(MODEL), [5, 2], "no lend: lengths");
}

/// [behaviour] Counting moves tokens between parts and changes nothing else:
/// each window and the session day still add up to the measured input.
#[test]
fn counting_moves_shares_and_conserves_the_session_day() {
    let mut lines = step(MODEL, vec![pair(), prompt(), reminder()], 40);
    let mut last = reply("last", 50);
    last["timestamp"] = json!("2026-01-01T00:00:02Z");
    lines.extend([
        json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"}),
        last,
    ]);
    let plain = finish_claude(lines.clone());
    let lines: Vec<String> = lines.iter().map(Value::to_string).collect();
    let counted = pages(Source::Claude, &lines, 0);
    // A checkpoint can credit reads sooner. Compare all rows in upload order.
    for split in 1..lines.len() {
        let resumed = pages(Source::Claude, &lines, split);
        assert_eq!(counted.head, resumed.head);
        assert_eq!(json!(counted.wire_rows()), json!(resumed.wire_rows()));
    }
    // By length 2, 1 and 4. By count 4, 3 and 7.
    let shares = |sums: &DaySums| ["git", "by_you", "reminders"].map(|part| row(sums, part).2[1]);
    assert_eq!(shares(&plain), [11, 6, 23]);
    assert_eq!(shares(&counted), [11, 9, 20]);
    assert_eq!(plain.head, counted.head);
    for sums in [&plain, &counted] {
        let windows: Vec<u64> = (sums.windows.iter())
            .map(|(_, rows)| rows.iter().map(|(_, _, cells)| cells[1]).sum())
            .collect();
        assert_eq!(windows, [100, 50]);
    }
    // Every number but tokens and token reads is the same.
    for i in [0, 2, 4, 5, 6, 7, 8, 9, 10] {
        assert_eq!(cell_sum(&plain, i), cell_sum(&counted, i), "cell {i}");
    }
}

fn behind_reminder(origin: &str) -> Value {
    json!({"type":"user","turnOrigin":origin,"message":{"content":[
        {"type":"text","text":"<system-reminder>one</system-reminder>"},
        {"type":"text","text":"word"}]}})
}

/// [behaviour] The app's reminder in front of a message and the message are
/// two items. Together they get what the request measured.
#[test]
fn a_reminder_and_its_text_are_two_items_with_one_total() {
    with_test_lend(|| {
        let count = |text| crate::start_token_meter::count_claude(text).unwrap();
        let want = [
            unit(count("<system-reminder>one</system-reminder>")),
            unit(count("word") + 4),
        ];
        let growth = want[0] + want[1];
        let split = |origin, part| {
            shares(
                MODEL,
                vec![behind_reminder(origin)],
                growth,
                ["reminders", part],
            )
        };
        assert_eq!(split("human", "by_you"), want);
        assert_eq!(split("host_synthetic", "by_agent"), want);
    });
}

/// [behaviour] A window that already holds a whole message counted as
/// reminder takes a divided one, saved and read again after any line, and
/// every input type still adds up.
#[test]
fn an_open_window_keeps_its_types_over_the_change() {
    let mut middle = reply("middle", 90);
    middle["message"]["model"] = json!(MODEL);
    middle["timestamp"] = json!("2026-01-01T00:00:01Z");
    let items = vec![behind_reminder("sdk"), middle, behind_reminder("human")];
    let mut lines = step(MODEL, items, 60);
    lines.last_mut().unwrap()["timestamp"] = json!("2026-01-01T00:00:02Z");
    let lines: Vec<String> = lines.iter().map(Value::to_string).collect();
    let whole = pages(Source::Claude, &lines, 0);
    assert!(row(&whole, "by_you").2[1] > 0);
    assert_eq!(cell_sum(&whole, 1), 120);
    let input = |part: Option<&str>| -> u64 {
        let rows = whole.types.iter().flat_map(|(_, rows)| rows);
        let own = rows.filter(|(key, ..)| part.is_none_or(|part| *key == Key::part(part)));
        own.map(|(_, _, cells)| cells[3]).sum()
    };
    // Three requests, charged 60, 90 and 120.
    assert_eq!(input(None), 270);
    assert!(input(Some("by_you")) > 0 && input(Some("reminders")) > 0);
    for split in 1..lines.len() {
        let resumed = pages(Source::Claude, &lines, split);
        assert_eq!(json!(whole.wire_rows()), json!(resumed.wire_rows()));
        assert_eq!(json!(whole.types), json!(resumed.types));
    }
}

/// [behaviour] One read counts only the steps it divides. A save after every
/// line counts every text. Both give the same rows, with a step on one row, a
/// request that reports no input and a compaction's own opening in between.
#[test]
fn skipping_undivided_steps_changes_no_share() {
    let reply = |id: &str, input: Option<u64>| {
        let mut line = reply(id, input.unwrap_or_default());
        line["message"]["model"] = json!(MODEL);
        if input.is_none() {
            line["message"].as_object_mut().unwrap().remove("usage");
        }
        line
    };
    let mut first = bash();
    first["message"]["model"] = json!(MODEL);
    first["message"]["usage"]["output_tokens"] = json!(0);
    let lines = [
        first,
        pair(),
        reply("one row", Some(100)),
        prompt(),
        prompt(),
        reminder(),
        reply("divided", Some(141)),
        prompt(),
        reply("not measured", None),
        reminder(),
        reply("joined", Some(200)),
        json!({"type":"system","subtype":"compact_boundary","uuid":"boundary",
            "compactMetadata":{"preTokens":210}}),
        prompt(),
        reminder(),
        with(
            reply("opening", Some(50)),
            "timestamp",
            json!("2026-01-01T00:00:02Z"),
        ),
        prompt(),
        reminder(),
        reply("after", Some(87)),
    ];
    let run = |lines: &[Value], saves| {
        let lines: Vec<String> = lines.iter().map(Value::to_string).collect();
        read_since(
            Source::Claude,
            lines,
            true,
            CopiedMode::Own,
            (1, 0, 1),
            saves,
        )
    };
    let (skipped, full) = with_test_lend(|| (run(&lines, false), run(&lines, true)));
    assert_eq!(skipped.head, full.head);
    assert_eq!(json!(skipped.wire_rows()), json!(full.wire_rows()));
    assert_eq!(skipped.windows.len(), 2);
    let lengths = run(&lines, false);
    assert_ne!(json!(lengths.wire_rows()), json!(full.wire_rows()));
}

/// [behaviour] Counted text, an image and a tool search share one step, and
/// the next request is on another model: the same shares wherever a read ends.
#[test]
fn text_shares_with_an_image_and_a_search_at_any_cut() {
    let mut first = bash();
    first["message"]["model"] = json!(MODEL);
    first["message"]["usage"]["output_tokens"] = json!(0);
    let calls = first["message"]["content"].as_array_mut().unwrap();
    calls.push(json!({"type":"tool_use","id":"search","name":"ToolSearch","input":{}}));
    let mut search = result("abcd");
    search["message"]["content"][0]["tool_use_id"] = json!("search");
    // The result weighs 4 + 39, the search 41 and the prompt 3.
    let mut next = reply("next", 60 + 87);
    next["message"]["model"] = json!("claude-next-9");
    let output = blocks(json!([{"type":"text","text":"one"}, image(PNG)]));
    let lines = [first, output, search, prompt(), next].map(|line: Value| line.to_string());
    for split in 0..lines.len() {
        let sums = pages(Source::Claude, &lines, split);
        let got = ["git", "built_in_other", "by_you"].map(|part| row(&sums, part).2[1]);
        assert_eq!(got, [43, 41, 3], "cut at {split}");
    }
}

/// [behaviour] A read that fails with text still waiting counts it before the
/// counter goes: a later save could not.
#[test]
fn a_failed_read_counts_the_text_it_holds() {
    use crate::context_composition::v2::{file::read_lines, reader::FAIL_LINE_AT};
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    let dir = ScratchDir::new("claude-read-error");
    let path = dir.join(KEY);
    let read = format!("{}\n{}\n", bash(), result("one"));
    let text = format!("{read}{}\n", reply("next", 100));
    fs::write(&path, &text).unwrap();
    let (_, mut state) = enabled();
    let before = counts();
    FAIL_LINE_AT.set(Some(read.len() as u64));
    let error = with_sink(|out| {
        let file = File::open(&path).unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        let end = text.len() as u64;
        read_lines(file, 0, end, Source::Claude, &mut state, out, until).unwrap_err()
    });
    assert_eq!(error.bytes, read.len() as u64);
    // Built once, for this count, and dropped with the read.
    assert_eq!(counts()[0], before[0] + 1);
    assert_eq!(counts()[2], before[2] + 1);
    assert!(!meter::lent_for_test());
}

/// [behaviour] An item of many empty blocks is counted on arrival, not held.
#[test]
fn many_empty_blocks_are_not_held() {
    use crate::context_composition::v2::decode::{Joined, Visible};
    use crate::context_counter::{HELD_BYTES, HELD_PART};
    with_test_lend(|| {
        let mut joined = Joined::counting(true);
        for _ in 0..HELD_BYTES / HELD_PART {
            joined.push("");
        }
        joined.push("");
        assert!(matches!(joined.into_visible(), Visible::Counted(0)));
    });
}

/// [behaviour] What is not visible text, or is too long, keeps its length.
#[test]
fn documents_references_and_long_texts_keep_their_length() {
    let data = "abcd".repeat(300);
    let items = [
        blocks(json!([{"type":"document","source":{"data":data}}])),
        blocks(json!([{"type":"text","text":"one"},{"type":"tool_reference","tool_name":"Read"}])),
        result(&"a".repeat(2 * 1024 * 1024 + 1)),
    ];
    with_test_lend(|| {
        for item in items {
            let sums = finish_claude(step(MODEL, vec![item.clone(), prompt()], 1 << 30));
            let length = row(&sums, "git").2[2];
            let want = [length, unit(1 + 4)];
            let got = shares(
                MODEL,
                vec![item, prompt()],
                length + want[1],
                ["git", "by_you"],
            );
            assert_eq!(got, want);
        }
    });
}

/// [behaviour] Only a rendering is counted: rebuilt fields are not the text
/// the model saw.
#[test]
fn attachments_are_counted_from_their_rendering_only() {
    let shown = with(
        reminder(),
        "rendered",
        json!([{"content":"one"},{"content":"two"}]),
    );
    let mut fields = reminder();
    fields.as_object_mut().unwrap().remove("rendered");
    let parts = ["reminders", "git"];
    with_test_lend(|| {
        assert_eq!(shares(MODEL, vec![shown, result("word")], 8, parts), [4, 4]);
        let items = vec![fields, result("word")];
        let sums = finish_claude(step(MODEL, items.clone(), 1 << 30));
        let length = row(&sums, "reminders").2[2];
        assert_eq!(shares(MODEL, items, length + 4, parts), [length, 4]);
    });
}

#[test]
fn notice_discloses_source_and_limitations() {
    let notice = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../NOTICE"));
    let paragraph = notice
        .split("\n\n")
        .find(|p| p.contains("ctok 1.4.0"))
        .unwrap();
    let words = paragraph.split_whitespace().collect::<Vec<_>>().join(" ");
    for statement in [
        "independent and unofficial open-source reconstruction",
        "not made or endorsed by Anthropic",
        "may differ from the counts and billing of the model provider",
    ] {
        assert!(words.contains(statement));
    }
}

#[test]
fn local_counter_has_no_provider_claim_or_remote_call() {
    use std::{fs, path::Path};

    fn inspect(path: &Path) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                if entry.file_name() != "tests" {
                    inspect(&path);
                }
                continue;
            }
            if !path.extension().is_some_and(|ext| ext == "rs") || entry.file_name() == "tests.rs" {
                continue;
            }
            let source = fs::read_to_string(&path)
                .unwrap()
                .to_lowercase()
                .replace('’', "'");
            let source = source.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                !source.contains(concat!("count_", "tokens")),
                "{}",
                path.display()
            );
            // Scope the wording rule to counting and command surfaces. Other
            // modules describe the provenance of third-party executables.
            let name = path.to_string_lossy();
            let counter = [
                "start_token_meter",
                "context_composition",
                "context_counter",
                "start_tokens",
            ]
            .iter()
            .any(|part| name.contains(part));
            if counter
                || name.contains("ottto-cli")
                || matches!(entry.file_name().to_str(), Some("main.rs" | "lib.rs"))
            {
                for term in [
                    concat!("claude ", "tokens"),
                    concat!("offi", "cial"),
                    concat!("anthropic's ", "tokenizer"),
                    concat!("billing", " equivalent"),
                    concat!("billing", "-equivalent"),
                    concat!("matches ", "billing"),
                    concat!("matches provider ", "billing"),
                    concat!("same as ", "billing"),
                    concat!("equal to ", "billing"),
                    concat!("same as ", "billed"),
                    concat!("matches ", "billed"),
                    concat!("identical to ", "billing"),
                ] {
                    assert!(!source.contains(term), "{}", path.display());
                }
            }
            if counter {
                assert!(
                    !source.contains("billing") && !source.contains("billed"),
                    "{}",
                    path.display()
                );
            }
        }
    }
    let service = Path::new(env!("CARGO_MANIFEST_DIR"));
    inspect(&service.join("src"));
    inspect(&service.join("../ottto-cli/src"));
}
