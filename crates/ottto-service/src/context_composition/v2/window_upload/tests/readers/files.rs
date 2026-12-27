//! Both readers bind a file to its tool result before the prompt is measured.
use super::*;
use crate::start_token_meter::with_test_lend;

const TEXT: &str = "an output long enough to have several tokens for each share";

/// `all`: the files have the whole paid row, whatever else the command did.
fn check(source: Source, lines: Vec<String>, commands: usize, all: bool) {
    for began in [1, i64::MAX] {
        check_from(began, source, &lines, commands, all);
    }
}

fn check_from(began: i64, source: Source, lines: &[String], commands: usize, all: bool) {
    let run = |labels, checkpoint| {
        read_since(
            source,
            lines.to_vec(),
            labels,
            CopiedMode::Own,
            (began, 0, 1),
            checkpoint,
        )
    };
    let (day, restored, plain) =
        with_test_lend(|| (run(true, false), run(true, true), run(false, true)));
    assert_eq!(day.file_costs, restored.file_costs);
    assert_eq!(restored.windows, plain.windows);
    assert_eq!(restored.types, plain.types);
    assert_eq!(restored.large, plain.large);
    let costs = restored.file_costs.unwrap();
    let reads = costs.reads();
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].0.as_deref(), Some("a.rs"));
    assert_eq!(reads[0].2, 1);
    let mut paid = 0;
    for (parent, counts) in costs.entries.values().flatten() {
        if counts[5] == 0 {
            continue;
        }
        paid += 1;
        let (model, part, tool, command) = parent.as_ref().unwrap();
        let types = restored
            .types
            .iter()
            .flat_map(|(_, rows)| rows)
            .filter(|(key, m, _)| (&key.0, &key.1, &key.2, m) == (part, tool, command, model))
            .map(|(_, _, types)| types);
        let mut row = [0; 4];
        for cells in types {
            for i in 0..4 {
                row[i] += cells[i];
            }
        }
        assert!(counts[2..].iter().zip(row).all(|(&a, b)| a <= b));
        assert!(!all || counts[2..] == row);
    }
    assert_eq!(paid, commands);
}

#[test]
fn mixed_shell_output_keeps_the_parent_command() {
    let mut first = bash();
    first["message"]["content"][0]["input"]["command"] = json!("cat /work/repo/a.rs && git log");
    let mut second = reply("second", 460);
    for (n, line) in [(1, &mut first), (3, &mut second)] {
        line["timestamp"] = json!(at(n));
        line["requestId"] = json!(format!("r{n}"));
        line["message"]["model"] = json!("claude-haiku-4-5");
        line["message"]["usage"]["output_tokens"] = json!(1);
        line["message"]["stop_reason"] = json!("end_turn");
    }
    let answer = with(result(TEXT), "timestamp", json!(at(2)));
    check(
        Source::Claude,
        vec![first.to_string(), answer.to_string(), second.to_string()],
        1,
        true,
    );
}

#[test]
fn two_commands_read_the_same_file_once_with_two_paid_parents() {
    let native = |second, input, total| {
        let tokens = |n: u64| {
            json!({"input_tokens":n,"cached_input_tokens":0,
            "output_tokens":0,"reasoning_output_tokens":0,"total_tokens":n})
        };
        json!({"timestamp":at(second),"type":"token_usage_record","payload":{
            "thread_id":"session","turn_id":"1","response_id":format!("r{second}"),
            "usage":tokens(input),"thread_token_usage":tokens(total)}})
        .to_string()
    };
    let more = "second output with several more words to count";
    check(
        Source::Codex,
        vec![
            event(1, json!({"type":"task_started","turn_id":"1"})),
            cell(2, "id"),
            native(3, 100, 100),
            inner(4, command("cat /work/repo/a.rs", TEXT)),
            inner(5, command("head /work/repo/a.rs", more)),
            cell_output(6, "id", &[TEXT, more]),
            native(7, 500, 600),
        ],
        2,
        false,
    );
}

#[test]
fn groups_and_refusals_never_keep_the_original_path() {
    use crate::composition_kinds::{GitRootCache, Part};
    use crate::context_counter::files::Place;
    let mut cache = GitRootCache::v2();
    cache.home = Some("/work".into());
    with_sink(|out| {
        let rejected = out
            .file_share(Part::FileTool, Some("/work/repo/bad:name.rs"), true)
            .unwrap();
        assert!(!rejected.listed());
    });
    let mut out = LineSink {
        names: Names::Resolve {
            cache: &mut cache,
            repository_hash: None,
        },
        replay: Default::default(),
        replay_seed: None,
        place: None,
        sink: Sink {
            base: &Default::default(),
            agg: &mut Default::default(),
            contribution: &mut Default::default(),
            window: aggregate::Window::ending(12),
            generation: 1,
        },
        stats: &mut Default::default(),
        copied_before: None,
        fallback_day: 12,
    };
    let user = format!("{}x/a.rs", ottto_protocol::path_roots::var_folders());
    let real = format!("/private{user}");
    for (raw, place) in [
        ("/work/.claude/plans/a.rs", Place::Agent),
        ("/work/.codex/notes/a.rs", Place::Agent),
        ("/tmp/a.rs", Place::Temporary),
        ("/private/var/tmp/a.rs", Place::Temporary),
        (&user, Place::Temporary),
        (&real, Place::Temporary),
        ("/etc/hosts", Place::Outside),
    ] {
        let name = out.file_share(Part::FileTool, Some(raw), true).unwrap();
        assert!(name.0 == Some(place) && name.1.is_none());
        assert!(!out
            .file_share(Part::FileTool, Some(raw), false)
            .unwrap()
            .listed());
    }
}
