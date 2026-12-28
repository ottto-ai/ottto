//! One command line with several programs: a row for each, one call in all.
use super::*;
use columns::tests::decode;

/// Calls, failed calls, tokens and extra commands of a row.
type Counts = [u64; 4];

/// The rows with a call, tokens or an extra command, by kind and program.
fn split(day: &DaySums) -> Vec<(&str, &str, Counts)> {
    let extra = day.extra_calls.as_ref().unwrap();
    let extra: Vec<_> = extra.iter().flat_map(|(_, rows)| rows).collect();
    let mut found: Vec<_> = (day.windows.iter().flat_map(|(_, rows)| rows))
        .filter(|(key, ..)| key.2.is_some() && &*key.0 != "tool_call_text")
        .map(|(key, model, cells)| {
            let extra = extra.iter().find(|row| (&row.0, &row.1) == (key, model));
            let counts = [cells[0], cells[4], cells[1], extra.map_or(0, |row| row.2)];
            (&*key.0, key.2.as_deref().unwrap(), counts)
        })
        .collect();
    found.sort();
    found
}

/// `count` lines.
fn text(count: usize) -> String {
    vec!["forty characters of text make ten tokens"; count].join("\n")
}

fn claude(script: &str, output: &str, failed: bool) -> DaySums {
    let mut call = bash();
    call["message"]["content"][0]["input"]["command"] = json!(script);
    let mut result = result(output);
    if failed {
        result["message"]["content"][0]["is_error"] = json!(true);
    }
    let mut next = reply("second", 1060);
    // Input has its types only with a model.
    for reply in [&mut call, &mut next] {
        reply["message"]["model"] = json!("claude-opus-5-6");
    }
    finish_claude([call, result, next])
}

fn codex(script: &str, output: &str, failed: bool) -> DaySums {
    let mut item = command(script, output);
    if failed {
        item["status"] = json!("failed");
        item["exit_code"] = json!(1);
    }
    codex_days([
        json!({"type":"turn_context","payload":{"model":"gpt-6-astra"}}).to_string(),
        cell(1, "c1"),
        usage(2, 1, 100, 10, 0),
        inner(3, item),
        cell_output(4, "c1", &[output]),
        usage(5, 2, 1110, 0, 0),
    ])
}

const READERS: [fn(&str, &str, bool) -> DaySums; 2] = [claude, codex];

/// The tokens of a command's rows, its own text apart.
fn total(day: &DaySums) -> u64 {
    split(day).iter().map(|row| row.2[2]).sum()
}

/// A cell summed over all rows of a day.
fn sum(day: &DaySums, cell: usize) -> u64 {
    let rows = day.windows.iter().flat_map(|(_, rows)| rows);
    rows.map(|row| row.2[cell]).sum()
}

/// [money] [behaviour] The output is divided by the lines each program may
/// print. The command counts once, under the program that prints the most, and
/// the others say they ran in it. No token is lost or added.
#[test]
fn each_program_has_its_lines_and_the_command_counts_once() {
    for read in READERS {
        let script = "git status | head -20; sed -n '1,60p' a.rs; rg x | head -20";
        for failed in [false, true] {
            let day = read(script, &text(100), failed);
            let all = total(&day);
            let one = read("sed -n '1,60p' a.rs", &text(100), failed);
            assert_eq!(
                [0, 1, 4].map(|c| sum(&day, c)),
                [0, 1, 4].map(|c| sum(&one, c))
            );
            // Divided, so no row's tokens are measured on their own.
            for part in ["git", "search", "shell_read"] {
                assert_eq!(row(&day, part).2[9], 0, "{part}");
            }
            let near = |tokens: u64, part: u64| tokens.abs_diff(all * part / 100) <= 1;
            let rows = split(&day);
            let [("git", "git status", git), ("search", "rg", rg), ("shell_read", "sed", sed)] =
                rows[..]
            else {
                panic!("{rows:?}");
            };
            assert!(near(git[2], 20) && near(rg[2], 20) && near(sed[2], 60));
            assert_eq!([sed[0], sed[1], sed[3]], [1, u64::from(failed), 0]);
            assert_eq!([git[0], git[1], git[3]], [0, 0, 1]);
            assert_eq!([rg[0], rg[1], rg[3]], [0, 0, 1]);
        }
    }
}

/// [behaviour] A program without a limit has what the others leave of the
/// output's lines.
#[test]
fn a_program_without_a_limit_has_the_rest_of_the_lines() {
    for read in READERS {
        let day = read("rg x | head -10; cat a.rs", &text(100), false);
        let rows = split(&day);
        let [("search", "rg", rg), ("shell_read", "cat", cat)] = rows[..] else {
            panic!("{rows:?}");
        };
        assert!(rg[2].abs_diff(total(&day) / 10) <= 1, "{rows:?}");
        assert_eq!(([rg[0], rg[3]], [cat[0], cat[3]]), ([0, 1], [1, 0]));
    }
}

/// [money] Programs without a limit share what is left also when it is no
/// whole number of lines, and the end of the last line begins no new one.
#[test]
fn the_rest_of_the_lines_is_shared_exactly() {
    let script = "rg x | head -2; git status; cat a.rs";
    let long = text(5).replace("forty", &"forty".repeat(200));
    for (read, output) in [(READERS[0], long.clone()), (READERS[1], long + "\n")] {
        let day = read(script, &output, false);
        let rows = split(&day);
        let [("git", _, git), ("search", _, rg), ("shell_read", _, cat)] = rows[..] else {
            panic!("{rows:?}");
        };
        // 2 lines, 1.5 and 1.5 of 5.
        let all = total(&day);
        assert!(rg[2].abs_diff(all * 4 / 10) <= 1, "{rows:?}");
        assert!(git[2].abs_diff(all * 3 / 10) <= 1, "{rows:?}");
        assert!(cat[2].abs_diff(git[2]) <= 1, "{rows:?}");
    }
}

/// [behaviour] A program that ran for two kinds of work ran in one command.
#[test]
fn a_program_with_two_rows_is_counted_once() {
    for read in READERS {
        let script = "cat a.rs skills/x/SKILL.md; rg x; cat b.rs";
        let day = read(script, &text(60), false);
        let rows = split(&day);
        let rows: Vec<_> = rows
            .iter()
            .map(|row| (row.0, row.1, row.2[0], row.2[3]))
            .collect();
        let expected = [
            ("search", "rg", 0, 1),
            ("shell_read", "cat", 0, 0),
            ("skill_file", "cat", 1, 0),
        ];
        assert_eq!(rows, expected);
    }
}

/// [behaviour] The same beside another main program: one extra command, on one
/// of its rows.
#[test]
fn a_program_with_two_rows_beside_the_main_one_ran_in_one_more_command() {
    for read in READERS {
        let script = "sed -n '1,90p' a.rs; cat b.rs skills/x/SKILL.md | head -20";
        let day = read(script, &text(110), false);
        let mut cat: Vec<_> = split(&day).into_iter().filter(|r| r.1 == "cat").collect();
        cat.sort_by_key(|row| row.2[3]);
        let [(_, _, none), (_, _, one)] = cat[..] else {
            panic!("{cat:?}");
        };
        assert_eq!(([none[0], none[3]], [one[0], one[3]]), ([0, 0], [0, 1]));
        assert_eq!(sum(&day, 0), 1);
    }
}

/// [money] A part that shows one line has no row. The parts beside it have its
/// tokens, so the command has all of them, by type too, and one call.
#[test]
fn a_part_of_one_line_leaves_its_tokens_to_the_others() {
    // Only the first one's sample has input types.
    for (read, typed) in READERS.into_iter().zip([true, false]) {
        let types = |day: &DaySums| {
            let rows = day.types.iter().flat_map(|(_, rows)| rows);
            rows.fold([0; 5], |mut all: [u64; 5], row| {
                all.iter_mut().zip(row.2).for_each(|(all, by)| *all += by);
                all
            })
        };
        let others = "rg x | head -20; sed -n '1,60p' a.rs";
        let day = read(&format!("pwd; date; {others}"), &text(82), false);
        let without = read(others, &text(80), false);
        let rows = split(&day);
        let [("search", "rg", rg), ("shell_read", "sed", sed)] = rows[..] else {
            panic!("{rows:?}");
        };
        assert!(sed[2].abs_diff(3 * rg[2]) <= 3, "{rows:?}");
        assert_eq!(
            [0, 1, 4].map(|c| sum(&day, c)),
            [0, 1, 4].map(|c| sum(&without, c))
        );
        assert_eq!(types(&day), types(&without));
        assert_eq!(types(&day) != [0; 5], typed);
    }
}

/// [behaviour] In a loop nobody knows how much each program printed: equal
/// parts, a row for each kind of work.
#[test]
fn a_loop_has_equal_parts_and_a_row_for_each_kind() {
    for read in READERS {
        let script = "for f in a b; do cat $f; rg x $f | head -5; sed -n '1,90p' $f; done";
        let day = read(script, &text(90), false);
        let rows = split(&day);
        let [("search", "rg", rg), ("shell_read", "cat + sed", both)] = rows[..] else {
            panic!("{rows:?}");
        };
        assert!(both[2].abs_diff(2 * rg[2]) <= 2, "{rows:?}");
        assert_eq!(([rg[0], rg[3]], [both[0], both[3]]), ([0, 1], [1, 0]));
    }
}

/// [behaviour] The whole output of a command is large or not. Each program has
/// its own tokens of it, the main one the count.
#[test]
fn a_large_output_is_the_whole_commands() {
    for read in READERS {
        let day = read("rg x | head -100; cat a.rs | head -900", &text(1000), false);
        let rows = day.large.iter().flatten().flat_map(|(_, rows)| rows);
        let mut rows: Vec<_> = rows
            .map(|(key, _, cells)| (key.2.as_deref(), *cells))
            .collect();
        rows.sort();
        let [(Some("cat"), [1, most]), (Some("rg"), [0, few])] = rows[..] else {
            panic!("{rows:?}");
        };
        assert!(most + few > 5000 && few < 5000, "{rows:?}");
        assert!(most.abs_diff(9 * few) <= 9, "{rows:?}");
        // Neither part of a small output is large.
        let day = read("rg x | head -10; cat a.rs | head -90", &text(100), false);
        assert!(day.large.iter().flatten().all(|(_, rows)| rows.is_empty()));
    }
}

/// [behaviour] An image stays with the main program and none of it is a file's
/// text. Whether the output is large, its image included, holds for all rows.
#[test]
fn an_image_stays_with_the_main_program() {
    let image = json!({"type":"image","source":{"type":"base64",
        "media_type":"image/png","data":PNG}});
    for (script, main) in [
        ("git status; cat /work/a.rs", "git"),
        ("cat /work/a.rs; git status", "shell_read"),
    ] {
        let days = [false, true].map(|with_image| {
            let mut call = bash();
            call["message"]["content"][0]["input"]["command"] = json!(script);
            let mut result = result("");
            let mut content = vec![json!({"type":"text","text":text(20)})];
            content.extend(with_image.then(|| image.clone()));
            result["message"]["content"][0]["content"] = json!(content);
            // All of the result is paid for, so each length is a whole one.
            finish_claude([call, result, reply("second", 9000)])
        });
        let other = if main == "git" { "shell_read" } else { "git" };
        let [none, one] = days.each_ref().map(|day| row(day, other).2[2]);
        assert_eq!(none, one, "{script}");
        let [none, one] = days.each_ref().map(|day| row(day, main).2);
        assert!(one[2] > none[2] && one[10] == 1, "{script}");
        // The file has no more than its text.
        let costs = days.each_ref().map(|day| {
            let reads = day.file_costs.as_ref().unwrap().reads();
            reads.iter().map(|file| file.3).collect::<Vec<_>>()
        });
        assert_eq!(costs[0], costs[1], "{script}");
    }
    let text = text(500);
    let day = codex_days([
        json!({"type":"turn_context","payload":{"model":"gpt-6-astra"}}).to_string(),
        cell(1, "c1"),
        usage(2, 1, 100, 10, 0),
        inner(3, command("git status; rg x", &text[..19_896])),
        item(
            4,
            json!({"type":"custom_tool_call_output","call_id":"c1","output":[
                {"type":"input_text","text":&text[..19_896]},
                {"type":"input_image","image_url":format!("data:image/png;base64,{PNG}")}]}),
        ),
        usage(5, 2, 9000, 0, 0),
    ]);
    let large = day.large.iter().flatten().flat_map(|(_, rows)| rows);
    let mut large: Vec<_> = large.map(|row| (row.0 .2.as_deref(), row.2)).collect();
    large.sort();
    let [(Some("git status"), [1, git]), (Some("rg"), [0, rg])] = large[..] else {
        panic!("{large:?}");
    };
    assert_eq!((git - rg, git + rg), (59, 4_974 + 59));
}

/// [money] The rows of a large output have its tokens, none more or less, also
/// where the text is counted for the split.
#[test]
fn the_rows_of_a_large_output_add_up_to_it() {
    let sum = |script: &str| {
        let words: Vec<_> = (0..3031)
            .map(|_| json!({"type":"text","text":"one"}))
            .collect();
        let mut call = bash();
        call["message"]["model"] = json!("claude-opus-5-6");
        call["message"]["content"][0]["input"]["command"] = json!(script);
        let mut result = result("");
        result["message"]["content"][0]["content"] = json!(words);
        let day = finish_claude([call, result, reply("second", 9000)]);
        let rows = day.large.iter().flatten().flat_map(|(_, rows)| rows);
        rows.fold([0; 2], |all, row| [all[0] + row.2[0], all[1] + row.2[1]])
    };
    crate::start_token_meter::with_test_lend(|| {
        for script in [
            "rg x",
            "git status; rg x",
            "git status; rg x; cat f | head -7",
        ] {
            assert_eq!(sum(script), [1, 5001], "{script}");
        }
    });
}

/// [behaviour] A Codex command that ends after its cell returned counts then,
/// for all its programs, and not before.
#[test]
fn programs_count_when_their_codex_command_ends() {
    let script = "git status | head -30; rg x";
    let named = json!({"type":"custom_tool_call","name":"exec","call_id":"c1","input":
        format!("const r = await tools.exec_command({{cmd: \"{script}\"}});")});
    let day = |late: bool| {
        let mut call: Value = serde_json::from_str(&item(1, named.clone())).unwrap();
        call["ordinal"] = json!(1);
        let mut output: Value =
            serde_json::from_str(&cell_output(3, "c1", &["Script running"])).unwrap();
        output["ordinal"] = json!(3);
        let mut lines = vec![
            call.to_string(),
            usage(2, 1, 100, 10, 0),
            output.to_string(),
        ];
        lines.extend(late.then(|| inner(4, with(command(script, "clean"), "id", json!("exec-1")))));
        lines.push(usage(5, 2, 200, 0, 0));
        codex_days(lines)
    };
    let extra = |day: &DaySums| {
        let rows = day.extra_calls.iter().flatten().flat_map(|(_, rows)| rows);
        rows.map(|row| (row.0 .2.as_deref().unwrap().to_owned(), row.2))
            .collect::<Vec<_>>()
    };
    assert_eq!(extra(&day(false)), []);
    assert_eq!(extra(&day(true)), [("rg".to_owned(), 1)]);
}

/// [behaviour] A direct Codex call counts at its own result, for all its
/// programs, also without an item and beside another command's.
#[test]
fn programs_of_a_direct_codex_call_count_with_it() {
    let arguments = json!({"cmd":"git status | head -30; rg x"}).to_string();
    let named =
        json!({"type":"function_call","name":"exec_command","call_id":"d","arguments":arguments});
    let output = json!({"type":"function_call_output","call_id":"d","output":"clean"});
    for (late, ends) in [(false, false), (true, false), (false, true)] {
        let mut lines = vec![item(1, named.clone()), usage(2, 1, 100, 10, 0)];
        let other = with(command("ls", "a.rs"), "id", json!("exec-1"));
        lines.extend(late.then(|| inner(3, other)));
        let mut result: Value = serde_json::from_str(&item(4, output.clone())).unwrap();
        result["ordinal"] = json!(4);
        lines.push(result.to_string());
        let own = with(command("git status; rg x", "clean"), "id", json!("d"));
        lines.extend(ends.then(|| inner(5, own)));
        lines.push(usage(6, 2, 200, 0, 0));
        let day = codex_days(lines);
        let extra = day.extra_calls.iter().flatten().flat_map(|(_, rows)| rows);
        let extra: Vec<_> = extra
            .map(|row| (row.0 .2.as_deref().unwrap(), row.2))
            .collect();
        assert_eq!(extra, [("rg", 1)], "{late} {ends}");
        assert_eq!(cell_sum(&day, 0), 1 + u64::from(late), "{late} {ends}");
    }
}

/// [behaviour] The item of a direct Codex call that ends after its result, in
/// the next call: its programs were counted, and are not again.
#[test]
fn programs_of_a_late_direct_call_count_once() {
    let numbered = |line: String, ordinal: u32| {
        let mut line: Value = serde_json::from_str(&line).unwrap();
        line["ordinal"] = json!(ordinal);
        line.to_string()
    };
    let call = |second, id: &str, script: &str| {
        let arguments = json!({"cmd":script}).to_string();
        item(
            second,
            json!({"type":"function_call","name":"exec_command","call_id":id,"arguments":arguments}),
        )
    };
    let output = |second, id: &str| {
        let output = json!({"type":"function_call_output","call_id":id,"output":"a.rs"});
        numbered(item(second, output), second)
    };
    let script = "git status | head -30; rg x";
    for in_a_cell in [false, true] {
        let (next, ended, result) = if in_a_cell {
            let result = numbered(cell_output(8, "b", &["a.rs"]), 8);
            (cell(4, "b"), "exec-1", result)
        } else {
            (call(4, "b", "ls"), "b", output(8, "b"))
        };
        let day = codex_days([
            call(1, "a", script),
            usage(2, 1, 100, 10, 0),
            output(3, "a"),
            next,
            usage(5, 2, 200, 10, 0),
            inner(6, with(command("ls", "a.rs"), "id", json!(ended))),
            inner(7, with(command(script, "clean"), "id", json!("a"))),
            result,
            usage(9, 3, 300, 0, 0),
        ]);
        let extra = day.extra_calls.iter().flatten().flat_map(|(_, rows)| rows);
        let extra: Vec<_> = extra
            .map(|row| (row.0 .2.as_deref().unwrap(), row.2))
            .collect();
        assert_eq!(extra, [("rg", 1)], "{in_a_cell}");
        assert_eq!(cell_sum(&day, 0), 2, "{in_a_cell}");
    }
}

/// [money] The files a program shows are in its own row, with its tokens.
#[test]
fn a_file_has_the_lines_its_program_printed() {
    for read in READERS {
        let script = "rg x | head -10; sed -n '1,90p' /work/a.rs";
        let day = read(script, &text(100), false);
        let rows = split(&day);
        assert!(rows.iter().any(|row| row.1 == "sed"), "{rows:?}");
        let length = row(&day, "shell_read").2[2];
        let files = day.file_costs.as_ref().unwrap().reads();
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(
            length > 0 && files[0].3.abs_diff(length) <= 1,
            "{files:?} {length}"
        );
        // The lines of the search are none of its.
        assert!(length.abs_diff(sum(&day, 2) * 9 / 10) <= sum(&day, 2) / 50);
    }
}

/// [format] A call an earlier build saved, still open when this one starts,
/// has no programs: its result keeps one row.
#[test]
fn a_call_an_earlier_build_saved_keeps_one_row() {
    let mut call = bash();
    call["message"]["content"][0]["input"]["command"] = json!("git status; rg x");
    let (_, mut state) = enabled();
    with_sink(|out| {
        claude::handle_line(out, &mut state, call.to_string().as_bytes());
        let mut saved = json!(StoredParse::from_state(&state));
        let calls = saved["open_calls"].as_array_mut().unwrap();
        for call in calls {
            assert!(call.as_object_mut().unwrap().remove("programs").is_some());
        }
        let saved: StoredParse = serde_json::from_value(saved).unwrap();
        let counts = std::mem::take(&mut state.counts);
        state = saved.into_state().unwrap();
        state.counts = counts;
        for line in [result(&text(10)), reply("second", 1060)] {
            claude::handle_line(out, &mut state, line.to_string().as_bytes());
        }
    });
    finish(&mut state.counts, 99, true);
    let day = &state.counts[0].units.first_key_value().unwrap().1 .1;
    let rows = split(day);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        (rows[0].0, rows[0].2[0], rows[0].2[3]),
        ("git + search", 1, 0)
    );
}

/// [behaviour] Extra commands wait for the request that carries the result,
/// over a save too. A day an earlier build counted in part does not know them.
#[test]
fn extra_commands_need_a_whole_day() {
    let day = claude("git status | head -20; rg x | head -30", &text(50), false);
    let extra = |day: &DaySums| {
        let list = day.extra_calls.as_ref().unwrap();
        list.iter()
            .flat_map(|(_, rows)| rows)
            .map(|row| row.2)
            .sum::<u64>()
    };
    let mut twice = day.clone();
    twice.merge(&day);
    assert_eq!((extra(&day), extra(&twice)), (1, 2));
    let mut old = json!(day);
    old.as_object_mut().unwrap().remove("extra_calls");
    let mut old: DaySums = serde_json::from_value(old).unwrap();
    old.merge(&day);
    assert_eq!(old.extra_calls, None);
}

/// [format] The number is the last column of a row by type, only when the
/// server takes it and the whole day counted it.
#[test]
fn rows_by_type_end_with_the_extra_commands() {
    let ends = |large: bool, extra: bool, known: bool| {
        let mut e = Example::new(|record| {
            let mut sums = rows(2, 1);
            let window = &sums.windows[0];
            let (first, second) = (window.1[0].0.clone(), window.1[1].0.clone());
            sums.types = vec![(window.0, vec![(second, None, [0, 0, 0, 9, 0])])];
            sums.extra_calls = known.then(|| vec![(window.0, vec![(first, None, 3)])]);
            record.units.clear();
            record.units.insert(10, (7, sums));
        });
        e.relay.live = Some(Hint {
            token_types: true,
            large_outputs: large,
            extra_calls: extra,
            ..hint("a", 12)
        });
        e.run(false);
        let body = decode(&e.relay.bodies[0]);
        let rows = body["units"][0]["rows"].as_array().unwrap();
        rows.iter()
            .map(|row| row.as_array().unwrap()[20..].to_vec())
            .collect::<Vec<_>>()
    };
    let (without, large) = ([[0, 0], [9, 0]], [[0, 0, 0, 0], [9, 0, 0, 0]]);
    assert_eq!(ends(false, false, true), without);
    assert_eq!(ends(false, true, true), without);
    assert_eq!(ends(true, false, true), large);
    assert_eq!(ends(true, true, false), large);
    assert_eq!(ends(true, true, true), [[0, 0, 0, 0, 3], [9, 0, 0, 0, 0]]);
}
