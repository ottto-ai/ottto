//! Commands Codex logs as a list: the shell, a flag and the script.
use super::*;

/// Long enough that every file a command reads gets tokens.
const TEXT: &str = "forty characters of text make ten tokens";

/// The lines of one cell in `/work/repo` that ran `list`, before its output.
fn ran(list: Value) -> [String; 3] {
    let item = with(command("", TEXT), "command", list);
    let item = with(item, "cwd", json!("/work/repo"));
    [cell(1, "id"), usage(2, 1, 100, 10, 0), inner(2, item)]
}

fn output() -> [String; 2] {
    [cell_output(3, "id", &[TEXT]), usage(4, 2, 220, 0, 0)]
}

fn day(list: Value) -> DaySums {
    codex_days(ran(list).into_iter().chain(output()))
}

/// The files a day names, each read once.
fn files(day: &DaySums) -> Vec<String> {
    let rows = day.file_costs.as_ref().unwrap().reads();
    assert!(rows.iter().all(|row| row.2 == 1), "{rows:?}");
    rows.iter()
        .map(|row| row.0.as_deref().unwrap().to_owned())
        .collect()
}

#[test]
fn a_command_list_names_the_files_its_script_reads() {
    let script = |script: &str| json!(["/bin/zsh", "-lc", script]);
    for (list, expected) in [
        (script("cat src/a.rs"), &["src/a.rs"][..]),
        (script("cd src && cat a.rs"), &["src/a.rs"]),
        (script("cat 'src/plain name.md'"), &["src/plain name.md"]),
        (script("grep -n 'x; cat src/b.rs' src/a.rs"), &[]),
        (json!(["cat", "src/plain name.md"]), &["src/plain name.md"]),
        (json!("cat src/a.rs"), &["src/a.rs"]),
        // Not a shell known here: its script is not read.
        (json!(["nu", "-c", "cat src/a.rs"]), &[]),
    ] {
        assert_eq!(files(&day(list.clone())), expected, "{list}");
    }
}

#[test]
fn a_command_list_has_the_name_of_the_programs_its_script_runs() {
    for (script, part, name) in [
        ("git commit -m tidy", "git", "git commit"),
        ("git commit -m 'tidy; cargo test'", "git", "git commit"),
        ("cd src && cat a.rs", "shell_read", "cat"),
    ] {
        let day = day(json!(["/bin/zsh", "-lc", script]));
        assert_eq!(row(&day, part).0 .2.as_deref(), Some(name), "{script}");
    }
}

/// An earlier build saved an open call's list as its words joined by spaces.
#[test]
fn a_saved_call_with_joined_words_still_names_its_file() {
    let (mut index, mut state) = enabled();
    index.gate.current.labels_on_since = Some(0);
    index.gate.labels_confirmed_at = Some(1);
    state.counts[0].labels_on_since = Some(0);
    state.counts[0].labels_confirmed_at = Some(1);
    state.counts[0].names_since = index.gate.names_since();
    with_sink(|out| {
        for line in ran(json!(["/bin/zsh", "-lc", "cat src/a.rs"])) {
            codex::handle_line(out, &mut state, line.as_bytes());
        }
        out.settle_text(&mut state);
        state = save(&mut state, 1, 1);
        let mut saved = json!(StoredParse::from_state(&state));
        let command = &mut saved["open_calls"][0]["items"][0]["Command"]["command"];
        assert_eq!(*command, json!("cat src/a.rs"));
        *command = json!("/bin/zsh -lc cat src/a.rs");
        let saved: StoredParse = serde_json::from_value(saved).unwrap();
        state = saved.into_state().unwrap();
        index
            .begin_counts(&mut state, Mode::Forward, 1, 2, None, 2, 100)
            .unwrap();
        for line in output() {
            codex::handle_line(out, &mut state, line.as_bytes());
        }
    });
    finish(&mut state.counts, 99, true);
    let units = &state.counts[0].units;
    assert_eq!(units.len(), 1);
    assert_eq!(files(&units.first_key_value().unwrap().1 .1), ["src/a.rs"]);
}
