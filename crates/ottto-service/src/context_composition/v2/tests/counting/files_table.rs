//! The files a transcript's results read, and the names they are kept under.
use super::*;
use crate::composition_kinds::repository_hash;
use crate::context_counter::FileRow;

const TEXT: &str = "forty characters of text make ten tokens";

/// A checkout `repo`, a folder `outside` beside it and a link from one to the
/// other. Every file name exists in both.
fn folders() -> PathBuf {
    let root = scratch("files-table").canonicalize().unwrap();
    for part in ["objects", "refs"] {
        fs::create_dir_all(root.join("repo/.git").join(part)).unwrap();
    }
    fs::write(root.join("repo/.git/HEAD"), "x").unwrap();
    for file in [
        "src/a.rs",
        "src/b.rs",
        "src/two  spaces.md",
        "src/plain name.md",
        "src/a:b.rs",
    ] {
        for folder in ["repo", "outside/inner"] {
            let file = root.join(folder).join(file);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, "x").unwrap();
        }
    }
    std::os::unix::fs::symlink(root.join("outside/inner"), root.join("repo/linked")).unwrap();
    root
}

fn at(second: u32) -> String {
    format!("1970-01-11T00:00:{second:02}Z")
}

fn asks(root: &Path, calls: &[(&str, Value)]) -> Value {
    let calls: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(i, (name, input))| json!({"type":"tool_use","id":format!("c{i}"),"name":name,"input":input}))
        .collect();
    json!({"type":"assistant","timestamp":at(1),"requestId":"one","cwd":root.join("repo"),
        "message":{"id":"one","model":"claude-haiku-4-5","content":calls,
            "usage":{"input_tokens":100,"output_tokens":10}}})
}

fn answers(n: usize) -> Value {
    let results: Vec<Value> = (0..n)
        .map(|i| json!({"type":"tool_result","tool_use_id":format!("c{i}"),"content":TEXT}))
        .collect();
    json!({"type":"user","timestamp":at(2),"message":{"role":"user","content":results}})
}

fn read(path: &str) -> (&'static str, Value) {
    ("Read", json!({"file_path":path}))
}

/// The session's name and the files its lines read, by path and type.
fn files(root: &Path, source: Source, path: &str, lines: &[Value]) -> (String, Vec<FileRow>) {
    let path = root.join(path);
    write_records(&path, lines);
    let (mut index, _) = window_upload::tests::enabled();
    let mut state = new_parse_state(source, &path, 0).0;
    let born = Some(window_upload::FirstRead::Born(2));
    index
        .begin_counts(&mut state, harvest::Mode::Forward, 0, 1, born, 1, 100)
        .unwrap();
    let workspace = root.join("repo");
    let hash = repository_hash(&workspace).unwrap();
    let mut out = LineSink {
        replay: ReplayWatch::default(),
        replay_seed: None,
        place: None,
        sink: Sink {
            base: &Aggregate::default(),
            agg: &mut Aggregate::default(),
            contribution: &mut Contribution::default(),
            window: wide(),
            generation: 1,
        },
        names: Names::Resolve {
            cache: &mut GitRootCache::v2(),
            workspace: &workspace,
            repository_hash: Some(&hash),
        },
        stats: &mut LineStats::default(),
        copied_before: None,
        fallback_day: 10,
    };
    let until = Instant::now() + Duration::from_secs(60);
    let end = fs::metadata(&path).unwrap().len();
    let file = File::open(&path).unwrap();
    read_lines(file, 0, end, source, &mut state, &mut out, until).unwrap();
    window_upload::finish(&mut state.counts, 1, false);
    let record = serde_json::to_value(state.counts.last().unwrap()).unwrap();
    // What a day keeps to send holds no result text, no command line and no
    // folder outside the repository.
    let kept = record["units"].to_string();
    for text in [TEXT, "cat ", "outside", "linked"] {
        assert!(!kept.contains(text), "{text}");
    }
    let mut rows: Vec<FileRow> = Vec::new();
    for unit in record["units"].as_object().unwrap().values() {
        rows.extend(serde_json::from_value::<Vec<FileRow>>(unit[1]["files"].clone()).unwrap());
    }
    rows.sort();
    (state.session.to_string(), rows)
}

fn claude(root: &Path, calls: &[(&str, Value)]) -> Vec<FileRow> {
    let lines = [asks(root, calls), answers(calls.len())];
    files(root, Source::Claude, "s.jsonl", &lines).1
}

fn codex_line(kind: &str, payload: Value) -> Value {
    json!({"timestamp":at(1),"ordinal":1,"type":kind,"payload":payload})
}

/// One command a Codex cell ran in the checkout, as Codex logs it.
fn ran(root: &Path, command: Value) -> Value {
    codex_line(
        "event_msg",
        json!({"type":"item_completed","item":{"type":"CommandExecution","id":"i",
        "command":command,"cwd":root.join("repo"),"parsed_cmd":[],
        "aggregated_output":TEXT,"exit_code":0,"status":"completed"}}),
    )
}

/// The files read by one Codex cell that ran `commands`.
fn codex(root: &Path, commands: &[Value]) -> Vec<FileRow> {
    let mut lines = vec![
        codex_line("session_meta", json!({"id":"c","cwd":root.join("repo")})),
        codex_line(
            "token_usage_record",
            json!({"usage":{"input_tokens":100,"cached_input_tokens":0,
            "cache_write_input_tokens":0,"output_tokens":10,"reasoning_output_tokens":0,"total_tokens":110}}),
        ),
        codex_line(
            "response_item",
            json!({"type":"custom_tool_call","name":"exec","call_id":"k",
            "input":"const r = await tools.exec_command({});","status":"completed"}),
        ),
    ];
    lines.extend_from_slice(commands);
    let output = vec![json!({"type":"input_text","text":TEXT}); commands.len()];
    lines.push(codex_line(
        "response_item",
        json!({"type":"custom_tool_call_output","call_id":"k","output":output}),
    ));
    files(root, Source::Codex, "c.jsonl", &lines).1
}

fn row(path: Option<&str>, kind: &str, reads: u64, tokens: u64) -> FileRow {
    (path.map(Into::into), Some(kind.into()), reads, tokens)
}

#[test]
fn a_read_file_is_named_exactly_like_an_instruction_file() {
    let root = folders();
    // The forms and refusals of `path_in_repository` and `plain_name`.
    for (file, expected) in [
        ("repo/src/a.rs", Some("src/a.rs")),
        ("repo/src/plain name.md", Some("src/plain name.md")),
        ("repo/src/two  spaces.md", None),
        ("repo/src/a:b.rs", None),
        ("repo/src/gone.rs", None),
        ("repo/linked/src/a.rs", None),
        ("outside/inner/src/a.rs", None),
    ] {
        let raw = root.join(file).to_string_lossy().into_owned();
        let rows = claude(&root, &[read(&raw)]);
        let [read] = &rows[..] else {
            panic!("one file");
        };
        assert_eq!(read.0.as_deref(), expected, "{file}");
        assert_eq!((read.2, read.3), (1, 10));
    }
}

#[test]
fn a_file_outside_the_repository_or_behind_a_link_has_no_path() {
    let root = folders();
    let shell = |command: String| ("Bash", json!({"command":command}));
    let rows = claude(
        &root,
        &[
            shell("cat src/a.rs".into()),
            shell(format!("cat {}/outside/inner/src/a.rs", root.display())),
            shell("cat linked/src/a.rs".into()),
        ],
    );
    assert_eq!(
        rows,
        [row(None, "rs", 2, 20), row(Some("src/a.rs"), "rs", 1, 10)]
    );
}

#[test]
fn a_path_through_a_link_and_back_up_names_only_a_real_file_in_the_repository() {
    let root = folders();
    let shell = |path: &str| ("Bash", json!({"command":format!("cat {path}")}));
    let rows = claude(
        &root,
        &[
            // The text gives `src/b.rs`, whatever the link points at.
            shell("linked/../src/b.rs"),
            // It gives a file that is not there, then one outside.
            shell("linked/../src/gone.rs"),
            shell("linked/../../outside/inner/src/a.rs"),
        ],
    );
    assert_eq!(
        rows,
        [row(None, "rs", 2, 20), row(Some("src/b.rs"), "rs", 1, 10)]
    );
}

#[test]
fn reads_without_permission_for_names_count_by_type() {
    let root = folders();
    let call = |lines: &[Value]| files(&root, Source::Claude, "s.jsonl", lines).1;
    let calls = [read("src/a.rs"), read("src/b.rs")];
    let mut undated = answers(2);
    undated.as_object_mut().unwrap().remove("timestamp");
    assert_eq!(
        call(&[asks(&root, &calls), undated]),
        [row(None, "rs", 2, 20)]
    );

    // A refused or failed call may not have read its file.
    let mut refused = answers(2);
    refused["message"]["content"][0]["is_error"] = json!(true);
    assert_eq!(
        call(&[asks(&root, &calls), refused]),
        [row(None, "rs", 1, 10), row(Some("src/b.rs"), "rs", 1, 10)]
    );
    // Turned down by the user, without the error mark.
    let mut rejected = answers(1);
    rejected["toolUseResult"] = json!("User rejected tool use");
    assert_eq!(
        call(&[asks(&root, &calls[..1]), rejected]),
        [row(None, "rs", 1, 10)]
    );

    // One of two commands in one output has no time, so no permission.
    let command = |file: &str| ran(&root, json!(["/bin/zsh", "-lc", format!("cat {file}")]));
    let run = |second: Value| codex(&root, &[command("src/a.rs"), second]);
    let paths = |rows: &[FileRow]| rows.iter().filter_map(|r| r.0.clone()).collect::<Vec<_>>();
    let both = run(command("src/b.rs"));
    assert_eq!(paths(&both), ["src/a.rs".into(), "src/b.rs".into()]);
    let mut undated = command("src/b.rs");
    undated.as_object_mut().unwrap().remove("timestamp");
    let mixed = run(undated);
    let total = |rows: &[FileRow]| rows.iter().map(|r| r.3).sum::<u64>();
    assert_eq!(mixed, [row(None, "rs", 2, total(&both))]);
}

#[test]
fn a_codex_script_reads_files_from_the_folder_it_changes_to() {
    let root = folders();
    let rows = codex(
        &root,
        &[ran(&root, json!(["/bin/zsh", "-lc", "cd src && cat a.rs"]))],
    );
    assert_eq!(rows, [row(Some("src/a.rs"), "rs", 1, 10)]);
}

#[test]
fn quoted_text_in_a_codex_script_stays_one_argument() {
    let root = folders();
    let script = "cat 'src/plain name.md'";
    let rows = codex(&root, &[ran(&root, json!(["/bin/zsh", "-lc", script]))]);
    assert_eq!(rows, [row(Some("src/plain name.md"), "md", 1, 10)]);
}

#[test]
fn a_command_inside_quotes_of_a_codex_script_reads_no_file() {
    let root = folders();
    let script = "grep -n 'x; cat src/b.rs' src/a.rs";
    let rows = codex(&root, &[ran(&root, json!(["/bin/zsh", "-lc", script]))]);
    assert!(rows.is_empty(), "{rows:?}");
}

#[test]
fn plain_codex_commands_and_other_programs_with_a_script_flag_keep_their_files() {
    let root = folders();
    let read = vec![row(Some("src/a.rs"), "rs", 1, 10)];
    for (command, expected) in [
        (json!(["/bin/zsh", "-lc", "cat src/a.rs"]), read.clone()),
        (json!(["cat", "src/a.rs"]), read.clone()),
        (json!("cat src/a.rs"), read),
        // Not a shell known here: its script is not read.
        (json!(["nu", "-c", "cat src/a.rs"]), vec![]),
    ] {
        let rows = codex(&root, &[ran(&root, command.clone())]);
        assert_eq!(rows, expected, "{command}");
    }
}

#[test]
fn a_parent_and_its_subagent_keep_a_table_each() {
    let root = folders();
    let one = [read("src/a.rs")];
    let two = [read("src/a.rs"), read("src/a.rs")];
    let mut lines = [asks(&root, &one), answers(1)];
    lines[0]["sessionId"] = json!("parent");
    let parent = files(&root, Source::Claude, "parent.jsonl", &lines);
    let mut lines = [asks(&root, &two), answers(2)];
    lines[0]["sessionId"] = json!("parent");
    let agent = files(
        &root,
        Source::Claude,
        "parent/subagents/agent-a1.jsonl",
        &lines,
    );
    let named = |reads| vec![row(Some("src/a.rs"), "rs", reads, 10 * reads)];
    assert_eq!(parent, ("parent".into(), named(1)));
    assert_eq!(agent, ("parent_agent-a1".into(), named(2)));
}
