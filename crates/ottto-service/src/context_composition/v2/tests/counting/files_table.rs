//! The files a transcript's results read, and the names they are kept under.
use super::*;
use crate::composition_kinds::repository_hash;
use crate::context_counter::FileRow;

mod daily_list;
mod from_a_root;
mod home_folder;
mod other_repositories;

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
    let (session, rows, _) = lists(root, source, path, lines);
    (session, rows)
}

/// `files`, and the totals the daily list is made from.
fn lists(
    root: &Path,
    source: Source,
    path: &str,
    lines: &[Value],
) -> (String, Vec<FileRow>, Aggregate) {
    let path = root.join(path);
    write_records(&path, lines);
    // A file from the import: counting begins the day after its lines.
    let mut index = window_upload::tests::counting_from(11 * 86_400_000_000_000);
    let mut state = new_parse_state(source, &path, 0).0;
    let first = Some(window_upload::FirstRead::Imported);
    index
        .begin_counts(&mut state, harvest::Mode::Forward, 0, 1, first, 1, 100)
        .unwrap();
    let workspace = root.join("repo");
    let hash = repository_hash(&workspace).unwrap();
    let mut agg = Aggregate::default();
    let mut cache = GitRootCache::v2();
    cache.home = Some(root.to_path_buf());
    let mut out = LineSink {
        replay: ReplayWatch::default(),
        replay_seed: None,
        place: None,
        sink: Sink {
            base: &Aggregate::default(),
            agg: &mut agg,
            contribution: &mut Contribution::default(),
            window: Window {
                floor: 0,
                period_floor: 0,
                ..wide()
            },
            generation: 1,
        },
        names: Names::Resolve {
            cache: &mut cache,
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
    // folder above the home folder.
    let kept = record["units"].to_string();
    for text in [TEXT, "cat ", root.to_str().unwrap(), "linked"] {
        assert!(!kept.contains(text), "{text}");
    }
    let mut rows: Vec<FileRow> = Vec::new();
    for unit in record["units"].as_object().unwrap().values() {
        let saved: crate::context_counter::DaySums =
            serde_json::from_value(unit[1].clone()).unwrap();
        rows.extend(saved.file_costs.unwrap().reads());
    }
    rows.sort();
    (state.session.to_string(), rows, agg)
}

#[test]
fn the_own_repository_keeps_its_paths_inside_an_agent_folder() {
    use crate::context_counter::files::Place;
    let root = folders();
    fs::create_dir_all(root.join(".claude/other/.git/objects")).unwrap();
    fs::create_dir_all(root.join(".claude/other/.git/refs")).unwrap();
    fs::write(root.join(".claude/other/.git/HEAD"), "x").unwrap();
    fs::write(root.join(".claude/other/a.rs"), "x").unwrap();
    fs::rename(root.join("repo"), root.join(".claude/repo")).unwrap();
    let hash = repository_hash(&root.join(".claude/repo")).unwrap();
    let mut cache = GitRootCache::v2();
    cache.home = Some(root.clone());
    let mut names = Names::Resolve {
        cache: &mut cache,
        repository_hash: Some(&hash),
    };
    for (file, place, path) in [
        (".claude/repo/src/a.rs", None, Some("src/a.rs")),
        (".claude/other/a.rs", Some(Place::Agent), None),
        (
            "outside/inner/src/a.rs",
            Some(Place::Outside),
            Some(":outside/inner/src/a.rs"),
        ),
        ("outside/inner/src/gone.rs", None, None),
    ] {
        let name = names.file_name(root.join(file).to_str().unwrap(), true);
        assert!(name.0 == place, "{file}");
        assert_eq!(name.1.as_deref(), path, "{file}");
    }
    // Four paths looked up, the one without a place also for being there.
    assert_eq!(cache.checked(), 5);
    let mut names = Names::Resolve {
        cache: &mut cache,
        repository_hash: Some(&hash),
    };
    for file in ["outside/inner/src/a.rs", "outside/inner/src/gone.rs"] {
        names.file_name(root.join(file).to_str().unwrap(), true);
    }
    assert_eq!(cache.checked(), 5, "a path is asked once a scan");
}

fn claude(root: &Path, calls: &[(&str, Value)]) -> Vec<FileRow> {
    let lines = [asks(root, calls), answers(calls.len())];
    files(root, Source::Claude, "s.jsonl", &lines).1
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
    let line = |kind: &str, payload: Value| json!({"timestamp":at(1),"ordinal":1,"type":kind,"payload":payload});
    let command = |file: &str| {
        line(
            "event_msg",
            json!({"type":"item_completed","item":{"type":"CommandExecution","id":"i",
            "command":["/bin/zsh","-lc",format!("cat {file}")],"cwd":root.join("repo"),"parsed_cmd":[],
            "aggregated_output":TEXT,"exit_code":0,"status":"completed"}}),
        )
    };
    let run = |second: Value| {
        let lines = [
            line("session_meta", json!({"id":"c","cwd":root.join("repo")})),
            line(
                "token_usage_record",
                json!({"usage":{"input_tokens":100,"cached_input_tokens":0,
                "cache_write_input_tokens":0,"output_tokens":10,"reasoning_output_tokens":0,"total_tokens":110}}),
            ),
            line(
                "response_item",
                json!({"type":"custom_tool_call","name":"exec","call_id":"k",
                "input":"const r = await tools.exec_command({});","status":"completed"}),
            ),
            command("src/a.rs"),
            second,
            line(
                "response_item",
                json!({"type":"custom_tool_call_output","call_id":"k",
                "output":[{"type":"input_text","text":TEXT},{"type":"input_text","text":TEXT}]}),
            ),
        ];
        files(&root, Source::Codex, "c.jsonl", &lines).1
    };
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
