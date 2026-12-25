//! The daily list names a file by the same look at the disk.
use super::*;

impl Env {
    /// The full path of a file that is there.
    pub(in crate::context_composition::v2::tests) fn file(&self, name: &str) -> String {
        let path = self.workspace.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "x").unwrap();
        path.to_string_lossy().into_owned()
    }
}

/// The files the daily list names, and the tokens of every file read.
fn daily(root: &Path, source: Source, lines: &[Value]) -> (BTreeSet<String>, u64) {
    let (_, _, agg) = lists(root, source, "s.jsonl", lines);
    let all: BTreeSet<_> = agg.all_files.keys().map(|k| k.path.to_string()).collect();
    let days = agg.day_files.keys().map(|(_, k)| k.path.to_string());
    assert_eq!(days.collect::<BTreeSet<_>>(), all);
    let read = agg
        .all_parts
        .iter()
        .filter(|(s, _)| s.kind == Kind::FilesRead);
    (all, read.map(|(_, bucket)| bucket.tokens).sum())
}

/// A command, and the names the daily list has for it.
const COMMANDS: [(&str, &[&str]); 9] = [
    ("cat src/a.rs", &["src/a.rs"]),
    ("less -p 'one' src/a.rs", &["src/a.rs"]),
    ("less -p 'one two' src/a.rs", &["src/a.rs"]),
    ("yq eval '.a.b' src/a.rs", &["src/a.rs"]),
    ("hexdump -e '\"%02x\"' src/a.rs", &["src/a.rs"]),
    ("sed -ne '/one/p' -e '/two/p' src/a.rs", &["src/a.rs"]),
    ("column -N one,two src/a.rs", &["src/a.rs"]),
    // Outside the repository: its own name. Not there: none.
    ("cat ../outside/inner/src/a.rs", &["a.rs"]),
    ("cat src/gone.rs", &[]),
];

fn named(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| name.to_string()).collect()
}

#[test]
fn a_claude_command_names_only_files_that_are_there() {
    let root = folders();
    let read: Vec<_> = COMMANDS
        .iter()
        .map(|(command, _)| {
            let call = ("Bash", json!({"command":command}));
            daily(&root, Source::Claude, &[asks(&root, &[call]), answers(1)])
        })
        .collect();
    let expected: Vec<_> = COMMANDS.iter().map(|(_, n)| (named(n), 10)).collect();
    assert_eq!(read, expected);
}

#[test]
fn a_codex_command_names_only_files_that_are_there() {
    let root = folders();
    let line = |kind: &str, payload: Value| json!({"timestamp":at(1),"ordinal":1,"type":kind,"payload":payload});
    let read = |command: &str, parsed: Value| {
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
            line(
                "event_msg",
                json!({"type":"item_completed","item":{"type":"CommandExecution","id":"i",
                    "command":["/bin/zsh","-lc",command],"cwd":root.join("repo"),"parsed_cmd":parsed,
                    "aggregated_output":TEXT,"exit_code":0,"status":"completed"}}),
            ),
            line(
                "response_item",
                json!({"type":"custom_tool_call_output","call_id":"k",
                    "output":[{"type":"input_text","text":TEXT}]}),
            ),
        ];
        daily(&root, Source::Codex, &lines).0
    };
    for (command, names) in COMMANDS {
        assert_eq!(read(command, json!([])), named(names), "{command}");
    }
    // A command Codex took apart itself.
    for (path, names) in [("src/a.rs", &["src/a.rs"][..]), ("src/gone.rs", &[])] {
        let parsed = json!([{"type":"read","cmd":"cat","name":"a","path":path}]);
        assert_eq!(read("cat", parsed), named(names), "{path}");
    }
}

/// The Read tool's paths go through the same check as a command's.
#[test]
fn a_read_file_has_its_path_its_own_name_or_none() {
    let root = folders();
    for (file, names) in [
        ("repo/src/a.rs", &["src/a.rs"][..]),
        ("repo/linked/src/a.rs", &["a.rs"]),
        ("outside/inner/src/a.rs", &["a.rs"]),
        ("repo/src/gone.rs", &[]),
        ("repo/src", &[]),
    ] {
        let raw = root.join(file).to_string_lossy().into_owned();
        let lines = [asks(&root, &[read(&raw)]), answers(1)];
        let found = daily(&root, Source::Claude, &lines);
        assert_eq!(found, (named(names), 10), "{file}");
    }
}

/// A folder's instruction file, loaded later, goes by name only from a line
/// with a time.
#[test]
fn an_attached_file_is_named_only_from_a_line_with_a_time() {
    let root = folders();
    let read = |timed: bool| {
        let mut line = json!({"type":"attachment","timestamp":at(3),"cwd":root.join("repo"),
            "attachment":{"type":"nested_memory","filename":root.join("repo/src/a.rs"),"content":TEXT}});
        if !timed {
            line.as_object_mut().unwrap().remove("timestamp");
        }
        let (names, tokens) = daily(&root, Source::Claude, &[asks(&root, &[]), answers(0), line]);
        assert!(tokens > 0);
        names
    };
    assert_eq!(read(true), named(&["src/a.rs"]));
    assert_eq!(read(false), named(&[]));
}

/// Two sessions in a folder, then what its upload lists: with git the path in
/// the repository, without it the file's own name.
#[test]
fn an_upload_lists_only_files_that_are_there() {
    for (git, expected) in [(true, "src/here.md"), (false, "here.md")] {
        let mut env = Env::new("daily-list-upload");
        env.workspace = env.workspace.canonicalize().unwrap();
        env.file("src/here.md");
        if git {
            let done = std::process::Command::new("git")
                .args(["init", "-q"])
                .arg(&env.workspace)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status();
            assert!(done.unwrap().success());
        }
        for (session, command) in [
            ("s1", "cat src/here.md"),
            ("s2", "less -p 'one two' src/here.md && cat src/gone.md"),
        ] {
            let day = base_now().date();
            let mut records = claude_read_turn(&env.cwd(), day, 1, "");
            records[0]["message"]["content"][0]["name"] = json!("Bash");
            records[0]["message"]["content"][0]["input"] = json!({"command":command});
            let path = env.root.join(format!("p/{session}.jsonl"));
            write_records(&path, &as_session(records, session));
        }
        let mut capture = Capture::default();
        env.run_with(
            Source::Claude,
            base_now(),
            Some(&mut capture),
            REPAIR_BYTES_PER_DAY,
            &mut crate::context_composition::v2::scope::GitScopeResolver,
        );
        let files = capture.payloads[0]["top_files"].as_array().unwrap();
        let names: Vec<_> = files.iter().map(|f| &f["relative_path_or_name"]).collect();
        assert_eq!(names, [expected]);
        env.cleanup();
    }
}
