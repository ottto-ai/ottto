//! Tests for opening files a command named: each is listed only while a file
//! or folder is there when the item is built.

use super::*;

impl SessionStartState {
    /// `finish_in` for a session without a folder.
    pub(in crate::snapshots) fn finish(
        self,
        fresh_start: bool,
        first_turn_context_tokens: Option<u64>,
        method: &'static str,
        attribution: Option<&SessionAttributionContext>,
        device_salt: Option<&[u8; 32]>,
        counted_sizes: Option<[Option<u64>; 3]>,
    ) -> Option<SnapshotSessionStart> {
        self.finish_in(
            None,
            fresh_start,
            first_turn_context_tokens,
            method,
            attribution,
            device_salt,
            counted_sizes,
        )
    }
}

/// Puts empty files, each with its folders, under `dir`.
pub(super) fn put_files(dir: &Path, names: &[&str]) {
    for name in names {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().expect("folder")).expect("folder");
        std::fs::write(path, "").expect("file");
    }
}

/// A command's calls and answers for one session, ready to finish.
type Session = fn(instructions: &str, commands: &[&str], cwd: Option<&Path>) -> SessionStartState;
const APPS: [(Session, &str); 2] = [(claude, CLAUDE_PARTS_METHOD), (codex, CODEX_PARTS_METHOD)];

fn claude(instructions: &str, commands: &[&str], cwd: Option<&Path>) -> SessionStartState {
    let mut state = SessionStartState {
        instructions: Some(instructions.to_string()),
        ..SessionStartState::default()
    };
    fold_digest(&mut state.config_digest, instructions.as_bytes());
    for (index, command) in commands.iter().enumerate() {
        let id = format!("t{index}");
        claude_call(&mut state, &id, "Bash", &json!({"command": command}), cwd);
    }
    for sequence in 0..3 {
        state.note_claude_response(sequence, &UsageTotals::default(), 1, 1);
    }
    state
}

/// One call in response 1 and its ten-character answer.
fn claude_call(
    state: &mut SessionStartState,
    id: &str,
    tool: &str,
    input: &Value,
    cwd: Option<&Path>,
) {
    for line in [
        json!({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": id, "name": tool, "input": input}]}}),
        json!({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": id, "content": "0123456789"}]}}),
    ] {
        state.observe_claude_line(&line, 1, cwd);
    }
}

fn codex(instructions: &str, commands: &[&str], cwd: Option<&Path>) -> SessionStartState {
    // A third request would close the window and drop the instructions.
    let mut state = measured_codex_state(instructions, 2);
    for (index, command) in commands.iter().enumerate() {
        let id = format!("c{index}");
        state.open_call(&id, 1, "run_it");
        let record = json!({"cwd": cwd, "parsed_cmd": [{"type": "unknown", "cmd": command}]});
        state.codex_parsed_command(&id, &record, cwd);
        state.answer_call(&id, 10, false);
    }
    state
}

/// The start as built from the saved state, before the upload policy.
fn built(
    state: &SessionStartState,
    method: &'static str,
    cwd: Option<&Path>,
) -> SnapshotSessionStart {
    use crate::durable_tail_codec::{Dec, Durable, Enc};
    let saved = Enc::count_write(1 << 20, |e| state.put(e)).expect("save");
    let mut loaded = SessionStartState::take(&mut Dec::new(&saved)).expect("load");
    // Saved beside the state, not in it.
    loaded.config_digest = state.config_digest;
    let scratch = crate::test_scratch::ScratchDir::new("opening-command-attribution");
    let context = attribution_context(&scratch);
    loaded
        .finish_in(cwd, true, None, method, Some(&context), Some(&SALT), None)
        .expect("measured")
}

/// The start with names on or off; hashes are always allowed.
fn sent(
    state: &SessionStartState,
    method: &'static str,
    cwd: Option<&Path>,
    names: bool,
) -> SnapshotSessionStart {
    let mut start = built(state, method, cwd);
    start.apply_upload_policy(names, true);
    start
}

fn names(start: &SnapshotSessionStart) -> Vec<&str> {
    let files = start.opening_files.iter();
    files.filter_map(|file| file.repo_path.as_deref()).collect()
}

/// [behaviour] A path with no file there is neither listed nor counted, with
/// names on and off; the file beside it keeps its row, and the rest of the
/// start, its setup fingerprint included, is the same.
#[test]
fn a_command_path_is_listed_only_while_its_file_is_there() {
    let dir = crate::test_scratch::ScratchDir::new("opening-command-absent");
    put_files(&dir, &["docs/guide.md"]);
    let cwd = Some(&*dir as &Path);
    let text = "Read docs/guide.md and docs/absent.md";
    for (session, method) in APPS {
        let state = session(text, &["cat docs/guide.md docs/absent.md"], cwd);
        for on in [true, false] {
            let absent = sent(&state, method, cwd, on);
            assert!(absent.start_config_fingerprint.is_some(), "{method}");
            assert_eq!(absent.opening_files.len(), 1, "{method} {on}");
            assert_eq!(absent.opening_file_overflow, Some(0), "{method} {on}");
            let before_policy = json!(built(&state, method, cwd));
            put_files(&dir, &["docs/absent.md"]);
            // The size checks before the policy see the same bytes.
            assert_eq!(json!(built(&state, method, cwd)), before_policy);
            let mut present = sent(&state, method, cwd, on);
            let both: &[&str] = &["docs/guide.md", "docs/absent.md"];
            assert_eq!(names(&present), if on { both } else { &[] });
            assert_eq!(present.opening_files.len(), 2, "{method} {on}");
            // Nothing but the list depends on the disk.
            present.opening_files.truncate(1);
            assert_eq!(present, absent, "{method} {on}");
            // Gone again at the next build of the same saved state.
            std::fs::remove_file(dir.join("docs/absent.md")).expect("remove");
            assert_eq!(sent(&state, method, cwd, on), absent, "{method} {on}");
        }
    }
}

/// [behaviour] A folder counts, and so does a full path outside the session's
/// folder, which has no name to send. A link to a device is neither.
#[test]
fn folders_and_full_paths_count_and_devices_do_not() {
    let dir = crate::test_scratch::ScratchDir::new("opening-command-kinds");
    let outside = crate::test_scratch::ScratchDir::new("opening-command-outside");
    put_files(&dir, &["docs/rules.d/one.md"]);
    put_files(&outside, &["guide.md"]);
    std::os::unix::fs::symlink("/dev/null", dir.join("null.md")).expect("link");
    let cwd = Some(&*dir as &Path);
    let full = outside.join("guide.md");
    let full = full.to_str().expect("utf-8");
    let text = format!("See docs/rules.d, {full} and null.md");
    let command = format!("cat docs/rules.d {full} null.md");
    for (session, method) in APPS {
        let start = sent(&session(&text, &[&command], cwd), method, cwd, true);
        assert_eq!(names(&start), ["docs/rules.d"], "{method}");
        assert_eq!(start.opening_files.len(), 2, "{method}");
        assert!(start.opening_files[1].path_hash.is_some(), "{method}");
        assert_eq!(start.opening_file_overflow, Some(0), "{method}");
    }
}

/// [behaviour] A relative path needs a session folder given as a full path.
#[test]
fn a_relative_path_is_looked_for_only_under_a_full_session_folder() {
    let command = &["cat Cargo.toml"];
    assert!(Path::new("Cargo.toml").is_file(), "tests run in the crate");
    for (session, method) in APPS {
        for cwd in [None, Some(Path::new("")), Some(Path::new("."))] {
            let start = sent(&session("Cargo.toml", command, cwd), method, cwd, true);
            assert!(start.opening_files.is_empty(), "{method} {cwd:?}");
            assert_eq!(start.opening_file_overflow, Some(0), "{method} {cwd:?}");
        }
    }
}

/// [behaviour] Paths from file tools and files the app loaded are not looked
/// for, also when a command named the loaded file first.
#[test]
fn file_tools_and_loaded_files_are_not_checked() {
    let dir = crate::test_scratch::ScratchDir::new("opening-command-tools");
    let cwd = Some(&*dir as &Path);
    let full = |name: &str| dir.join(name).to_str().expect("utf-8").to_string();
    let mut state = claude("See a.md, b.md and c.md", &["cat b.md c.md"], cwd);
    let input = json!({"file_path": full("a.md")});
    claude_call(&mut state, "t9", "Read", &input, cwd);
    state.note_client_load(&full("b.md"), "nested_memory", 1, 2, cwd);
    let start = sent(&state, CLAUDE_PARTS_METHOD, cwd, true);
    assert_eq!(names(&start), ["b.md", "a.md"]);
    assert_eq!(start.opening_file_overflow, Some(0));

    let mut state = codex("See b.md and c.md", &["cat b.md c.md"], cwd);
    state.note_client_load(&full("b.md"), "nested_memory", 1, 2, cwd);
    assert_eq!(
        names(&sent(&state, CODEX_PARTS_METHOD, cwd, true)),
        ["b.md"]
    );
}

/// [behaviour] Missing files leave both the list and the count of files past
/// its end, and no file past the end moves up.
#[test]
fn missing_files_leave_both_sides_of_the_list_limit() {
    let dir = crate::test_scratch::ScratchDir::new("opening-command-limit");
    let all: Vec<String> = (0..70).map(|index| format!("f{index}.md")).collect();
    // f0 is absent inside the limit, f64 and f69 past it.
    let there = all.iter().map(String::as_str);
    put_files(
        &dir,
        &there
            .filter(|name| !["f0.md", "f64.md", "f69.md"].contains(name))
            .collect::<Vec<_>>(),
    );
    let cwd = Some(&*dir as &Path);
    let commands: Vec<String> = all
        .chunks(10)
        .map(|c| format!("cat {}", c.join(" ")))
        .collect();
    let commands: Vec<&str> = commands.iter().map(String::as_str).collect();
    for (session, method) in APPS {
        let state = session(&all.join(" "), &commands, cwd);
        let start = sent(&state, method, cwd, true);
        assert_eq!(names(&start).len(), MAX_OPENING_FILES - 1, "{method}");
        assert_eq!(names(&start).last(), Some(&"f63.md"), "{method}");
        // A path past the byte budget is held only as a count, so it stays.
        let held = state.files.contains_key("f69.md");
        let past = if held { 4 } else { 5 };
        assert_eq!(start.opening_file_overflow, Some(past), "{method}");
        let before_policy = built(&state, method, cwd).opening_file_overflow;
        assert_eq!(before_policy, Some(70), "{method}");
    }
}
