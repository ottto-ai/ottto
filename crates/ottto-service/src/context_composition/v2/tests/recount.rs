//! Recount state across installs, index loss and changes of build.
use super::*;
use crate::context_counter::TYPE_RULES;

const SOURCE: Source = Source::Claude;

fn journal(env: &Env) -> PathBuf {
    env.state.join("recount-claude-code.json")
}

fn empty() -> Value {
    json!({
        "schema": 1, "rule": TYPE_RULES, "bound": null, "selected": null, "highest": 0,
        "files": {}, "unread": [], "active": null, "left": {}, "done": 0, "repaired": 0, "lost": 0
    })
}

#[test]
fn install_without_a_hint_records_current_rules_before_counting_turns_on() {
    let env = Env::uninstalled("recount-install");
    let now = base_now();
    write_session(&env, SOURCE, "session", now.date());
    let before = checkpoint::IO_BYTES.with(|io| io.get().1);
    let stats = env.run(SOURCE, now, None);
    assert!(stats.first_install_finished());
    let written = checkpoint::IO_BYTES.with(|io| io.get().1) - before;
    assert_eq!(stats.state_bytes, written);
    let saved = fs::read(journal(&env)).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&saved).unwrap(), empty());
    let mut uploader = counting::Flip::default();
    let stats = env.run(SOURCE, now, Some(&mut uploader));
    assert!(uploader.hints > 0);
    assert_eq!((stats.scan_errors, stats.files_read), (0, 0));
    assert_eq!(fs::read(journal(&env)).unwrap(), saved);
    env.cleanup();
}

#[test]
fn journal_without_a_witness_retries_the_forward_only_install() {
    let env = Env::uninstalled("recount-interrupted");
    checkpoint::write_json(&journal(&env), &empty()).unwrap();
    let now = base_now();
    write_session(&env, SOURCE, "session", now.date());
    let stats = env.run(SOURCE, now, None);
    assert!(stats.first_install_finished());
    assert_eq!(stats.install_forward_only, 1);
    assert_eq!((stats.agent_resets, stats.files_read), (0, 0));
    assert!(install_path(&env.state, SOURCE.label()).exists());
    env.cleanup();
}

#[test]
fn journal_io_errors_prevent_a_first_witness_but_allow_retry() {
    let env = Env::uninstalled("recount-disk-error");
    let path = journal(&env);
    let now = base_now();
    let fails = || {
        assert_eq!(env.run(SOURCE, now, None).scan_errors, 1);
        assert!(!install_path(&env.state, SOURCE.label()).exists());
        assert!(!harvest::index_path(&env.state, SOURCE).exists());
    };
    // The file is missing, but its parent cannot be created for the write.
    fs::create_dir_all(env.state.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("missing", &env.state).unwrap();
    fails();
    fs::remove_file(&env.state).unwrap();
    // An unreadable journal must survive the failed read.
    fs::create_dir(&env.state).unwrap();
    std::os::unix::fs::symlink("missing", &path).unwrap();
    fails();
    assert!(path.is_symlink());
    fs::remove_file(&path).unwrap();
    assert!(env.run(SOURCE, now, None).first_install_finished());
    env.cleanup();
}

#[test]
fn later_schema_or_rules_survive_even_without_a_witness() {
    let mut later = empty();
    later["rule"] = json!(TYPE_RULES + 1);
    later["highest"] = json!(17 << 21);
    let mut unknown = empty();
    unknown["schema"] = json!(2);
    for (value, ms) in [
        (unknown, 0),
        (json!({"schema": 2, "files": []}), 0),
        (later, 17),
    ] {
        let env = Env::uninstalled("recount-newer");
        let path = journal(&env);
        checkpoint::write_json(&path, &value).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(env.run(SOURCE, base_now(), None).first_install_finished());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(read_index(&env.state, SOURCE).last_window_ms, ms);
        env.cleanup();
    }
}

#[test]
fn broken_json_ends_the_recount_but_missing_state_on_upgrade_stays_missing() {
    let env = Env::new("recount-damage");
    let path = journal(&env);
    fs::remove_file(&path).unwrap();
    env.run(SOURCE, base_now(), None);
    assert!(!path.exists());
    fs::write(&path, b"{").unwrap();
    env.run(SOURCE, base_now(), None);
    let mut expected = empty();
    expected["lost"] = json!(1);
    let actual = checkpoint::read_json::<Value>(&path).unwrap();
    assert_eq!(actual, Some(expected));
    env.cleanup();
}

#[test]
fn old_index_rewrite_then_index_loss_preserve_the_recount_clock() {
    let env = Env::new("recount-rollback");
    let path = journal(&env);
    let index = harvest::index_path(&env.state, SOURCE);
    let mut saved = empty();
    saved["rule"] = json!(TYPE_RULES - 1);
    saved["highest"] = json!((100_u64 << 21) | 7);
    saved["files"]["a"] = json!({"tries":1,"gen":100_u64 << 21,"live":5});
    checkpoint::write_json(&path, &saved).unwrap();
    // A build unaware of the journal can replace the index independently.
    let mut old = Index::new(0);
    old.last_window_ms = 200;
    checkpoint::write_json(&index, &old).unwrap();
    env.run(SOURCE, base_now(), None);
    assert_eq!(read_index(&env.state, SOURCE).last_window_ms, 200);
    old.last_window_ms = 1;
    checkpoint::write_json(&index, &old).unwrap();
    env.run(SOURCE, base_now(), None);
    assert_eq!(read_index(&env.state, SOURCE).last_window_ms, 100);
    fs::remove_file(&index).unwrap();
    assert_eq!(env.run(SOURCE, base_now(), None).agent_resets, 1);
    let mut last = read_index(&env.state, SOURCE).last_window_ms;
    let next = window_upload::next_generation(&mut last, 1);
    assert_eq!(next, Some(101 << 21));
    assert_eq!(checkpoint::read_json::<Value>(&path).unwrap(), Some(saved));
    env.cleanup();
}
