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

// Midnight on January 14, 2026, in the server's units.
const TODAY: i32 = 20_467;

struct Server(i32, bool, u64);

impl Uploader for Server {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        Ok(window_upload::tests::recount::fetched(
            self.0, self.1, self.2,
        ))
    }

    fn upload(&mut self, _: &Value) -> anyhow::Result<UploadReceipt> {
        panic!("selection cannot upload")
    }
}

impl Server {
    fn target(&mut self, start: Option<Day>) -> UploadTarget<'_> {
        UploadTarget {
            uploader: self,
            machine_id: "machine-test",
            destination: "device|machine|api",
            policy: Default::default(),
            details_enabled: false,
            names_withheld: false,
            start,
        }
    }

    fn step(
        &mut self,
        env: &Env,
        source: Source,
        start: Option<Day>,
        cut: &mut Option<(u64, Day)>,
    ) -> Option<String> {
        let now = OffsetDateTime::from_unix_timestamp(i64::from(self.0) * 86_400).unwrap();
        let mut run = Run {
            clock: &env.clock,
            roster: None,
            start_verdicts: crate::snapshots::start_verdict_store::load(
                &env.state,
                "synthetic-destination",
                now.unix_timestamp(),
            ),
            state_dir: env.state.clone(),
            now,
            deadline: Instant::now() + Duration::from_secs(600),
            resolver: &mut FolderResolver::default(),
            repair_left: 0,
            repair_budget: REPAIR_BYTES_PER_DAY,
            large_turn: None,
            large_set_aside: None,
        };
        harvest::recount::step(
            &mut run,
            source,
            from_ref(&env.root),
            &mut self.target(start),
            cut,
            None,
        )
    }
}

#[test]
fn only_a_live_typed_hint_in_range_selects_files_and_the_apps_share_one_cut() {
    let env = Env::new("recount-hints");
    let other = env.state.join("recount-codex.json");
    fs::remove_file(journal(&env)).unwrap();
    fs::remove_file(&other).unwrap();
    let mut cut = None;
    for (typed, days) in [(false, 14), (true, 0), (true, 93), (true, u64::MAX)] {
        assert!(Server(TODAY, typed, days)
            .step(&env, SOURCE, None, &mut cut)
            .is_none());
        assert_eq!(cut, None);
        assert!(!journal(&env).exists());
    }
    assert!(Server(TODAY - 1, true, 14)
        .step(&env, SOURCE, None, &mut cut)
        .is_none());
    assert_eq!(cut, None);
    let line = Server(TODAY, true, 14)
        .step(&env, SOURCE, None, &mut cut)
        .unwrap();
    assert_eq!(cut, Some((14, TODAY - 13)));
    assert_eq!(line, format!("context_composition_v2_recount at=2026-01-14T00:00:00Z source=claude-code rule={TYPE_RULES} todo=0 done=0 repaired=0 watched=0 behind=0 reads=0 posts=0 journal_lost=0 not_chosen={{}} left={{}} tries=0 start_unclear=0 counts={{}}"));
    assert!(Server(TODAY, true, 0)
        .step(&env, SOURCE, None, &mut None)
        .is_none());
    let codex = Source::Codex;
    assert!(Server(TODAY + 1, true, 1)
        .step(&env, codex, None, &mut cut)
        .is_none());
    assert!(!other.exists());
    assert!(Server(TODAY + 1, true, 14)
        .step(&env, codex, None, &mut cut)
        .is_some());
    assert_eq!(
        checkpoint::read_json::<Value>(&other).unwrap().unwrap()["selected"],
        TODAY
    );
    for days in [1, 92] {
        let mut fresh = None;
        assert!(Server(TODAY + 1, true, days)
            .step(&env, codex, None, &mut fresh)
            .is_some());
        assert_eq!(fresh, Some((days, TODAY + 2 - days as i32)));
    }
    env.cleanup();
}

#[test]
fn first_install_stays_silent_even_with_a_recount_hint() {
    let env = Env::uninstalled("recount-silent");
    write_session(&env, SOURCE, "session", base_now().date());
    assert!(env.run(SOURCE, base_now(), None).first_install_finished());
    assert!(Server(TODAY, true, 14)
        .step(&env, SOURCE, None, &mut None)
        .is_none());
    assert_eq!(
        checkpoint::read_json::<Value>(&journal(&env)).unwrap(),
        Some(empty())
    );
    env.cleanup();
}

#[test]
fn the_first_kept_session_day_follows_the_daily_account_choice() {
    use crate::backfill::{apply_claim_backfill_policy, load_backfill_state};
    let env = Env::new("recount-start");
    fs::remove_file(journal(&env)).unwrap();
    let mut server = Server(TODAY, true, 14);
    let start = |user| harvest::saved_start(&load_backfill_state(&env.state), Some(user));
    let first = |start| {
        harvest::recount::first_kept_day(&Server(TODAY, true, 14).target(start), TODAY - 13, TODAY)
    };
    apply_claim_backfill_policy(&env.state, Some("from"), Some("2026-01-10T12:00:00Z"), "a")
        .unwrap();
    assert_eq!(first(start("a")), Some(TODAY - 3));
    for blocked in [
        start("b"),
        Some(day_of(
            Date::from_calendar_date(2026, Month::January, 15).unwrap(),
        )),
    ] {
        assert_eq!(first(blocked), None);
        let line = server.step(&env, SOURCE, blocked, &mut None).unwrap();
        assert!(line.contains("tries=0 start_unclear=1 counts={}"));
        assert!(!journal(&env).exists());
    }
    apply_claim_backfill_policy(&env.state, Some("full"), None, "b").unwrap();
    assert_eq!(first(start("b")), Some(TODAY - 13));
    env.cleanup();
}

#[test]
fn choose_by_current_write_time_once_and_retry_only_unread_metadata() {
    let env = Env::new("recount-pins");
    let now = base_now();
    let (path, _) = write_session(&env, SOURCE, "session", now.date());
    env.run(SOURCE, now, None);
    let mut index = read_index(&env.state, SOURCE);
    let mut pin = index.files.pop_first().unwrap().1;
    let boundary = std::time::UNIX_EPOCH + Duration::from_secs((TODAY - 13) as u64 * 86_400);
    let set_time = |path: &Path, time| {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap()
    };
    set_time(&path, boundary);
    pin.mtime = (0, 0);
    index.files.insert("edge".into(), pin.clone());
    let old = env.root.join("old");
    fs::write(&old, []).unwrap();
    set_time(&old, boundary - Duration::from_secs(1));
    let unread = env.root.join("unread");
    std::os::unix::fs::symlink(&unread, &unread).unwrap();
    for key in [
        "archived",
        "waiting",
        "quarantined",
        "restart_at_end",
        "no_folder",
        "old",
        "unread",
        "gone",
    ] {
        let mut copy = pin.clone();
        match key {
            "archived" => copy.done = true,
            "waiting" => copy.waiting = true,
            "quarantined" => copy.quarantined = true,
            "restart_at_end" => copy.restart_at_end = true,
            "no_folder" => copy.scope = None,
            _ => copy.path = env.root.join(key).display().to_string(),
        }
        index.files.insert(key.into(), copy);
    }
    checkpoint::write_json(&harvest::index_path(&env.state, SOURCE), &index).unwrap();
    let mut prior = empty();
    prior["rule"] = json!(TYPE_RULES - 1);
    checkpoint::write_json(&journal(&env), &prior).unwrap();
    let saved = || {
        checkpoint::read_json::<Value>(&journal(&env))
            .unwrap()
            .unwrap()
    };
    let select = |day| {
        Server(day, true, 14)
            .step(&env, SOURCE, None, &mut None)
            .unwrap()
    };
    let before = checkpoint::TRANSCRIPT_BYTES.get();
    let line = select(TODAY);
    assert!(line.contains("todo=2 "));
    assert!(line.contains(r#"not_chosen={"archived": 1, "gone": 1, "no_folder": 1, "quarantined": 1, "restart_at_end": 1, "too_old": 1, "waiting": 1}"#));
    assert_eq!(saved()["files"]["edge"]["tries"], 0);
    assert_eq!(saved()["unread"], json!(["unread"]));
    assert_eq!(saved()["bound"]["destination"], "a");
    let before_off = saved();
    let off = Server(TODAY, true, 0)
        .step(&env, SOURCE, None, &mut None)
        .unwrap();
    assert!(off.contains("todo=2 "));
    assert_eq!(saved(), before_off);
    fs::remove_file(&unread).unwrap();
    fs::write(&unread, []).unwrap();
    set_time(&unread, boundary);
    set_time(&old, boundary + Duration::from_secs(86_400));
    assert!(select(TODAY + 1).contains("not_chosen={}"));
    assert_eq!(saved()["selected"], TODAY);
    assert_eq!(saved()["unread"], json!([]));
    assert_eq!(saved()["files"]["unread"]["tries"], 0);
    assert!(saved()["files"].get("old").is_none());
    assert!(select(TODAY + 14).contains(r#"left={"waited": 2}"#));
    assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), before);
    env.cleanup();
}

#[test]
fn a_changed_binding_ends_pending_files_without_selecting_again() {
    let env = Env::new("recount-binding");
    fs::remove_file(journal(&env)).unwrap();
    let select = || {
        Server(TODAY, true, 14)
            .step(&env, SOURCE, None, &mut None)
            .unwrap()
    };
    select();
    let saved = checkpoint::read_json::<Value>(&journal(&env))
        .unwrap()
        .unwrap();
    for (field, value, reason) in [
        (
            "era",
            json!(saved["bound"]["era"].as_u64().unwrap() ^ 1),
            "login_changed",
        ),
        ("epoch", json!(42), "login_changed"),
        ("destination", json!("other"), "login_changed"),
        ("machine_id", json!("other"), "machine_changed"),
    ] {
        let mut prior = saved.clone();
        prior["bound"][field] = value;
        prior["files"]["a"] = json!({"tries":1});
        prior["unread"] = json!(["b"]);
        checkpoint::write_json(&journal(&env), &prior).unwrap();
        let line = select();
        assert!(line.contains("todo=0 "));
        assert!(line.contains(&format!("left={{\"{reason}\": 2}}")));
        assert!(select().contains(&format!("left={{\"{reason}\": 2}}")));
    }
    env.cleanup();
}

#[test]
fn local_decision_skips_empty_installs_and_reports_settled_totals_without_setup() {
    use harvest::recount::{local, Action};
    let env = Env::new("recount-local");
    let now = OffsetDateTime::from_unix_timestamp(i64::from(TODAY) * 86_400).unwrap();
    let path = journal(&env);
    let stats = env.run(SOURCE, base_now(), Some(&mut Server(TODAY, true, 14)));
    assert_eq!(stats.server_day, Some(TODAY));
    let decide = |days| local(&env.state, SOURCE, now, days, stats.server_day);
    assert_eq!(decide(14), Action::Nothing);
    fs::remove_file(&path).unwrap();
    assert_eq!(decide(0), Action::Nothing);
    assert_eq!(decide(93), Action::Nothing);
    assert_eq!(decide(14), Action::Work);
    assert!(!path.exists());

    let mut settled = empty();
    settled["selected"] = json!(TODAY - 2);
    settled["done"] = json!(3);
    settled["repaired"] = json!(1);
    settled["left"] = json!({"gone": 2});
    checkpoint::write_json(&path, &settled).unwrap();
    let written = checkpoint::IO_BYTES.with(|io| io.get().1);
    let expected = Action::Line(format!(
        "context_composition_v2_recount at=2026-01-14T00:00:00Z source=claude-code rule={TYPE_RULES} todo=0 done=3 repaired=1 watched=0 behind=0 reads=0 posts=0 journal_lost=0 not_chosen={{}} left={{\"gone\": 2}} tries=0 start_unclear=0 counts={{}}"
    ));
    assert_eq!(decide(14), expected);
    assert_eq!(decide(0), expected);
    assert_eq!(checkpoint::IO_BYTES.with(|io| io.get().1), written);

    settled["rule"] = json!(TYPE_RULES - 1);
    checkpoint::write_json(&path, &settled).unwrap();
    assert_eq!(decide(14), Action::Work);
    let mut lost = empty();
    lost["lost"] = json!(1);
    checkpoint::write_json(&path, &lost).unwrap();
    assert_eq!(decide(14), Action::Work);
    assert!(matches!(decide(0), Action::Line(line) if line.contains("journal_lost=1")));
    env.cleanup();
}

#[test]
fn local_decision_keeps_open_work_even_when_the_switch_is_off() {
    use harvest::recount::{local, Action};
    let env = Env::new("recount-open");
    let now = OffsetDateTime::from_unix_timestamp(i64::from(TODAY) * 86_400).unwrap();
    let decide = |day| local(&env.state, SOURCE, now, 0, day);
    let mut saved = empty();
    saved["selected"] = json!(TODAY - 1);
    for (field, value) in [
        ("unread", json!(["pending"])),
        ("active", json!("reading")),
        ("files", json!({"pending":{"tries":0}})),
        (
            "files",
            json!({"late":{"tries":1,"ended":"gave_up","behind":TODAY,"posted_until":TODAY}}),
        ),
        (
            "files",
            json!({"watch":{"tries":1,"ended":"gave_up","posted_until":TODAY + 1}}),
        ),
    ] {
        let mut open = saved.clone();
        open[field] = value;
        checkpoint::write_json(&journal(&env), &open).unwrap();
        assert_eq!(decide(Some(TODAY)), Action::Work);
    }
    assert_eq!(decide(None), Action::Work);
    assert!(matches!(decide(Some(TODAY + 1)), Action::Line(_)));
    saved["files"]["ended"] = json!({"tries":1,"ended":"stuck","posted_until":TODAY + 1});
    checkpoint::write_json(&journal(&env), &saved).unwrap();
    assert!(matches!(decide(Some(TODAY)), Action::Line(_)));
    env.cleanup();
}
