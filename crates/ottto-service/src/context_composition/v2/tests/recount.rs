//! Recount state across installs, index loss and changes of build.
use super::*;
use crate::context_counter::TYPE_RULES;
use crate::snapshot_roots::confirmed;

mod admission;
mod counts;
mod folders;
mod labels;
mod post;
mod receiver;
mod restart;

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

// Keep the first file directly available to the repair fixtures.
#[derive(Default)]
struct Server {
    day: i32,
    typed: bool,
    skills_cache: bool,
    roster: Option<confirmed::Scope>,
    folders: bool,
    instruction_paths: bool,
    days: u64,
    generation: u64,
    served: BTreeMap<String, Value>,
    posts: Vec<Value>,
    marked: Vec<Value>,
    first_key: Option<String>,
    others: BTreeMap<String, (u64, BTreeMap<String, Value>)>,
    next: Option<receiver::Turn>,
    deny_at: Option<usize>,
    pause_at: Option<usize>,
    asked: std::cell::Cell<usize>,
    withdraw_after_hint: Option<fn(&mut Server)>,
    labels_off: bool,
    no_answer: bool,
    checks: std::cell::Cell<usize>,
    seconds: u64,
    pieces: std::collections::VecDeque<&'static str>,
}

impl Uploader for Server {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        anyhow::ensure!(!self.no_answer, "no answer");
        let mut hint = window_upload::tests::recount::fetched(
            self.day,
            self.typed,
            self.days,
            self.skills_cache,
            self.folders,
            self.instruction_paths,
        );
        if self.labels_off {
            window_upload::tests::recount::labels_off(&mut hint);
        }
        if let Some(withdraw) = self.withdraw_after_hint {
            withdraw(self);
        }
        Ok(hint)
    }

    fn upload(&mut self, _: &Value) -> anyhow::Result<UploadReceipt> {
        Ok(UploadReceipt::default())
    }

    fn binding_current(&self, _: &str) -> bool {
        self.checks.set(self.checks.get() + 1);
        self.deny_at != Some(self.checks.get())
    }

    fn source_on(&self) -> bool {
        self.asked.set(self.asked.get() + 1);
        self.pause_at.is_none_or(|at| self.asked.get() < at)
    }

    fn post_windows(
        &mut self,
        bytes: &[u8],
        attempts: u32,
    ) -> anyhow::Result<window_upload::Reply> {
        self.receive(bytes, attempts)
    }
}

impl Server {
    fn new(day: i32, typed: bool, days: u64) -> Self {
        Self {
            day,
            typed,
            days,
            seconds: 600,
            ..Default::default()
        }
    }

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
        let now = OffsetDateTime::from_unix_timestamp(i64::from(self.day) * 86_400).unwrap();
        let mut roots = Vec::new();
        if let Some(roster) = &self.roster {
            roster.append(&mut roots);
        } else {
            roots.push(env.root.clone());
        }
        let mut run = Run {
            clock: &env.clock,
            roster: self.roster.take(),
            start_verdicts: crate::snapshots::start_verdict_store::load(
                &env.state,
                "synthetic-destination",
                now.unix_timestamp(),
            ),
            state_dir: env.state.clone(),
            now,
            deadline: Instant::now() + Duration::from_secs(self.seconds),
            resolver: &mut FolderResolver::default(),
            repair_left: 0,
            repair_budget: REPAIR_BYTES_PER_DAY,
            large_turn: None,
            large_set_aside: None,
        };
        harvest::recount::step(&mut run, source, &roots, &mut self.target(start), cut)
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
        assert!(Server::new(TODAY, typed, days)
            .step(&env, SOURCE, None, &mut cut)
            .is_none());
        assert_eq!(cut, None);
        assert!(!journal(&env).exists());
    }
    assert!(Server::new(TODAY - 1, true, 14)
        .step(&env, SOURCE, None, &mut cut)
        .is_none());
    assert_eq!(cut, None);
    let line = Server::new(TODAY, true, 14)
        .step(&env, SOURCE, None, &mut cut)
        .unwrap();
    assert_eq!(cut, Some((14, TODAY - 13)));
    assert_eq!(line, format!("context_composition_v2_recount at=2026-01-14T00:00:00Z source=claude-code rule={TYPE_RULES} todo=0 done=0 repaired=0 watched=0 behind=0 reads=0 posts=0 journal_lost=0 not_chosen={{}} left={{}} tries=0 start_unclear=0 counts={{}}"));
    assert!(Server::new(TODAY, true, 0)
        .step(&env, SOURCE, None, &mut None)
        .is_none());
    let codex = Source::Codex;
    assert!(Server::new(TODAY + 1, true, 1)
        .step(&env, codex, None, &mut cut)
        .is_none());
    assert!(!other.exists());
    assert!(Server::new(TODAY + 1, true, 14)
        .step(&env, codex, None, &mut cut)
        .is_some());
    assert_eq!(
        checkpoint::read_json::<Value>(&other).unwrap().unwrap()["selected"],
        TODAY
    );
    for days in [1, 92] {
        let mut fresh = None;
        assert!(Server::new(TODAY + 1, true, days)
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
    assert_eq!(
        harvest::recount::local(&env.state, SOURCE, base_now(), 14, Some(TODAY)),
        harvest::recount::Action::Nothing
    );
    assert_eq!(
        checkpoint::read_json::<Value>(&journal(&env)).unwrap(),
        Some(empty())
    );
    env.cleanup();
}

#[test]
fn the_first_kept_session_day_follows_the_daily_account_choice() {
    use crate::backfill::apply_claim_backfill_policy;
    let env = Env::new("recount-start");
    fs::remove_file(journal(&env)).unwrap();
    let mut server = Server::new(TODAY, true, 14);
    let start = |user| harvest::saved_start(&harvest::saved_state_for_pass(&env.state), Some(user));
    let first = |start| {
        harvest::recount::first_kept_day(
            &Server::new(TODAY, true, 14).target(start),
            TODAY - 13,
            TODAY,
        )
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
        Server::new(day, true, 14)
            .step(&env, SOURCE, None, &mut None)
            .unwrap()
    };
    let before = checkpoint::TRANSCRIPT_BYTES.get();
    let line = select(TODAY);
    assert!(line.contains("todo=2 "));
    assert!(line.contains(r#"not_chosen={"archived": 1, "gone": 1, "no_folder": 1, "quarantined": 1, "restart_at_end": 1, "too_old": 1, "waiting": 1}"#));
    assert_eq!(
        saved()["files"][window_upload::file_key("edge")]["tries"],
        0
    );
    assert_eq!(
        saved()["unread"],
        json!([window_upload::file_key("unread")])
    );
    assert_eq!(saved()["bound"]["destination"], "a");
    let before_off = saved();
    let off = Server::new(TODAY, true, 0)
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
    assert_eq!(
        saved()["files"][window_upload::file_key("unread")]["tries"],
        0
    );
    assert!(saved()["files"]
        .get(window_upload::file_key("old"))
        .is_none());
    assert!(select(TODAY + 14).contains(r#"left={"waited": 2}"#));
    assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), before);
    env.cleanup();
}

#[test]
fn a_changed_binding_ends_pending_files_without_selecting_again() {
    let env = Env::new("recount-binding");
    fs::remove_file(journal(&env)).unwrap();
    let select = || {
        Server::new(TODAY, true, 14)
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
    let stats = env.run(SOURCE, base_now(), Some(&mut Server::new(TODAY, true, 14)));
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
    assert!(matches!(decide(0), Action::Line(_)));
    let mut lost = empty();
    lost["lost"] = json!(1);
    checkpoint::write_json(&path, &lost).unwrap();
    for days in [0, 14] {
        assert!(matches!(decide(days), Action::Line(line) if line.contains("journal_lost=1")));
    }
    fs::write(&path, b"{").unwrap();
    assert!(matches!(decide(14), Action::Line(line) if line.contains("journal_lost=1")));
    assert_eq!(fs::read(&path).unwrap(), b"{");
    lost["rule"] = json!(TYPE_RULES + 1);
    checkpoint::write_json(&path, &lost).unwrap();
    assert!(matches!(decide(14), Action::Line(line) if line.contains("journal_newer")));
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(matches!(decide(14), Action::Line(line) if line.contains("journal_error")));
    env.cleanup();
}

#[test]
fn only_a_refused_day_needs_setup_with_the_switch_off() {
    use harvest::recount::{local, Action};
    let env = Env::new("recount-open");
    let now = midnight(TODAY);
    let decide = |days, day| local(&env.state, SOURCE, now, days, day);
    let mut saved = empty();
    saved["selected"] = json!(TODAY - 1);
    for (field, value) in [
        ("unread", json!(["pending"])),
        ("files", json!({"pending":{"tries":0}})),
    ] {
        let mut open = saved.clone();
        open[field] = value;
        checkpoint::write_json(&journal(&env), &open).unwrap();
        assert!(matches!(decide(0, Some(TODAY)), Action::Line(_)));
        assert_eq!(decide(14, Some(TODAY)), Action::Work);
    }
    saved["files"]["watch"] = json!({"tries":1,"ended":"gave_up","posted_until":TODAY + 1});
    checkpoint::write_json(&journal(&env), &saved).unwrap();
    for days in [0, 14] {
        assert!(matches!(decide(days, None), Action::Line(line) if line.contains("watched=1")));
        assert!(
            matches!(decide(days, Some(TODAY + 1)), Action::Line(line) if line.contains("watched=0"))
        );
    }
    saved["files"]["watch"]["ended"] = json!("stuck");
    checkpoint::write_json(&journal(&env), &saved).unwrap();
    assert!(matches!(decide(14, Some(TODAY)), Action::Line(line) if line.contains("watched=0")));
    saved["files"]["watch"]["ended"] = json!("gave_up");
    saved["files"]["watch"]["behind"] = json!(TODAY);
    checkpoint::write_json(&journal(&env), &saved).unwrap();
    for days in [0, 14] {
        assert_eq!(decide(days, Some(TODAY + 1)), Action::Work);
    }
    env.cleanup();
}

fn midnight(day: i32) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(i64::from(day) * 86_400).unwrap()
}

fn turn(cwd: &str, day: i32, n: u32) -> Vec<Value> {
    let mut lines = claude_turn(cwd, midnight(day).date(), n);
    let reply = &mut lines[1];
    reply["requestId"] = json!(format!("r{n}"));
    reply["message"]["stop_reason"] = json!("tool_use");
    reply["message"]["usage"] = json!({"input_tokens":100+n,"output_tokens":4});
    lines
}

struct Case {
    env: Env,
    source: Source,
    path: PathBuf,
    key: String,
    journal: PathBuf,
    server: Server,
    first: i32,
    live: u64,
    posted: u64,
}

impl Case {
    fn new(name: &str) -> Self {
        Self::import(name, SOURCE, 1)
    }

    fn import(name: &str, source: Source, days: i32) -> Self {
        Self::import_with(name, source, days, |_| {})
    }

    fn import_with(
        name: &str,
        source: Source,
        days: i32,
        prepare: impl FnOnce(&mut Vec<Value>),
    ) -> Self {
        // Put each synthetic usage after file birth, even on a coarse clock.
        let first = (OffsetDateTime::now_utc().unix_timestamp() / 86_400) as i32 + 1;
        Self::import_at(name, source, first, days, None, prepare)
    }

    fn import_at(
        name: &str,
        source: Source,
        first: i32,
        days: i32,
        confirmed: Option<i64>,
        prepare: impl FnOnce(&mut Vec<Value>),
    ) -> Self {
        Self::import_limited(name, source, first, days, confirmed, (0, 0), prepare)
    }

    /// An import that reads with the time limit `limit`. An import picks a
    /// file only when it changed at or after the limit, so a file with a
    /// limit is dated one day before the pass.
    fn import_limited(
        name: &str,
        source: Source,
        first: i32,
        days: i32,
        confirmed: Option<i64>,
        limit: checkpoint::Stamp,
        prepare: impl FnOnce(&mut Vec<Value>),
    ) -> Self {
        let env = Env::uninstalled(name);
        let last = first + days - 1;
        let now = midnight(last);
        let mut server = Server::new(last, true, 14);
        let path = if source == SOURCE {
            let path = env.root.join("projects/session.jsonl");
            let mut lines = (0..days)
                .flat_map(|i| turn(&env.cwd(), first + i, i as u32 + 1))
                .collect::<Vec<_>>();
            prepare(&mut lines);
            write_records(&path, &lines);
            path
        } else {
            let path = env
                .root
                .join("2026/rollout-2026-10-22T00-00-00-session.jsonl");
            let mut lines = window_upload::tests::recount::sequence()
                .iter()
                .map(|s| {
                    let s = s
                        .replace("1970-01-11", &midnight(first).date().to_string())
                        .replace("1970-01-12", &now.date().to_string());
                    serde_json::from_str::<Value>(&s).unwrap()
                })
                .collect::<Vec<_>>();
            lines[0]["payload"]["cwd"] = json!(env.cwd());
            lines[0]["payload"]["id"] = json!("session");
            write_records(&path, &lines);
            path
        };
        if limit.0 > 0 {
            let changed = midnight(last - 1).unix_timestamp() as u64;
            let file = fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(changed))
                .unwrap();
        }
        if let Some(at) = confirmed {
            env.run(source, midnight(first), Some(&mut server));
            let file = install_path(&env.state, source.label());
            let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
            install["gate"]["labels_confirmed_at"] = json!(at);
            checkpoint::write_json(&file, &install).unwrap();
        } else {
            env.run(source, now, Some(&mut server));
        }
        record_opening_verdict(&env, source, &path, now, false);
        let imported = env.history(source, now, "synthetic-destination", limit);
        // Only a divided Claude Code start has lines that are read once more.
        let length = fs::metadata(&path).unwrap().len();
        assert!(imported.bytes_new >= length);
        assert_eq!(imported.bytes_new > length, name == "recount-claude-start");
        env.run(source, now, Some(&mut server));
        assert!(!server.served.is_empty());
        let live = server.generation;
        let index = read_index(&env.state, source);
        let key = index.files.keys().next().unwrap().clone();
        let journal = env.state.join(format!("recount-{}.json", source.label()));
        fs::remove_file(&journal).unwrap();
        // Select without starting a read. Repair cases supply an earlier lost post.
        server.seconds = 300;
        server.step(&env, source, None, &mut None).unwrap();
        server.seconds = 600;
        let selected = fs::read_to_string(&journal).unwrap();
        assert!(!selected.contains(&key));
        assert!(selected.contains(&window_upload::file_key(&key)));
        let posted = (index.last_window_ms + 1) << 21;
        let mut case = Self {
            env,
            source,
            path,
            key,
            journal,
            server,
            first,
            live,
            posted,
        };
        case.change(|j, k| {
            j["highest"] = json!(posted);
            j["files"][k] = json!({"tries":1,"gen":posted,"live":live,"posted_day":last,"posted_until":last+14});
        });
        // Model a whole post applied with the answer lost.
        case.server.generation = posted;
        for unit in case.server.served.values_mut() {
            unit["generation"] = json!(posted);
        }
        case.server.posts.clear();
        case
    }

    fn saved(&self) -> Value {
        checkpoint::read_json(&self.journal).unwrap().unwrap()
    }

    fn change(&self, edit: impl FnOnce(&mut Value, &str)) {
        let mut saved = self.saved();
        edit(&mut saved, &window_upload::file_key(&self.key));
        checkpoint::write_json(&self.journal, &saved).unwrap();
    }

    fn behind(&self) {
        self.change(|j, k| {
            j["files"][k]["tries"] = json!(0);
            j["files"][k]["behind"] = json!(self.server.day);
        });
    }

    fn checkpoint(&self) -> Checkpoint {
        self.env.scope(self.source).files.remove(&self.key).unwrap()
    }

    fn generation(&self) -> u64 {
        json!(self.checkpoint().parse.counts.last().unwrap())["generation"]
            .as_u64()
            .unwrap()
    }

    fn normal(&mut self) -> SourceStats {
        self.env.run(
            self.source,
            midnight(self.server.day),
            Some(&mut self.server),
        )
    }

    fn grow(&mut self, day: i32, n: u32) -> SourceStats {
        self.server.day = day;
        append_records(&self.path, &turn(&self.env.cwd(), day, n));
        self.normal()
    }

    fn step(&mut self) -> String {
        self.server
            .step(&self.env, self.source, None, &mut None)
            .unwrap()
    }
}

#[test]
fn lost_answer_then_growth_repairs_in_same_run() {
    for (end, days) in [
        (None, 14),
        (Some("gave_up"), 14),
        (Some("too_big"), 14),
        (Some("damaged"), 0),
    ] {
        let mut c = Case::new("recount-growth");
        if let Some(reason) = end {
            c.change(|j, k| {
                j["files"][k]["tries"] = json!(3);
                j["files"][k]["ended"] = json!(reason);
                j["left"][reason] = json!(1);
            });
        }
        c.server.days = days;
        let next = c.first + 1;
        assert_eq!(c.grow(next, 2).windows["stale"], 1);
        let saved = c.saved();
        assert_eq!(
            saved["files"][window_upload::file_key(&c.key)]["behind"],
            next
        );
        assert_eq!(saved["files"][window_upload::file_key(&c.key)]["tries"], 0);
        assert_eq!(c.server.served.len(), 1);
        let line = c.step();
        assert!(line.contains("done=1 repaired=1 watched=0 behind=0 reads=1 posts=0"));
        assert!(line.contains("left={} tries=1"));
        assert!(line.contains(r#""stored": 2"#));
        assert_eq!(c.server.served.len(), 2);
        assert_eq!(
            c.server.served[&midnight(next).date().to_string()]["requests"],
            1
        );
        assert!(c.generation() > c.posted);
        assert_eq!(c.saved()["files"], json!({}));
        c.env.cleanup();
    }
}

#[test]
fn only_whole_stale_unit_of_live_watched_record_repairs() {
    for second in ["stored", "expired", "stale"] {
        let mut c = Case::new("recount-pieces");
        let mut scope = c.env.scope(SOURCE);
        let path = scope_path(&c.env.state, SOURCE, &scope.scope_id);
        let shard = scope::shard_id(&c.key);
        let generation = scope.replacement_generation(&path, &mut None).unwrap();
        let cp = scope.files.get_mut(&c.key).unwrap();
        window_upload::tests::recount::split_day(&mut cp.parse.counts[0], c.first);
        scope
            .save_shard(&path, shard, generation, |_, _| {})
            .unwrap();
        scope
            .publish_replacements(&path, SOURCE, generation, &mut 0)
            .unwrap();
        let mut index = read_index(&c.env.state, SOURCE);
        index.owe(&scope.scope_id, BTreeSet::from([shard]));
        checkpoint::write_json(&harvest::index_path(&c.env.state, SOURCE), &index).unwrap();
        c.server.pieces = ["stale", second].into();
        c.normal();
        assert!(c.server.pieces.is_empty());
        assert_eq!(
            c.saved()["files"][window_upload::file_key(&c.key)]["behind"].is_number(),
            second == "stale"
        );
        c.env.cleanup();
    }
    for reason in [
        "older",
        "expired",
        "absent",
        "stuck",
        "other_machine",
        "accepted",
        "live",
    ] {
        let mut c = Case::new("recount-signal");
        c.change(|j, k| match reason {
            "older" => j["files"][k]["live"] = json!(c.live + 1),
            "expired" => j["files"][k]["posted_until"] = json!(c.first),
            "absent" => j["files"][k]["posted_until"] = Value::Null,
            "stuck" => j["files"][k]["ended"] = json!("stuck"),
            "other_machine" => j["bound"]["machine_id"] = json!("other"),
            _ => {}
        });
        if reason == "accepted" {
            c.server.generation = c.live;
        }
        let result = c.grow(c.first + 1, 2);
        assert_eq!(
            result.windows[if reason == "accepted" {
                "stored"
            } else {
                "stale"
            }],
            1
        );
        assert_eq!(
            c.saved()["files"][window_upload::file_key(&c.key)]["behind"].is_number(),
            reason == "live"
        );
        c.env.cleanup();
    }
}

#[test]
fn lower_revision_of_same_generation_costs_one_read() {
    let mut c = Case::new("recount-revision");
    c.server.generation = c.live;
    let unit = c.server.served.values_mut().next().unwrap();
    unit["generation"] = json!(c.live);
    unit["revision"] = json!(i64::MAX);
    assert_eq!(c.grow(c.first, 2).windows["stale"], 1);
    assert!(c.step().contains("behind=0 reads=1"));
    assert!(c.step().contains("behind=0 reads=0"));
    assert_eq!(c.server.served.values().next().unwrap()["requests"], 2);
    c.env.cleanup();
}

#[test]
fn repaired_file_never_signals_again() {
    let mut c = Case::new("recount-once");
    c.behind();
    assert!(c.step().contains("repaired=1"));
    c.server.generation += 1;
    assert_eq!(c.grow(c.first + 1, 2).windows["stale"], 1);
    assert!(c.step().contains("repaired=1 watched=0 behind=0 reads=0"));
    c.env.cleanup();
}

#[test]
fn three_failed_repairs_end_as_stuck() {
    let mut c = Case::new("recount-stuck");
    c.behind();
    for attempt in 1..=3 {
        file::CUT_AFTER_LINES.set(Some(1));
        window_upload::tests::recount::CRASH_AT.set(Some("read"));
        assert!(c.step().contains("repair_stopped"));
        assert_eq!(file::CUT_AFTER_LINES.get(), None);
        if attempt == 1 {
            assert_eq!(c.grow(c.first + 1, 2).windows["stale"], 1);
        }
        let saved = c.saved();
        assert_eq!(saved["active"], window_upload::file_key(&c.key));
        assert_eq!(
            saved["files"][window_upload::file_key(&c.key)]["tries"],
            attempt
        );
        assert_eq!(c.generation(), c.live);
    }
    let line = c.step();
    assert!(line.contains(r#"left={"stuck": 1} tries=0"#));
    assert!(line.contains("watched=0 behind=0 reads=0"));
    assert_eq!(c.grow(c.first + 2, 3).windows["stale"], 1);
    assert_eq!(c.saved()["files"], json!({}));
    assert_eq!(c.generation(), c.live);
    c.env.cleanup();
}

#[test]
fn behind_outlives_watch_attempts_and_rule_number() {
    let mut c = Case::new("recount-watch");
    c.change(|j, k| {
        j["files"][k]["tries"] = json!(3);
        j["files"][k]["ended"] = json!("gave_up");
        j["left"]["gave_up"] = json!(1);
    });
    assert_eq!(c.grow(c.first + 13, 2).windows["stale"], 1);
    c.server.seconds = 300;
    assert!(c.step().contains("behind=1 reads=0"));
    c.change(|j, _| j["rule"] = json!(TYPE_RULES - 1));
    c.server.day += 1;
    c.server.seconds = 600;
    assert!(c
        .step()
        .contains("done=1 repaired=1 watched=0 behind=0 reads=1"));
    assert_eq!(c.server.served.len(), 1);
    assert!(c
        .server
        .served
        .contains_key(&midnight(c.first + 13).date().to_string()));
    c.env.cleanup();
}

#[test]
fn repair_waits_unread_while_a_shown_day_would_be_held() {
    for old in [false, true] {
        let mut c = Case::new("recount-busy");
        let mut open = turn(&c.env.cwd(), c.first, 2);
        open[1]["message"]["stop_reason"] = Value::Null;
        append_records(&c.path, &open[..2]);
        c.normal();
        let mut scope = c.env.scope(SOURCE);
        let cp = scope.files.get_mut(&c.key).unwrap();
        let mut record = json!(cp.parse.counts.last().unwrap());
        assert!(record["window"]["charge"].is_object());
        if old {
            record["window"]["type_rules"] = json!(TYPE_RULES - 1);
            record["window"]["charge"] = Value::Null;
            cp.parse.counts =
                vec![serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap()];
            let path = scope_path(&c.env.state, SOURCE, &scope.scope_id);
            let generation = scope.replacement_generation(&path, &mut None).unwrap();
            scope
                .save_shard(&path, scope::shard_id(&c.key), generation, |_, _| {})
                .unwrap();
            scope
                .publish_replacements(&path, SOURCE, generation, &mut 0)
                .unwrap();
        }
        c.behind();
        let bytes = checkpoint::TRANSCRIPT_BYTES.get();
        let shown = c.server.served.clone();
        for day in c.first..=c.first + 2 {
            c.server.day = day;
            assert!(c.step().contains("behind=1 reads=0"));
            assert_eq!(
                c.saved()["files"][window_upload::file_key(&c.key)]["tries"],
                0
            );
            assert_eq!(c.server.served, shown);
        }
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), bytes);
        if old {
            c.server.day += 1;
        } else {
            c.grow(c.first + 2, 3);
        }
        assert!(c.step().contains("repaired=1 watched=0 behind=0 reads=1"));
        assert!(c
            .server
            .served
            .contains_key(&midnight(c.first).date().to_string()));
        c.env.cleanup();
    }
}

#[test]
fn admission_failure_before_a_read_uses_no_try_and_a_later_failure_keeps_the_old_count() {
    for deny in [2, 3] {
        let mut c = Case::new("recount-admission");
        c.behind();
        c.server.checks.set(0);
        c.server.deny_at = Some(deny);
        let before = checkpoint::TRANSCRIPT_BYTES.get();
        let line = c.step();
        assert!(line.contains("fenced"));
        assert_eq!(
            c.saved()["files"][window_upload::file_key(&c.key)]["tries"],
            deny - 2
        );
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get() == before, deny == 2);
        assert_eq!(c.generation(), c.live);
        assert!(c.server.posts.is_empty());
        c.env.cleanup();
    }
}

#[test]
fn a_stop_at_each_repair_write_keeps_the_duty_to_send() {
    for point in [
        "index", "active", "read", "shard", "manifest", "closed", "sent",
    ] {
        let mut c = Case::new("recount-stop");
        c.behind();
        window_upload::tests::recount::CRASH_AT.set(Some(point));
        assert!(c.step().contains("repair_stopped"));
        assert_eq!(window_upload::tests::recount::CRASH_AT.get(), None);
        let published = matches!(point, "manifest" | "closed" | "sent");
        let generation = c.generation();
        assert_eq!(generation > c.posted, published);
        assert_eq!(generation == c.live, !published);
        assert_eq!(
            c.saved()["done"],
            u64::from(matches!(point, "closed" | "sent"))
        );
        let index = read_index(&c.env.state, SOURCE);
        let id = index.files[&c.key].scope.as_ref().unwrap();
        assert!(index.owed_windows.contains(id));
        assert!(index.owed_shards[id].contains(&scope::shard_id(&c.key)));
        c.normal();
        let line = c.step();
        assert!(line.contains("done=1 repaired=1"));
        assert_eq!(line.contains("reads=0"), published);
        assert_eq!(c.server.posts.len(), 1);
        assert_eq!(c.server.generation, c.generation());
        assert!(c.generation() > c.posted);
        assert!(read_index(&c.env.state, SOURCE).owed_windows.is_empty());
        c.env.cleanup();
    }
}

#[test]
fn repair_keeps_daily_totals_prints_and_pause_counts() {
    let mut c = Case::import("recount-totals", SOURCE, 2);
    let before = c.env.scope(SOURCE);
    let pin = read_index(&c.env.state, SOURCE).files;
    let first = &before.files[&c.key];
    let manifest = scope_path(&c.env.state, SOURCE, &before.scope_id);
    let totals = || checkpoint::read_json::<Value>(&manifest).unwrap().unwrap()["totals"].clone();
    let original = totals();
    let plain = c.server.served.clone();
    let latest = midnight(c.first + 1).date().to_string();
    assert!(!plain[&latest]["wake_ups"].as_array().unwrap().is_empty());
    c.behind();
    // An append after the pass belongs to the next ordinary read.
    append_records(&c.path, &turn(&c.env.cwd(), c.first + 1, 3));
    assert!(c.step().contains("repaired=1"));
    let after = c.env.scope(SOURCE);
    let new = &after.files[&c.key];
    assert_eq!(before.agg, after.agg);
    assert_eq!(before.generation, after.generation);
    assert_eq!(original, totals());
    assert_eq!(pin, read_index(&c.env.state, SOURCE).files);
    assert_eq!(
        (first.offset, first.head, first.tail),
        (new.offset, new.head, new.tail)
    );
    assert_eq!(json!(first.contribution), json!(new.contribution));
    for field in ["open", "min_ts", "own_lines", "copied_lines"] {
        assert_eq!(json!(first.parse)[field], json!(new.parse)[field]);
    }
    let record = json!(new.parse.counts.last().unwrap());
    assert_eq!(record["through"], first.offset);
    assert_eq!(record["floor"], 0);
    assert_eq!(c.server.served.len(), plain.len());
    for (day, unit) in plain {
        assert_eq!(c.server.served[&day]["wake_ups"], unit["wake_ups"]);
        assert_eq!(c.server.served[&day]["requests"], 1);
    }
    assert!(c.normal().bytes_new > 0);
    assert_eq!(c.server.served[&latest]["requests"], 2);
    c.env.cleanup();
}

#[test]
fn codex_starts_are_still_divided_after_the_swap() {
    let mut c = Case::import("recount-starts", Source::Codex, 2);
    let day = midnight(c.first).date().to_string();
    let parts = c.server.served[&day]["start_parts"].clone();
    assert!(!parts.as_array().unwrap().is_empty());
    c.behind();
    // The last charge can still be waiting on a reply item.
    c.server.day += 3;
    assert!(c.step().contains("repaired=1"));
    assert_eq!(c.server.served[&day]["start_parts"], parts);
    assert!(c.server.served[&day]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r[0] != "opening"));
    c.env.cleanup();
}

#[test]
fn repair_resends_only_days_the_account_brought_to_this_machine() {
    use crate::backfill::apply_claim_backfill_policy;
    for full in [false, true] {
        for enabled in [false, true] {
            let mut c = Case::import("recount-account", SOURCE, 2);
            c.behind();
            let dir = &c.env.state;
            let saved = format!("{}T12:00:00Z", midnight(c.first).date());
            apply_claim_backfill_policy(dir, Some("from"), Some(&saved), "a").unwrap();
            let user = if full {
                apply_claim_backfill_policy(dir, Some("full"), None, "b").unwrap();
                "b"
            } else {
                "a"
            };
            let start = harvest::saved_start(&harvest::saved_state_for_pass(dir), Some(user));
            c.server.days = if enabled { 14 } else { 0 };
            let line = c.server.step(&c.env, SOURCE, start, &mut None).unwrap();
            assert!(line.contains("repaired=1"));
            c.normal();
            let days = c
                .server
                .posts
                .iter()
                .map(|u| u["day"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            let first = c.first + i32::from(!full);
            let expected = (first..=c.first + 1)
                .map(|d| midnight(d).date().to_string())
                .collect::<Vec<_>>();
            assert_eq!(days, expected);
            let record = json!(c.checkpoint().parse.counts.last().unwrap());
            assert_eq!(record["floor"], 0);
            assert_eq!(record["units"].as_object().unwrap().len(), expected.len());
            c.env.cleanup();
        }
    }
}

#[test]
fn off_uses_the_saved_range_and_a_repair_accepts_a_bad_line() {
    let mut c = Case::import("recount-range", SOURCE, 2);
    c.server.days = 0;
    c.change(|j, k| j["files"][k]["posted_until"] = json!(c.server.day + 1));
    let mut file = fs::OpenOptions::new().append(true).open(&c.path).unwrap();
    file.write_all(b"{\n").unwrap();
    append_records(&c.path, &turn(&c.env.cwd(), c.first + 1, 3));
    assert_eq!(c.normal().lines.bad_lines, 1);
    c.behind();
    c.server.posts.clear();
    assert!(c.step().contains("repaired=1"));
    assert_eq!(c.server.posts.len(), 1);
    assert_eq!(
        c.server.posts[0]["day"],
        midnight(c.first + 1).date().to_string()
    );
    assert_eq!(c.server.posts[0]["requests"], 2);
    c.env.cleanup();
}

#[test]
fn a_refused_day_after_an_empty_read_does_not_reset_the_repair_limit() {
    let mut c = Case::new("recount-empty");
    let file = install_path(&c.env.state, SOURCE.label());
    let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    install["gate"]["since_nanos"] = json!(i64::MAX);
    checkpoint::write_json(&file, &install).unwrap();
    c.behind();
    for attempt in 1..=3 {
        // Each read comes three or more days after the post it repairs, so
        // it no longer waits for that day. The account's start is the day
        // of the read: every day of the file lies before it.
        let today = c.first + 2 + attempt;
        if attempt > 1 {
            assert_eq!(c.grow(today - 1, attempt as u32).windows["stale"], 1);
        }
        c.server.day = today;
        let start = Some(midnight(today).date().to_julian_day());
        let line = c.server.step(&c.env, SOURCE, start, &mut None).unwrap();
        assert_eq!(c.generation(), c.live);
        if attempt < 3 {
            assert!(line.contains("nothing_in_range"));
            assert_eq!(
                c.saved()["files"][window_upload::file_key(&c.key)]["tries"],
                attempt
            );
        } else {
            assert!(line.contains(r#"left={"stuck": 1}"#));
        }
    }
    c.env.cleanup();
}

#[test]
fn withheld_receipts_mask_the_entire_replacement() {
    let mut c = Case::new("recount-mask");
    let scope = c.env.scope(SOURCE);
    let file = upload::ack_path(&c.env.state, SOURCE, &scope.scope_id);
    let mut ack = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    for receipt in ack["windows"].as_object_mut().unwrap().values_mut() {
        receipt["withheld"] = json!(true);
    }
    checkpoint::write_json(&file, &ack).unwrap();
    c.behind();
    assert!(c.step().contains("repaired=1"));
    assert_eq!(c.server.posts[0]["names_withheld"], true);
    assert_eq!(json!(c.checkpoint().parse.counts[0])["withheld"], true);
    c.env.cleanup();
}

#[test]
fn a_changed_prefix_cannot_replace_the_saved_count() {
    let mut c = Case::new("recount-prints");
    c.behind();
    let mut bytes = fs::read(&c.path).unwrap();
    bytes[0] = b' ';
    fs::write(&c.path, bytes).unwrap();
    let line = c.step();
    assert!(line.contains(r#"left={"rewritten": 1} tries=0"#));
    assert_eq!(
        c.saved()["files"][window_upload::file_key(&c.key)]["tries"],
        0
    );
    assert!(c.server.posts.is_empty());
    assert_eq!(c.generation(), c.live);
    c.env.cleanup();
}

#[test]
fn a_late_result_and_compaction_keep_the_same_daily_rows_after_repair() {
    let run = |repair| {
        let mut c = Case::new("recount-late");
        let day = midnight(c.first).date();
        let mut lines = turn(&c.env.cwd(), c.first, 2);
        let result = lines.pop().unwrap();
        append_records(&c.path, &lines);
        assert!(c.normal().bytes_new > 0);
        assert!(!json!(c.checkpoint().parse)["open_calls"]
            .as_array()
            .unwrap()
            .is_empty());
        if repair {
            assert!(c.step().contains("repaired=1"));
        }
        let later = [
            result,
            json!({"type":"system","subtype":"compact_boundary","uuid":"boundary","timestamp":ts(day,3)}),
        ];
        append_records(&c.path, &later);
        assert!(c.normal().bytes_new > 0);
        let mut tail = vec![
            json!({"type":"user","isCompactSummary":true,"parentUuid":"boundary","timestamp":ts(day,4)}),
        ];
        tail.extend(turn(&c.env.cwd(), c.first, 5));
        append_records(&c.path, &tail);
        assert!(c.normal().bytes_new > 0);
        let scope = c.env.scope(SOURCE);
        c.env.cleanup();
        (scope.agg.days, scope.agg.day_parts, scope.agg.day_tools)
    };
    assert_eq!(run(true), run(false));
}

#[test]
fn a_missing_folder_keeps_the_refused_day_until_access_returns() {
    let mut c = Case::new("recount-folder");
    c.behind();
    let path = harvest::index_path(&c.env.state, SOURCE);
    let original = read_index(&c.env.state, SOURCE);
    let mut blocked = original.clone();
    blocked.scope_info.clear();
    checkpoint::write_json(&path, &blocked).unwrap();
    assert!(c.step().contains(r#"left={"no_folder": 1} tries=0"#));
    assert_eq!(
        c.saved()["files"][window_upload::file_key(&c.key)]["behind"],
        c.first
    );
    checkpoint::write_json(&path, &original).unwrap();
    assert!(c.step().contains("repaired=1"));
    c.env.cleanup();
}

#[test]
fn one_unreadable_manifest_does_not_block_another_repair() {
    let mut c = Case::new("recount-manifest");
    c.behind();
    let mut index = read_index(&c.env.state, SOURCE);
    let mut pin = index.files[&c.key].clone();
    let id = pin.scope.replace("broken".into()).unwrap();
    index
        .scope_info
        .insert("broken".into(), index.scope_info[&id].clone());
    index
        .window_masks
        .insert("broken".into(), index.window_masks[&id].clone());
    index.files.insert("other".into(), pin);
    checkpoint::write_json(&harvest::index_path(&c.env.state, SOURCE), &index).unwrap();
    fs::write(scope_path(&c.env.state, SOURCE, "broken"), b"{").unwrap();
    let other = window_upload::file_key("other");
    c.change(|j, k| j["files"][&other] = j["files"][k].clone());
    assert!(c.step().contains("repaired=1"));
    assert_eq!(c.saved()["files"][&other]["tries"], 0);
    assert!(c.generation() > c.posted);
    c.env.cleanup();
}

#[test]
fn a_later_denial_still_sends_the_first_repair() {
    let mut c = Case::new("recount-later");
    c.behind();
    // Give the second pin the same prefix but no units awaiting delivery.
    let mut scope = c.env.scope(SOURCE);
    let path = scope_path(&c.env.state, SOURCE, &scope.scope_id);
    let mut cp = scope.files[&c.key].clone();
    let mut record = json!(cp.parse.counts[0]);
    record["units"] = json!({});
    record["generation"] = json!(c.live - 1);
    cp.parse.counts = vec![serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap()];
    let other = "other.jsonl";
    let mut index = read_index(&c.env.state, SOURCE);
    index
        .files
        .insert(other.into(), index.files[&c.key].clone());
    checkpoint::write_json(&harvest::index_path(&c.env.state, SOURCE), &index).unwrap();
    let shard = scope::shard_id(other);
    if shard != scope::shard_id(&c.key) {
        scope.files.clear();
    }
    scope.files.insert(other.into(), cp);
    let generation = scope.replacement_generation(&path, &mut None).unwrap();
    scope
        .save_shard(&path, shard, generation, |_, _| {})
        .unwrap();
    scope
        .publish_replacements(&path, SOURCE, generation, &mut 0)
        .unwrap();
    c.change(|j, k| {
        let mut entry = j["files"][k].clone();
        entry["live"] = json!(c.live - 1);
        j["files"][window_upload::file_key(other)] = entry;
    });
    c.server.checks.set(0);
    c.server.deny_at = Some(4);
    let line = c.step();
    assert!(line.contains("repair_stopped"));
    assert!(line.contains("repaired=1"));
    assert_eq!(c.server.posts.len(), 1);
    assert!(c.server.generation > c.posted);
    c.env.cleanup();
}

#[test]
fn enabling_cache_rows_cannot_revive_a_day_before_the_account_start() {
    let mut c = Case::import_with("recount-cache", SOURCE, 2, |lines| {
        // A copied opening suppresses the request, but its continuation
        // still supplies a cache diagnostic on the first day.
        let mut reply = lines[1].clone();
        reply["message"]["model"] = json!("claude-haiku-4-5");
        reply["message"]["content"] = json!([]);
        let mut copy = reply.clone();
        copy["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
        reply["message"]["diagnostics"] = json!({"cache_miss_reason":{
            "type":"model_changed", "cache_missed_input_tokens":7
        }});
        lines.splice(..3, [copy, reply]);
    });
    let old = midnight(c.first).date().to_string();
    assert!(!c.server.served.contains_key(&old));
    let before = json!(c.checkpoint().parse.counts[0]);
    assert_eq!(before["window"]["out"][0]["day"], c.first);
    assert_eq!(before["window"]["out"][0]["cache"][0][1], 1);
    c.behind();
    let start = day_of(midnight(c.first + 1).date());
    assert!(c
        .server
        .step(&c.env, SOURCE, Some(start), &mut None)
        .unwrap()
        .contains("repaired=1"));
    c.server.skills_cache = true;
    assert!(c.grow(c.first + 1, 3).bytes_new > 0);
    assert!(c
        .server
        .posts
        .iter()
        .any(|u| u.get("cache_changes").is_some()));
    assert!(c.server.posts.iter().all(|u| u["day"] != old));
    c.env.cleanup();
}
