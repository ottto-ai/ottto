//! Which account a session day belongs to when the signed-in account changes
//! during a pass, and between two passes.
use super::*;
use std::{cell::Cell, rc::Rc};

/// Tools used before and after the change; each shows up only as a name.
const BEFORE: &str = "amber";
const AFTER: &str = "cedar";

/// Like `ClientUploader`: one credential for the whole pass, and the
/// signed-in account read again only when it is asked for.
struct Pass {
    credential: &'static str,
    signed_in: Rc<Cell<&'static str>>,
    /// The bodies with session days, in the order sent.
    session_days: Vec<Value>,
    /// The days of every session day body, in the order sent.
    days_sent: Vec<String>,
    /// The server names a start at noon of this day.
    named: Option<i64>,
}

impl Uploader for Pass {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        Ok(window_upload::FetchedHint::from(
            serde_json::from_value::<window_upload::Hint>(json!({
                "destination":self.signed_in.get(),
                "at":OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
                "labels_on_since":1, "names_first_day":i32::MIN, "folders":false
            }))
            .unwrap(),
        ))
    }
    fn binding_current(&self, _destination: &str) -> bool {
        self.signed_in.get() == self.credential
    }
    fn post_windows(&mut self, body: &[u8]) -> anyhow::Result<window_upload::Reply> {
        let body: Value = serde_json::from_slice(body)?;
        let units = body["units"].as_array().unwrap().iter();
        self.days_sent
            .extend(units.map(|unit| unit["day"].as_str().unwrap().to_owned()));
        self.session_days.push(body);
        anyhow::bail!("not answered")
    }
}

fn day(n: i64) -> OffsetDateTime {
    base_now() + time::Duration::days(n)
}

/// One session of `source` in `cwd` that calls the tool `word` on day `n`.
fn work(source: Source, cwd: &str, n: i64, word: &str) -> Vec<Value> {
    let (date, id) = (day(n).date(), n as u32 + 1);
    match source {
        Source::Claude => {
            let mut records = claude_turn(cwd, date, id);
            records[1]["message"]["content"][0]["name"] = json!(word);
            records
        }
        Source::Codex => vec![
            json!({"timestamp":ts(date, id),"type":"session_meta","payload":{"id":"c1","cwd":cwd}}),
            json!({"timestamp":ts(date, id),"type":"response_item","payload":{"type":"function_call",
                "name":word,"call_id":format!("c{id}"),"arguments":"{}"}}),
            json!({"timestamp":ts(date, id),"type":"response_item","payload":{"type":"function_call_output",
                "call_id":format!("c{id}"),"output":"several words of output"}}),
        ],
    }
}

fn transcript(env: &Env, source: Source, name: &str) -> PathBuf {
    match source {
        Source::Claude => env.root.join(format!("p/{name}.jsonl")),
        Source::Codex => env
            .root
            .join(format!("2026/rollout-2026-10-22T00-00-00-{name}.jsonl")),
    }
}

fn run_at<'a>(
    env: &'a Env,
    now: OffsetDateTime,
    resolver: &'a mut dyn ScopeResolver,
    repair_left: u64,
) -> Run<'a> {
    Run {
        clock: &env.clock,
        roster: None,
        start_verdicts: crate::snapshots::start_verdict_store::load(
            &env.state,
            "synthetic-destination",
            now.unix_timestamp(),
        ),
        state_dir: env.state.clone(),
        now,
        deadline: Instant::now() + Duration::from_secs(120),
        resolver,
        repair_left,
        repair_budget: REPAIR_BYTES_PER_DAY,
        large_turn: None,
        large_set_aside: None,
    }
}

/// One pass on day `n`, with the start found as a real pass finds it.
fn run_pass(env: &Env, source: Source, n: i64, uploader: &mut Pass) -> SourceStats {
    let now = day(n);
    let saved = crate::backfill::load_backfill_state(&env.state);
    let start = saved
        .start(uploader.named.map(noon))
        .map(crate::backfill::first_whole_day);
    let mut resolver = FolderResolver::default();
    let mut run = run_at(env, now, &mut resolver, 0);
    let target = UploadTarget {
        uploader,
        machine_id: "machine-test",
        start,
    };
    let snapshots = match source {
        Source::Claude => crate::snapshots::SnapshotSource::ClaudeCode,
        Source::Codex => crate::snapshots::SnapshotSource::Codex,
    };
    let cutoff = harvest::history_cutoff(&saved, "synthetic", snapshots);
    run_source(&mut run, source, from_ref(&env.root), Some(target), cutoff)
}

fn pass_for(account: &'static str, signed_in: &Rc<Cell<&'static str>>) -> Pass {
    Pass {
        credential: account,
        signed_in: signed_in.clone(),
        session_days: Vec::new(),
        days_sent: Vec::new(),
        named: None,
    }
}

/// The answer to the account question, as signing in saves it for `account`:
/// a start on day `n` ("start fresh"), or none ("bring its past usage here").
fn save_start(env: &Env, account: &str, n: Option<i64>) {
    let state = crate::backfill::BackfillState {
        backfill_cutoff_at: n.map(rfc),
        backfill_cutoff_user_id: n.map(|_| account.to_owned()),
        ..Default::default()
    };
    crate::backfill::save_backfill_state(&env.state, &state).unwrap();
}

fn noon(n: i64) -> OffsetDateTime {
    day(n) + time::Duration::hours(12)
}

fn rfc(n: i64) -> String {
    noon(n)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// Two folders changed. The account changes once the first one is saved, and
/// the second one's transcript grows after that.
fn change_during_a_pass(source: Source) {
    let env = Env::new(&format!("send-check-during-{}", source.label()));
    let other = env.workspace.with_file_name("other");
    fs::create_dir_all(&other).unwrap();
    let other = other.to_string_lossy().into_owned();
    let (first, second) = (
        transcript(&env, source, "first"),
        transcript(&env, source, "second"),
    );
    let turn = |cwd: &str, n, word| first_read::request(source, cwd, n, word, true);
    write_records(&second, &turn(&other, 0, BEFORE));
    write_records(&first, &turn(&env.cwd(), 0, BEFORE));
    let signed_in = Rc::new(Cell::new("a"));
    let mut unchanged = pass_for("a", &signed_in);
    for n in 0..3 {
        run_pass(&env, source, n, &mut unchanged);
        append_records(&second, &turn(&other, n + 1, BEFORE));
        append_records(&first, &turn(&env.cwd(), n + 1, BEFORE));
    }
    assert!(!unchanged.days_sent.is_empty());
    // The newest folder is read first.
    fs::File::options()
        .write(true)
        .open(&first)
        .unwrap()
        .set_modified(std::time::SystemTime::now() + Duration::from_secs(60))
        .unwrap();

    let mut pass = pass_for("a", &signed_in);
    let (state, account) = (env.state.clone(), signed_in.clone());
    let (grown, late_folder) = (second.clone(), other.clone());
    harvest::tests::set_after_first_scope(Box::new(move || {
        window_upload::tests::change_account(&state);
        account.set("b");
        let late = first_read::request(source, &late_folder, 3, AFTER, true);
        append_records(&second, &late);
    }));
    run_pass(&env, source, 3, &mut pass);

    assert!(pass.session_days.is_empty(), "the account is read again");

    // The next account's own pass goes on from its first day.
    save_start(&env, "b", Some(3));
    let mut pass = pass_for("b", &signed_in);
    for n in 4..=6 {
        append_records(&grown, &turn(&other, n, AFTER));
        run_pass(&env, source, n, &mut pass);
    }
    let own: Vec<_> = (4..=6).map(|n| day(n).date().to_string()).collect();
    assert!(!pass.days_sent.is_empty());
    assert!(
        pass.days_sent.iter().all(|sent| own.contains(sent)),
        "{:?}",
        pass.days_sent
    );
    env.cleanup();
}

/// A folder one account counted before another one signs in.
struct Handover {
    env: Env,
    source: Source,
    path: PathBuf,
    signed_in: Rc<Cell<&'static str>>,
}

impl Handover {
    /// Days 0 and 1 counted for "a", then "b" signs in at noon of day 1.
    fn new(name: &str, source: Source, start: Option<i64>) -> Self {
        let env = Env::new(&format!("send-check-{name}-{}", source.label()));
        let path = transcript(&env, source, "first");
        let signed_in = Rc::new(Cell::new("a"));
        let handover = Self {
            env,
            source,
            path,
            signed_in,
        };
        write_records(&handover.path, &handover.work(0, BEFORE));
        handover.pass(0, "a");
        append_records(&handover.path, &handover.work(1, BEFORE));
        handover.pass(1, "a");
        // Written before the change, not read by "a".
        append_records(&handover.path, &handover.work(1, BEFORE));
        handover.sign_in("b", start);
        handover
    }

    fn sign_in(&self, account: &'static str, start: Option<i64>) {
        window_upload::tests::change_account(&self.env.state);
        save_start(&self.env, account, start);
        self.signed_in.set(account);
    }

    fn work(&self, n: i64, word: &str) -> Vec<Value> {
        work(self.source, &self.env.cwd(), n, word)
    }

    fn pass(&self, n: i64, account: &'static str) -> Pass {
        let mut pass = pass_for(account, &self.signed_in);
        run_pass(&self.env, self.source, n, &mut pass);
        pass
    }
}

/// [behaviour] Context days before the start date are left out, also of a
/// session first counted after it.
#[test]
fn session_days_before_the_start_are_left_out() {
    for start in [Some(0), None] {
        let env = Env::uninstalled("send-check-session-days");
        let source = Source::Claude;
        let signed_in = Rc::new(Cell::new("b"));
        // Saved at noon of day 0: the first whole day is day 1.
        save_start(&env, "b", start);
        let path = transcript(&env, source, "session");
        write_records(&path, &work(source, &env.cwd(), 0, BEFORE));
        run_pass(&env, source, 0, &mut pass_for("b", &signed_in));
        append_records(&path, &work(source, &env.cwd(), 1, AFTER));
        record_opening_verdict(&env, source, &path, day(1), false);
        let mut pass = pass_for("b", &signed_in);
        for _ in 0..2 {
            run_pass(&env, source, 1, &mut pass);
        }
        let (first, second) = (day(0).date().to_string(), day(1).date().to_string());
        assert!(pass.days_sent.contains(&second), "{:?}", pass.days_sent);
        assert_eq!(
            pass.days_sent.contains(&first),
            start.is_none(),
            "{:?}",
            pass.days_sent
        );
        env.cleanup();
    }
}

/// [behaviour] Session days go by the later of the start saved here and the
/// one the server names. A saved start that is gone or cannot be read counts as
/// none.
#[test]
fn session_days_go_by_the_later_of_two_starts() {
    let removed: fn(&Path) = |path| fs::remove_file(path).unwrap();
    let damaged: fn(&Path) = |path| fs::write(path, b"{ not json").unwrap();
    let unmounted: fn(&Path) = |path| {
        fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink(path.with_file_name("unmounted"), path).unwrap();
    };
    let kept: fn(&Path) = |_| {};
    for (saved, spoil, named) in [
        (0, removed, Some(0)),
        (0, damaged, Some(0)),
        (0, unmounted, Some(0)),
        (0, kept, None),
        (0, kept, Some(-1)),
        (-1, kept, Some(0)),
    ] {
        let env = Env::uninstalled("send-check-two-starts");
        let source = Source::Claude;
        save_start(&env, "b", Some(saved));
        spoil(&crate::backfill::backfill_state_path(&env.state));
        let signed_in = Rc::new(Cell::new("b"));
        let days = |n: i64| {
            let mut pass = pass_for("b", &signed_in);
            pass.named = named;
            run_pass(&env, source, n, &mut pass);
            pass.days_sent
        };
        let path = transcript(&env, source, "session");
        write_records(&path, &work(source, &env.cwd(), 0, BEFORE));
        days(0);
        append_records(&path, &work(source, &env.cwd(), 1, AFTER));
        record_opening_verdict(&env, source, &path, day(1), false);
        let (sent, second) = (days(1), day(1).date().to_string());
        assert!(!sent.is_empty(), "{saved} {named:?}");
        assert!(sent.iter().all(|d| *d == second), "{saved} {named:?}");
        env.cleanup();
    }
}

#[test]
fn claude_sends_nothing_after_the_account_changes() {
    change_during_a_pass(Source::Claude);
}

#[test]
fn codex_sends_nothing_after_the_account_changes() {
    change_during_a_pass(Source::Codex);
}

mod first_read;
mod names_day;
mod old_receipts;
