//! Which account a changed-days upload belongs to when the signed-in account
//! changes during a pass, and between two passes.
use super::*;
use crate::backfill::{nothing_saved, PassStart, StartAnswer, StartOwner};
use crate::context_composition::v2::upload::{DailyNames, ALL_DAYS};
use std::{cell::Cell, rc::Rc};

/// Tools used before and after the change; each shows up only as a name.
const BEFORE: &str = "amber";
const AFTER: &str = "cedar";
const AGAIN: &str = "maple";

/// One upload: the account whose credential it carries, the account signed in
/// when it goes out, and its body.
struct Sent {
    credential: &'static str,
    signed_in: &'static str,
    body: Value,
}

/// Like `ClientUploader`: one credential for the whole pass, and the
/// signed-in account read again only when it is asked for.
struct Pass {
    credential: &'static str,
    signed_in: Rc<Cell<&'static str>>,
    sent: Vec<Sent>,
    /// The bodies with session days, in the order sent.
    session_days: Vec<Value>,
    /// The days of every session day body, in the order sent.
    days_sent: Vec<String>,
    /// Uploads fail.
    refuse: bool,
    /// The app is paused once this many uploads went out, while the next one
    /// waits for its turn.
    pause_after: Option<usize>,
    paused: Cell<bool>,
    /// Uploads tried, failed ones too.
    attempts: usize,
    names: DailyNames,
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
        if self.pause_after.is_some_and(|n| self.sent.len() >= n) {
            self.paused.set(true);
        }
        self.signed_in.get() == self.credential
    }
    fn source_on(&self) -> bool {
        !self.paused.get()
    }
    fn post_windows(&mut self, body: &[u8]) -> anyhow::Result<window_upload::Reply> {
        let body: Value = serde_json::from_slice(body)?;
        let units = body["units"].as_array().unwrap().iter();
        self.days_sent
            .extend(units.map(|unit| unit["day"].as_str().unwrap().to_owned()));
        self.session_days.push(body);
        anyhow::bail!("not answered")
    }
    fn daily_names(&self) -> DailyNames {
        self.names
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        self.attempts += 1;
        if self.refuse {
            anyhow::bail!("offline");
        }
        self.sent.push(Sent {
            credential: self.credential,
            signed_in: self.signed_in.get(),
            body: request.clone(),
        });
        Ok(UploadReceipt::default())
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

/// One pass on day `n`, with the start read as a real pass reads it. The
/// server says "no start" where nothing is saved, and gives no answer where
/// something is: these cases are about what is saved.
fn run_pass(
    env: &Env,
    source: Source,
    n: i64,
    destination: &str,
    uploader: &mut Pass,
) -> SourceStats {
    let saved = crate::backfill::load_backfill_state_for_send(&env.state);
    let answer = nothing_saved(&saved).then_some(StartAnswer::None);
    run_pass_told(env, source, n, destination, uploader, answer.as_ref())
}

/// [`run_pass`] with the answer the pass fetched.
fn run_pass_told(
    env: &Env,
    source: Source,
    n: i64,
    destination: &str,
    uploader: &mut Pass,
    answer: Option<&StartAnswer>,
) -> SourceStats {
    let now = day(n);
    let device = ottto_core::LocalDeviceBinding {
        device_id: destination.into(),
        machine_id: None,
        sources: Vec::new(),
    };
    let owner = StartOwner {
        user: Some(uploader.credential),
        device: &device,
        destination_namespace: "synthetic",
    };
    let saved = PassStart::read(&env.state, &owner, answer);
    let start = saved.first_day();
    let mut resolver = FolderResolver::default();
    let mut run = run_at(env, now, &mut resolver, 0);
    let target = UploadTarget {
        uploader,
        machine_id: "machine-test",
        destination,
        policy: crate::snapshots::SnapshotUploadPolicy {
            session_titles_enabled: true,
            workspace_labels_enabled: true,
            ..Default::default()
        },
        details_enabled: true,
        names_withheld: true,
        start,
    };
    let snapshots = match source {
        Source::Claude => crate::snapshots::SnapshotSource::ClaudeCode,
        Source::Codex => crate::snapshots::SnapshotSource::Codex,
    };
    let cutoff = harvest::history_cutoff(&saved.state, "synthetic", snapshots);
    run_source(&mut run, source, from_ref(&env.root), Some(target), cutoff)
}

fn pass_for(account: &'static str, signed_in: &Rc<Cell<&'static str>>) -> Pass {
    Pass {
        credential: account,
        signed_in: signed_in.clone(),
        sent: Vec::new(),
        session_days: Vec::new(),
        days_sent: Vec::new(),
        refuse: false,
        pause_after: None,
        paused: Cell::new(false),
        attempts: 0,
        names: DailyNames::From(ALL_DAYS),
    }
}

/// Every total this Mac keeps for the folder.
fn kept(env: &Env, source: Source) -> aggregate::Aggregate {
    env.scope(source).agg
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

fn rfc(n: i64) -> String {
    (day(n) + time::Duration::hours(12))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// Whether a body has totals of day `n`, and whether it names `word`.
fn has(body: &Value, n: i64, word: &str) -> (bool, bool) {
    let date = crate::context_composition::measure::date_ymd(day(n).date());
    let days = body["daily_aggregates"].as_array().unwrap();
    (
        days.iter()
            .any(|row| row["date"] == json!(date) && row["events"] != json!(0)),
        body.to_string().contains(word),
    )
}

/// Two folders changed. The account changes once the first one is uploaded,
/// and the second one's transcript grows after that.
fn change_during_a_pass(source: Source) {
    let env = Env::new(&format!("send-check-during-{}", source.label()));
    let other = env.workspace.with_file_name("other");
    fs::create_dir_all(&other).unwrap();
    let other = other.to_string_lossy().into_owned();
    let (first, second) = (
        transcript(&env, source, "first"),
        transcript(&env, source, "second"),
    );
    write_records(&second, &work(source, &other, 0, BEFORE));
    write_records(&first, &work(source, &env.cwd(), 0, BEFORE));
    let signed_in = Rc::new(Cell::new("a"));
    run_pass(&env, source, 0, "device-a", &mut pass_for("a", &signed_in));
    append_records(&second, &work(source, &other, 1, BEFORE));
    append_records(&first, &work(source, &env.cwd(), 1, BEFORE));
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
        append_records(&second, &work(source, &late_folder, 2, AFTER));
    }));
    run_pass(&env, source, 2, "device-a", &mut pass);

    assert_eq!(pass.sent[0].signed_in, "a");
    assert_eq!(has(&pass.sent[0].body, 1, BEFORE), (true, true));
    let days = pass.session_days.len();
    assert_eq!(days, 0, "session days check the account again");
    let late: Vec<_> = pass.sent[1..]
        .iter()
        .map(|sent| {
            let (totals, names) = has(&sent.body, 2, AFTER);
            (sent.credential, sent.signed_in, totals, names)
        })
        .collect();
    assert!(
        late.is_empty(),
        "(credential, signed in, totals after the change, names after it): {late:?}"
    );

    // The next account's own pass takes the rest over from its first day.
    save_start(&env, "b", Some(2));
    append_records(&grown, &work(source, &other, 3, AFTER));
    let mut pass = pass_for("b", &signed_in);
    run_pass(&env, source, 3, "device-b", &mut pass);
    assert_eq!(pass.sent.len(), 1);
    assert_eq!(has(&pass.sent[0].body, 3, AFTER), (true, true));
    for n in [0, 1, 2] {
        assert_eq!(
            has(&pass.sent[0].body, n, BEFORE),
            (false, false),
            "day {n}"
        );
    }
    env.cleanup();
}

/// [regress] The app is paused between two folders of a pass: the second one is
/// not sent, and the pass after Resume sends what it held, and only that.
fn pause_during_a_pass(source: Source) {
    let env = Env::new(&format!("send-check-pause-{}", source.label()));
    let other = env.workspace.with_file_name("other");
    fs::create_dir_all(&other).unwrap();
    let other = other.to_string_lossy().into_owned();
    write_records(
        &transcript(&env, source, "first"),
        &work(source, &env.cwd(), 0, BEFORE),
    );
    write_records(
        &transcript(&env, source, "second"),
        &work(source, &other, 0, AFTER),
    );
    let signed_in = Rc::new(Cell::new("a"));
    let mut pass = pass_for("a", &signed_in);
    pass.pause_after = Some(1);
    run_pass(&env, source, 0, "device-a", &mut pass);
    assert_eq!((pass.sent.len(), pass.attempts), (1, 1));
    assert!(pass.session_days.is_empty());
    let named = |pass: &Pass| {
        [BEFORE, AFTER].map(|word| pass.sent.iter().any(|sent| has(&sent.body, 0, word).1))
    };
    let before = named(&pass);
    assert_ne!(before[0], before[1]);

    let mut resumed = pass_for("a", &signed_in);
    run_pass(&env, source, 0, "device-a", &mut resumed);
    assert_eq!(resumed.sent.len(), 1);
    assert_eq!(named(&resumed), before.map(|sent| !sent));
    env.cleanup();
}

/// A folder one account counted and uploaded before another one signs in.
struct Handover {
    env: Env,
    source: Source,
    path: PathBuf,
    signed_in: Rc<Cell<&'static str>>,
    refuse: Cell<bool>,
    /// Uploads tried over all passes.
    attempts: Cell<usize>,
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
            refuse: Cell::new(false),
            attempts: Cell::new(0),
        };
        write_records(&handover.path, &handover.work(0, BEFORE));
        let sent = handover.pass(0, "a", "device-a");
        assert_eq!(has(&sent[0].body, 0, BEFORE), (true, true));
        append_records(&handover.path, &handover.work(1, BEFORE));
        assert_eq!(handover.pass(1, "a", "device-a").len(), 1);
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

    fn pass(&self, n: i64, account: &'static str, device: &str) -> Vec<Sent> {
        let mut pass = pass_for(account, &self.signed_in);
        pass.refuse = self.refuse.get();
        run_pass(&self.env, self.source, n, device, &mut pass);
        self.attempts.set(self.attempts.get() + pass.attempts);
        pass.sent
    }
}

/// The all-time tokens of a body's parts.
fn all_time(body: &Value) -> u64 {
    let rows = body["parts"].as_array().unwrap().iter();
    rows.filter(|row| row["window"] == "all")
        .map(|row| row["tokens_entered_est"].as_u64().unwrap())
        .sum()
}

/// Nothing of the first account's days, in any row, goes to the next one,
/// which counts on from its own first whole day. This Mac keeps every total.
fn starts_from_its_own_days(source: Source) {
    let handover = Handover::new("fresh", source, Some(1));
    let before = kept(&handover.env, source);
    assert!(handover.pass(1, "b", "device-b").is_empty());
    assert!(handover.pass(2, "b", "device-b").is_empty());

    append_records(&handover.path, &handover.work(2, AFTER));
    let sent = handover.pass(2, "b", "device-b");
    assert_eq!(sent.len(), 1);
    let body = &sent[0].body;
    assert_eq!(has(body, 2, AFTER), (true, true));
    assert_eq!(has(body, 0, BEFORE), (false, false));
    assert_eq!(has(body, 1, BEFORE), (false, false));
    // The session is older than this account's start.
    let sessions = body["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].get("started_at"), None);
    for (key, bucket) in &before.all_parts {
        assert!(kept(&handover.env, source).all_parts[key].tokens >= bucket.tokens);
    }

    // The all-time rows hold the new day alone, as in a folder of its own.
    let own = Env::new(&format!("send-check-own-{}", source.label()));
    write_records(
        &transcript(&own, source, "first"),
        &work(source, &handover.env.cwd(), 2, AFTER),
    );
    save_start(&own, "b", None);
    let mut pass = pass_for("b", &handover.signed_in);
    run_pass(&own, source, 2, "device-b", &mut pass);
    assert_ne!(all_time(body), 0);
    assert_eq!(all_time(body), all_time(&pass.sent[0].body));
    // What the server may drop still depends on age only.
    assert_eq!(
        body["retention_floor"],
        pass.sent[0].body["retention_floor"]
    );

    // The same account on a new registration loses nothing of its own, also
    // when its start is older than every kept day.
    append_records(&handover.path, &handover.work(3, AFTER));
    let sent = handover.pass(3, "b", "device-b2");
    assert_eq!(has(&sent[0].body, 2, AFTER), (true, true));
    assert_eq!(has(&sent[0].body, 3, AFTER), (true, true));
    assert!(all_time(&sent[0].body) > all_time(body));
    append_records(&handover.path, &handover.work(99, AGAIN));
    handover.pass(99, "b", "device-b2");
    append_records(&handover.path, &handover.work(100, AGAIN));
    let sent = handover.pass(100, "b", "device-b3");
    assert_eq!(has(&sent[0].body, 99, AGAIN), (true, true));
    assert_eq!(has(&sent[0].body, 100, BEFORE), (true, false));
    for env in [handover.env, own] {
        env.cleanup();
    }
}

/// The first account signs in again: only its new days go to it. When it takes
/// the history over instead, every day is still there, with its totals.
fn starts_again_when_switched_back(source: Source) {
    let handover = Handover::new("back", source, Some(1));
    let (env, idle) = (&handover.env, handover.env.workspace.with_file_name("idle"));
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(handover.pass(2, "b", "device-b").len(), 1);

    fs::create_dir_all(&idle).unwrap();
    let idle = idle.to_string_lossy().into_owned();
    let quiet = transcript(env, source, "quiet");
    let mut other = work(source, &idle, 2, AFTER);
    if source == Source::Codex {
        other[0]["payload"]["id"] = json!("c2");
    }
    write_records(&quiet, &other);
    assert_eq!(handover.pass(2, "b", "device-b").len(), 1);

    handover.sign_in("a", Some(3));
    assert!(handover.pass(3, "a", "device-a2").is_empty());
    append_records(&handover.path, &handover.work(4, AGAIN));
    let sent = handover.pass(4, "a", "device-a2");
    // The folder used again goes; the one not used since does not.
    assert_eq!(sent.len(), 1);
    let body = &sent[0].body;
    assert_eq!(has(body, 4, AGAIN), (true, true));
    for (n, word) in [(0, BEFORE), (1, BEFORE), (2, AFTER)] {
        assert_eq!(has(body, n, word), (false, false), "day {n}");
    }

    handover.sign_in("a", None);
    let sent = handover.pass(4, "a", "device-a3");
    assert_eq!(sent.len(), 2);
    let full = sent.iter().find(|sent| has(&sent.body, 4, AGAIN).0);
    let full = &full.unwrap().body;
    for (n, word) in [(0, BEFORE), (1, BEFORE), (2, AFTER)] {
        assert_eq!(has(full, n, word), (true, true), "day {n}");
    }
    assert!(all_time(full) > all_time(body));
    handover.env.cleanup();
}

/// A start whose date is lost, as an unreadable saved state leaves it.
fn lose_start(env: &Env) {
    let state = crate::backfill::BackfillState {
        prior_history_unverified: true,
        ..Default::default()
    };
    crate::backfill::save_backfill_state(&env.state, &state).unwrap();
}

/// A saved start that cannot be read lets nothing go, also not a transcript
/// this Mac had not read yet or a later day, and drops nothing here: the time
/// the session day counter first saw the account is this Mac's own clock, and
/// no date to start from. Once the state says there is no start, all of it goes.
fn an_unclear_start_sends_nothing_old(source: Source) {
    let handover = Handover::new("unclear", source, None);
    lose_start(&handover.env);
    for n in [1, 2] {
        let sent = handover.pass(n, "b", "device-b");
        assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
    }
    append_records(&handover.path, &handover.work(12, AFTER));
    let sent = handover.pass(12, "b", "device-b");
    assert!(sent.is_empty(), "day 12: {}", sent[0].body);
    save_start(&handover.env, "b", None);
    let sent = handover.pass(12, "b", "device-b");
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 0, BEFORE), (true, true));
    assert_eq!(has(&sent[0].body, 1, BEFORE), (true, true));
    assert_eq!(has(&sent[0].body, 12, AFTER), (true, true));
    handover.env.cleanup();
}

/// A start date corrected later on the same registration: the days left out
/// before go now.
fn a_corrected_start_sends_the_days_left_out(source: Source) {
    let handover = Handover::new("corrected", source, Some(3));
    append_records(&handover.path, &handover.work(2, AFTER));
    for repeat in [false, true] {
        let mut pass = pass_for("b", &handover.signed_in);
        let stats = run_pass(&handover.env, source, 4, "device-b", &mut pass);
        assert!(pass.sent.is_empty());
        if repeat {
            // Settled by the pass before: the folder is not loaded again.
            assert_eq!(stats.upload_unchanged, 0);
        }
        // The pass without a day to send is settled under its own start.
        let scope = handover.env.scope(source);
        let file = upload::ack_path(&handover.env.state, source, &scope.scope_id);
        let ack = checkpoint::read_json::<upload::UploadAck>(&file).unwrap();
        let ack = ack.expect("a receipt for the pass that sent nothing");
        assert!(
            ack.destination.starts_with("device-b|from "),
            "{}",
            ack.destination
        );
        assert_eq!(ack.generation, scope.generation);
    }
    save_start(&handover.env, "b", Some(1));
    let sent = handover.pass(4, "b", "device-b");
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 2, AFTER), (true, true));
    assert_eq!(has(&sent[0].body, 1, BEFORE), (false, false));
    assert!(handover.pass(4, "b", "device-b").is_empty(), "sent once");
    handover.env.cleanup();
}

/// An upload that fails is tried again by the next pass, though nothing new
/// was read.
fn a_failed_upload_is_tried_again(source: Source) {
    let handover = Handover::new("retry", source, Some(1));
    append_records(&handover.path, &handover.work(2, AFTER));
    handover.refuse.set(true);
    let before = handover.attempts.get();
    assert!(handover.pass(2, "b", "device-b").is_empty());
    assert_eq!(handover.attempts.get(), before + 1, "it was tried");
    handover.refuse.set(false);
    let sent = handover.pass(2, "b", "device-b");
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 2, AFTER), (true, true));
    handover.env.cleanup();
}

/// The counter's install record is lost while the folder's state is kept, on
/// a Mac whose account never changed: the daily upload goes on.
fn uploads_go_on_without_the_install_record(source: Source) {
    let env = Env::new(&format!("send-check-no-install-{}", source.label()));
    let path = transcript(&env, source, "first");
    let signed_in = Rc::new(Cell::new("a"));
    let pass = |n: i64| {
        let mut pass = pass_for("a", &signed_in);
        run_pass(&env, source, n, "device-a", &mut pass);
        pass.sent
    };
    write_records(&path, &work(source, &env.cwd(), 0, BEFORE));
    assert_eq!(pass(0).len(), 1);
    fs::remove_file(install_path(&env.state, source.label())).unwrap();
    append_records(&path, &work(source, &env.cwd(), 1, AFTER));
    let sent = pass(1);
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 1, AFTER), (true, true));
    env.cleanup();
}

/// With a start date a file's sessions cover the same 30 days as its reads,
/// and a period without any use says so with one zero row.
#[test]
fn claude_limited_rows_cover_the_same_days() {
    let handover = Handover::new("rows", Source::Claude, Some(1));
    let cwd = handover.env.cwd();
    let file = handover.env.file("src/shared.rs");
    // One file per session. A pass dated ahead of the real clock takes a file
    // made after it for an old one, so the later read goes into a file it knows.
    let read = |name: &str, n: i64| {
        let mut records = claude_read_turn(&cwd, day(n).date(), n as u32 + 1, &file);
        for record in &mut records {
            record["uuid"] = json!(format!("{name}-{}", record["uuid"].as_str().unwrap()));
            record["sessionId"] = json!(name);
        }
        let path = handover.env.root.join(format!("p/{name}.jsonl"));
        if path.exists() {
            append_records(&path, &records);
        } else {
            write_records(&path, &records);
        }
    };
    read("x", 2);
    read("y", 2);
    assert_eq!(handover.pass(2, "b", "device-b").len(), 1);

    let sent = handover.pass(42, "b", "device-b");
    assert_eq!(sent.len(), 1);
    let parts = sent[0].body["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 1, "{parts:?}");
    assert_eq!(
        (&parts[0]["window"], all_time(&sent[0].body)),
        (&json!("all"), 0)
    );

    read("x", 45);
    let sent = handover.pass(45, "b", "device-b");
    assert_eq!(sent.len(), 1);
    let files = sent[0].body["top_files"].as_array().unwrap();
    let row = files
        .iter()
        .find(|row| row["relative_path_or_name"] == "shared.rs");
    let row = row.expect("the file is listed");
    assert_eq!(
        (
            &row["events"],
            &row["session_count"],
            &row["session_count_30d"]
        ),
        (&json!(1), &json!(1), &json!(1))
    );
    assert_ne!(all_time(&sent[0].body), 0);
    handover.env.cleanup();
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
        run_pass(&env, source, 0, "device-b", &mut pass_for("b", &signed_in));
        append_records(&path, &work(source, &env.cwd(), 1, AFTER));
        record_opening_verdict(&env, source, &path, day(1), false);
        let mut pass = pass_for("b", &signed_in);
        for _ in 0..2 {
            run_pass(&env, source, 1, "device-b", &mut pass);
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

/// [behaviour] Session days wait with the folder's totals once a saved start
/// is gone, and go again when it is back.
#[test]
fn session_days_wait_while_the_start_is_lost() {
    let env = Env::uninstalled("send-check-session-days-lost");
    let source = Source::Claude;
    let signed_in = Rc::new(Cell::new("b"));
    save_start(&env, "b", Some(0));
    let path = transcript(&env, source, "session");
    write_records(&path, &work(source, &env.cwd(), 0, BEFORE));
    run_pass(&env, source, 0, "device-b", &mut pass_for("b", &signed_in));
    append_records(&path, &work(source, &env.cwd(), 1, AFTER));
    record_opening_verdict(&env, source, &path, day(1), false);
    let days = |n: i64| {
        let mut pass = pass_for("b", &signed_in);
        run_pass(&env, source, n, "device-b", &mut pass);
        pass.days_sent
    };
    let second = day(1).date().to_string();
    let only_second = |sent: Vec<String>| !sent.is_empty() && sent.iter().all(|d| *d == second);
    assert!(only_second(days(1)));
    let start = crate::backfill::backfill_state_path(&env.state);
    let saved = fs::read(&start).unwrap();
    fs::remove_file(&start).unwrap();
    assert!(days(1).is_empty());
    fs::write(&start, saved).unwrap();
    assert!(only_second(days(1)));
    env.cleanup();
}

/// With nothing usable on disk the pass goes by the answer it fetched, and
/// writes nothing: it runs in a process of its own.
#[test]
fn the_fetched_answer_decides_where_no_start_is_saved() {
    for source in [Source::Claude, Source::Codex] {
        for unreadable in [false, true] {
            let handover = Handover::new("fetched", source, None);
            let env = &handover.env;
            append_records(&handover.path, &handover.work(2, AFTER));
            let file = crate::backfill::backfill_state_path(&env.state);
            fs::remove_file(&file).unwrap();
            if unreadable {
                fs::write(&file, b"{ not json").unwrap();
            }
            let on_disk = fs::read(&file).ok();
            let told = |answer: Option<StartAnswer>| {
                let mut pass = pass_for("b", &handover.signed_in);
                run_pass_told(env, source, 2, "device-b", &mut pass, answer.as_ref());
                pass.sent
            };
            assert!(told(None).is_empty());
            assert!(told(Some(StartAnswer::Unclear)).is_empty());
            let sent = told(Some(StartAnswer::From(rfc(1))));
            assert_eq!(sent.len(), 1);
            assert!(has(&sent[0].body, 2, AFTER).0);
            assert!(!sent[0].body.to_string().contains(BEFORE));
            assert_eq!(fs::read(&file).ok(), on_disk);
            handover.env.cleanup();
        }
    }
}

/// The next account takes the history over: every day goes, as before.
fn brings_the_history(source: Source) {
    let handover = Handover::new("bring", source, None);
    let sent = handover.pass(1, "b", "device-b");
    assert_eq!(has(&sent[0].body, 0, BEFORE), (true, true));
    assert_eq!(has(&sent[0].body, 1, BEFORE), (true, true));
    handover.env.cleanup();
}

#[test]
fn claude_sends_the_days_left_out_once_the_start_is_corrected() {
    a_corrected_start_sends_the_days_left_out(Source::Claude);
}

#[test]
fn codex_sends_the_days_left_out_once_the_start_is_corrected() {
    a_corrected_start_sends_the_days_left_out(Source::Codex);
}

#[test]
fn claude_tries_a_failed_upload_again() {
    a_failed_upload_is_tried_again(Source::Claude);
}

#[test]
fn codex_tries_a_failed_upload_again() {
    a_failed_upload_is_tried_again(Source::Codex);
}

#[test]
fn claude_uploads_go_on_without_the_install_record() {
    uploads_go_on_without_the_install_record(Source::Claude);
}

#[test]
fn codex_uploads_go_on_without_the_install_record() {
    uploads_go_on_without_the_install_record(Source::Codex);
}

#[test]
fn claude_sends_nothing_old_when_the_start_is_unclear() {
    an_unclear_start_sends_nothing_old(Source::Claude);
}

#[test]
fn codex_sends_nothing_old_when_the_start_is_unclear() {
    an_unclear_start_sends_nothing_old(Source::Codex);
}

#[test]
fn claude_sends_nothing_after_a_pause() {
    pause_during_a_pass(Source::Claude);
}

#[test]
fn codex_sends_nothing_after_a_pause() {
    pause_during_a_pass(Source::Codex);
}

#[test]
fn claude_sends_nothing_after_the_account_changes() {
    change_during_a_pass(Source::Claude);
}

#[test]
fn codex_sends_nothing_after_the_account_changes() {
    change_during_a_pass(Source::Codex);
}

#[test]
fn claude_starts_from_its_own_days() {
    starts_from_its_own_days(Source::Claude);
}

#[test]
fn codex_starts_from_its_own_days() {
    starts_from_its_own_days(Source::Codex);
}

#[test]
fn claude_brings_the_history_when_asked() {
    brings_the_history(Source::Claude);
}

#[test]
fn codex_brings_the_history_when_asked() {
    brings_the_history(Source::Codex);
}

#[test]
fn claude_starts_again_when_switched_back() {
    starts_again_when_switched_back(Source::Claude);
}

#[test]
fn codex_starts_again_when_switched_back() {
    starts_again_when_switched_back(Source::Codex);
}

mod counts;
mod first_read;
mod lists_first_day;
mod names_day;
mod names_from_day;
mod reader;
mod start_lost;
