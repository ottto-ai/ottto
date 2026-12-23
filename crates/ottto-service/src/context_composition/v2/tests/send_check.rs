//! Which account a changed-days upload belongs to when the signed-in account
//! changes during a pass, and between two passes.
use super::*;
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
    session_days: usize,
}

impl Uploader for Pass {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        Ok(window_upload::FetchedHint::from(
            serde_json::from_value::<window_upload::Hint>(json!({
                "destination":self.signed_in.get(),
                "at":OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
                "labels_on_since":1, "folders":false
            }))
            .unwrap(),
        ))
    }
    fn binding_current(&self, _destination: &str) -> bool {
        self.signed_in.get() == self.credential
    }
    fn post_windows(&mut self, _body: &[u8]) -> anyhow::Result<window_upload::Reply> {
        self.session_days += 1;
        anyhow::bail!("not answered")
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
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

/// One pass on day `n`, with the saved start date read as a real pass reads it.
fn run_pass(env: &Env, source: Source, n: i64, destination: &str, uploader: &mut Pass) {
    let now = day(n);
    let saved = crate::backfill::load_backfill_state(&env.state);
    let mut run = Run {
        start: harvest::Start::saved(&saved, now, destination),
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
        resolver: &mut FolderResolver::default(),
        repair_left: 0,
        repair_budget: REPAIR_BYTES_PER_DAY,
        large_turn: None,
        large_set_aside: None,
    };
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
    };
    let snapshots = match source {
        Source::Claude => crate::snapshots::SnapshotSource::ClaudeCode,
        Source::Codex => crate::snapshots::SnapshotSource::Codex,
    };
    let cutoff = harvest::history_cutoff(&saved, "synthetic", snapshots);
    run_source(&mut run, source, from_ref(&env.root), Some(target), cutoff);
}

fn pass_for(account: &'static str, signed_in: &Rc<Cell<&'static str>>) -> Pass {
    Pass {
        credential: account,
        signed_in: signed_in.clone(),
        sent: Vec::new(),
        session_days: 0,
    }
}

/// The answer to the account question, as signing in saves it: a start on day
/// `n` ("start fresh"), or none ("bring its past usage here").
fn save_start(env: &Env, n: Option<i64>) {
    let state = crate::backfill::BackfillState {
        backfill_cutoff_at: n.map(rfc),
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
    assert_eq!(pass.session_days, 0, "session days check the account again");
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
    save_start(&env, Some(2));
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

/// A folder one account counted and uploaded before another one signs in.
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
        save_start(&self.env, start);
        self.signed_in.set(account);
    }

    fn work(&self, n: i64, word: &str) -> Vec<Value> {
        work(self.source, &self.env.cwd(), n, word)
    }

    fn pass(&self, n: i64, account: &'static str, device: &str) -> Vec<Sent> {
        let mut pass = pass_for(account, &self.signed_in);
        run_pass(&self.env, self.source, n, device, &mut pass);
        pass.sent
    }
}

/// The first account keeps its days: nothing of them, in any row, goes to the
/// next one, which then counts on from its own first whole day.
fn starts_from_its_own_days(source: Source) {
    let handover = Handover::new("fresh", source, Some(1));
    assert!(handover.pass(1, "b", "device-b").is_empty());
    assert!(handover.pass(2, "b", "device-b").is_empty());

    append_records(&handover.path, &handover.work(2, AFTER));
    let sent = handover.pass(2, "b", "device-b");
    assert_eq!(sent.len(), 1);
    let body = &sent[0].body;
    assert_eq!(has(body, 2, AFTER), (true, true));
    assert_eq!(has(body, 0, BEFORE), (false, false));
    assert_eq!(has(body, 1, BEFORE), (false, false));

    // The all-time rows hold the new day alone, as in a folder of its own.
    let own = Env::new(&format!("send-check-own-{}", source.label()));
    write_records(
        &transcript(&own, source, "first"),
        &work(source, &handover.env.cwd(), 2, AFTER),
    );
    let mut pass = pass_for("b", &handover.signed_in);
    run_pass(&own, source, 2, "device-b", &mut pass);
    let tokens = |body: &Value| -> u64 {
        let rows = body["parts"].as_array().unwrap().iter();
        rows.filter(|row| row["window"] == "all")
            .map(|row| row["tokens_entered_est"].as_u64().unwrap())
            .sum()
    };
    assert_ne!(tokens(body), 0);
    assert_eq!(tokens(body), tokens(&pass.sent[0].body));
    // What the server may drop still depends on age only.
    assert_eq!(
        body["retention_floor"],
        pass.sent[0].body["retention_floor"]
    );

    // The same account on a new registration keeps its totals.
    append_records(&handover.path, &handover.work(3, AFTER));
    let sent = handover.pass(3, "b", "device-b2");
    assert_eq!(has(&sent[0].body, 2, AFTER), (true, true));
    assert_eq!(has(&sent[0].body, 3, AFTER), (true, true));
    assert!(tokens(&sent[0].body) > tokens(body));

    // A file rewritten later never takes back a share it no longer has.
    let days = handover.env.scope(source).agg.days;
    write_records(&handover.path, &handover.work(3, AFTER));
    handover.pass(3, "b", "device-b2");
    let after = handover.env.scope(source).agg.days;
    for (key, bucket) in &days {
        assert_eq!(after[key].tokens, bucket.tokens, "{key:?}");
    }
    for env in [handover.env, own] {
        env.cleanup();
    }
}

/// The first account signs in again: neither the other account's days nor a
/// second copy of its own earlier ones go to it.
fn starts_again_when_switched_back(source: Source) {
    let handover = Handover::new("back", source, Some(1));
    let (env, idle) = (&handover.env, handover.env.workspace.with_file_name("idle"));
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(handover.pass(2, "b", "device-b").len(), 1);

    fs::create_dir_all(&idle).unwrap();
    let idle = idle.to_string_lossy().into_owned();
    let quiet = transcript(env, source, "quiet");
    write_records(&quiet, &work(source, &idle, 2, AFTER));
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
    append_records(&quiet, &work(source, &idle, 5, AGAIN));
    let sent = handover.pass(5, "a", "device-a2");
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 5, AGAIN), (true, true));
    assert_eq!(has(&sent[0].body, 2, AFTER), (false, false));
    handover.env.cleanup();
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
fn a_start_date_is_the_first_whole_day_and_an_unclear_one_is_now() {
    let now = day(5);
    let days = |saved: Option<&str>| {
        let state = crate::backfill::BackfillState {
            backfill_cutoff_at: saved.map(str::to_owned),
            ..Default::default()
        };
        harvest::Start::saved(&state, now, "d").map(|start| (start.day, start.known))
    };
    let first = |n: i64| day_of(day(n).date());
    assert_eq!(days(None), None);
    assert_eq!(days(Some(&rfc(1))), Some((first(2), true)));
    assert_eq!(days(Some("soon")), Some((first(6), false)));
    let lost = crate::backfill::BackfillState {
        prior_history_unverified: true,
        ..Default::default()
    };
    let start = harvest::Start::saved(&lost, now, "d").unwrap();
    assert_eq!((start.day, start.known), (first(6), false));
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
