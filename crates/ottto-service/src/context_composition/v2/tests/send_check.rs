//! Which account a changed-days upload belongs to when the signed-in account
//! changes during a pass, and between two passes.
use super::*;
use std::{cell::Cell, rc::Rc};

/// Tools used before and after the change; each shows up only as a name.
const BEFORE: &str = "amber";
const AFTER: &str = "cedar";

/// One upload: the account whose credential it carries, the account signed in
/// when it goes out, and its body.
struct Sent {
    credential: &'static str,
    signed_in: &'static str,
    body: Value,
}

/// Like `ClientUploader`: one credential for the whole pass, and the
/// signed-in account read again only when it is asked for.
struct Pass<'a> {
    credential: &'static str,
    signed_in: Rc<Cell<&'static str>>,
    /// Runs once, inside the first upload.
    during_first: Option<Box<dyn FnOnce() + 'a>>,
    sent: Vec<Sent>,
    session_days: usize,
}

impl Uploader for Pass<'_> {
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
        if let Some(change) = self.during_first.take() {
            change();
        }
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

fn run_pass(env: &Env, source: Source, n: i64, destination: &str, uploader: &mut Pass) {
    let now = day(n);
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
    run_source(&mut run, source, from_ref(&env.root), Some(target), None);
}

fn pass_for(account: &'static str, signed_in: &Rc<Cell<&'static str>>) -> Pass<'static> {
    Pass {
        credential: account,
        signed_in: signed_in.clone(),
        during_first: None,
        sent: Vec::new(),
        session_days: 0,
    }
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

/// Two folders changed. The account changes while the first one's upload is
/// under way, and the second one's transcript grows after that.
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
    run_pass(
        &env,
        source,
        0,
        "device-a|machine|api",
        &mut pass_for("a", &signed_in),
    );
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
    pass.during_first = Some(Box::new(move || {
        window_upload::tests::change_account(&state);
        account.set("b");
        append_records(&second, &work(source, &other, 2, AFTER));
    }));
    run_pass(&env, source, 2, "device-a|machine|api", &mut pass);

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
    env.cleanup();
}

/// A folder counted and uploaded for one account, then the first pass of
/// another account.
fn change_between_passes(source: Source) {
    let env = Env::new(&format!("send-check-between-{}", source.label()));
    let path = transcript(&env, source, "first");
    write_records(&path, &work(source, &env.cwd(), 0, BEFORE));
    let signed_in = Rc::new(Cell::new("a"));
    let mut pass = pass_for("a", &signed_in);
    run_pass(&env, source, 0, "device-a|machine|api", &mut pass);
    assert_eq!(has(&pass.sent[0].body, 0, BEFORE), (true, true));

    window_upload::tests::change_account(&env.state);
    signed_in.set("b");
    append_records(&path, &work(source, &env.cwd(), 1, AFTER));
    let mut pass = pass_for("b", &signed_in);
    run_pass(&env, source, 1, "device-b|machine|api", &mut pass);
    assert_eq!(pass.sent.len(), 1);
    let body = &pass.sent[0].body;
    assert_eq!(has(body, 1, AFTER), (true, true));
    assert_eq!(
        has(body, 0, BEFORE),
        (false, false),
        "(totals, names) counted for the earlier account"
    );
    env.cleanup();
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
fn claude_first_send_for_an_account_has_only_its_own_days() {
    change_between_passes(Source::Claude);
}

#[test]
fn codex_first_send_for_an_account_has_only_its_own_days() {
    change_between_passes(Source::Codex);
}
