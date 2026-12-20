//! Exercise lazy rollover, publication and retry through the full source pass.
use super::*;
use std::collections::VecDeque;
use window_upload::Reply;

mod ordering;
mod recovery;

const SOURCE: Source = Source::Claude;
const KEY: &str = "session.jsonl";

#[derive(Default)]
struct Receiver {
    roll: bool,
    labels_off: bool,
    other_account: bool,
    send_roll: Option<bool>,
    hints: usize,
    posts: Vec<Vec<Value>>,
    replies: VecDeque<Option<Vec<String>>>,
    served: BTreeMap<(String, u64, String), Value>,
}

impl Receiver {
    fn requests(&self) -> u64 {
        self.served
            .values()
            .map(|u| u["requests"].as_u64().unwrap())
            .sum()
    }

    fn unit(&self, i: usize) -> &Value {
        assert_eq!(self.posts[i].len(), 1);
        &self.posts[i][0]
    }
}

impl Uploader for Receiver {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        self.hints += 1;
        let roll = if self.hints.is_multiple_of(2) {
            self.send_roll.unwrap_or(self.roll)
        } else {
            self.roll
        };
        let h: window_upload::Hint = serde_json::from_value(json!({
            "destination": if self.other_account {"b"} else {"a"}, "at":OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
            "labels_on_since":(!self.labels_off).then_some(0), "folders":false
        }))?;
        Ok(window_upload::FetchedHint::from(h).with_roll_ok(roll))
    }
    fn upload(&mut self, _: &Value) -> anyhow::Result<UploadReceipt> {
        Ok(UploadReceipt::default())
    }
    fn post_windows(&mut self, bytes: &[u8]) -> anyhow::Result<Reply> {
        let body: Value = serde_json::from_slice(bytes)?;
        let units = body["units"].as_array().unwrap().clone();
        let mut results = Vec::new();
        let reply = self.replies.pop_front();
        for (i, u) in units.iter().enumerate() {
            if let Some(Some(words)) = &reply
                && words.get(i).is_some_and(|w| w == "invalid" || w == "stale")
            {
                continue;
            }
            assert_eq!(u["pieces"], 1);
            let file = u["file_key"].as_str().unwrap().to_owned();
            let generation = u["generation"].as_u64().unwrap();
            if u["start_offset"] == 0 {
                self.served
                    .retain(|(f, g, _), _| f != &file || *g >= generation);
            }
            let key = (file, generation, u["day"].as_str().unwrap().to_owned());
            let word = match self.served.insert(key, u.clone()) {
                None => "stored",
                Some(mut old) => {
                    assert!(old["revision"].as_u64().unwrap() < u["revision"].as_u64().unwrap());
                    old["revision"] = u["revision"].clone();
                    if &old == u {
                        "duplicate"
                    } else {
                        "replaced"
                    }
                }
            };
            results.push(word.to_owned());
        }
        self.posts.push(units);
        match reply {
            None => Ok(Reply::Answers(results)),
            Some(Some(words)) => Ok(Reply::Answers(words)),
            Some(None) => anyhow::bail!("reply lost"),
        }
    }
}

fn setup(name: &str) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    setup_scope(name, true)
}

fn setup_scope(name: &str, published: bool) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    let env = Env::new(name);
    let mut receiver = Receiver {
        roll: true,
        ..Default::default()
    };
    let now = base_now();
    if published {
        let prior = env.root.join("p/prior.jsonl");
        write_records(
            &prior,
            &as_session(turn(&env.cwd(), now.date(), 8), "prior"),
        );
        assert_eq!(env.run(SOURCE, now, None).scopes_committed, 1);
    }
    env.run(SOURCE, now, Some(&mut receiver));
    // Make first-confirmation time independent of filesystem birth-time granularity.
    let file = install_path(&env.state, SOURCE.label());
    let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    install["gate"]["since_nanos"] = json!(1);
    checkpoint::write_json(&file, &install).unwrap();
    let path = env.root.join("p").join(KEY);
    write_records(&path, &turn(&env.cwd(), now.date(), 1));
    (env, receiver, now, path)
}

fn ack_file(env: &Env) -> PathBuf {
    upload::ack_path(&env.state, SOURCE, &sha256_hex(&[env.cwd().as_str()]))
}

fn record(env: &Env, key: &str) -> Value {
    json!(env.scope(SOURCE).files[key].parse.counts[0])
}

fn turn(cwd: &str, day: Date, n: u32) -> Vec<Value> {
    let mut events = claude_turn(cwd, day, n);
    events[1]["message"]["usage"] = json!({"input_tokens":100+n});
    events
}
fn grow(env: &Env, path: &Path, now: OffsetDateTime, n: u32) {
    append_records(path, &turn(&env.cwd(), now.date(), n));
}

#[test]
fn crash_before_publication_never_sends_an_orphan_successor() {
    let (env, mut receiver, now, path) = setup("orphan");
    for n in 1..=2 {
        if n == 2 {
            grow(&env, &path, now, n);
        }
        harvest::tests::set_fail_scope_commit(true);
        let failed = env.run(SOURCE, now, Some(&mut receiver));
        harvest::tests::set_fail_scope_commit(false);
        assert_eq!(failed.scopes_failed, 1);
        assert_eq!(receiver.requests(), u64::from(n - 1));
        env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(receiver.requests(), u64::from(n));
    }
    assert_eq!(
        receiver.unit(1)["continues"],
        receiver.unit(0)["generation"]
    );
    env.cleanup();
}

fn crash_after_manifest() -> (Env, Receiver, OffsetDateTime, PathBuf, u64) {
    let (env, mut receiver, now, path) = setup("ahead");
    harvest::tests::set_crash_after(Some(1));
    env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_crash_after(None);
    assert!(receiver.posts.is_empty());
    let g = record(&env, KEY)["generation"].as_u64().unwrap();
    (env, receiver, now, path, g)
}

#[test]
fn published_manifest_recovers_unsent_debt_before_revision_reservation() {
    let (env, mut receiver, now, _, g) = crash_after_manifest();
    let path = scope::scope_path(&env.state, SOURCE, &env.scope(SOURCE).scope_id);
    let marker = path.with_extension("committed");
    let before = checkpoint::read_json::<u64>(&marker).unwrap().unwrap();
    let replay = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(replay.files_read, 0);
    assert_eq!(receiver.unit(0)["generation"], g);
    assert!(receiver.unit(0)["revision"].as_u64().unwrap() > before);
    assert_eq!(receiver.requests(), 1);
    env.cleanup();
}

#[test]
fn manifest_ahead_restores_generation_floor_before_clock_back_growth() {
    let (env, mut receiver, now, path, g) = crash_after_manifest();
    let earlier = now - time::Duration::hours(1);
    let replay = env.run(SOURCE, earlier, Some(&mut receiver));
    assert_eq!(replay.files_read, 0);
    assert_eq!(receiver.unit(0)["generation"], g);
    assert!(read_index(&env.state, SOURCE).last_window_ms >= g >> 21);
    grow(&env, &path, now, 2);
    env.run(SOURCE, earlier, Some(&mut receiver));
    assert!(receiver.unit(1)["generation"].as_u64().unwrap() > g);
    assert_eq!(receiver.unit(1)["continues"], g);
    assert_eq!(receiver.requests(), 2);
    env.cleanup();
}

#[test]
fn answered_day_rolls_before_growth_and_empty_successor_survives_recovery() {
    let (env, mut receiver, now, path) = setup("empty");
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(
        record(&env, KEY)["generation"],
        receiver.unit(0)["generation"]
    );
    let index = read_index(&env.state, SOURCE);
    for _ in 0..2 {
        append_records(&path, &[json!({"type":"ignored"})]);
        env.run(SOURCE, now, Some(&mut receiver));
        let empty = record(&env, KEY);
        assert_eq!(empty["continues"], receiver.unit(0)["generation"]);
        assert!(empty["units"].as_object().unwrap().is_empty());
        assert_eq!(receiver.posts.len(), 1);
    }
    let h = record(&env, KEY)["generation"].as_u64().unwrap();
    checkpoint::write_json(&harvest::index_path(&env.state, SOURCE), &index).unwrap();
    env.run(SOURCE, now, Some(&mut receiver));
    assert!(read_index(&env.state, SOURCE).last_window_ms >= h >> 21);
    grow(&env, &path, now, 2);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.unit(1)["generation"], h);
    assert_eq!(receiver.unit(1)["requests"], 1);
    env.cleanup();
}

#[test]
fn lost_reply_retries_published_generation_at_higher_revision() {
    retry_lost_reply(time::Duration::ZERO);
}

#[test]
fn clock_step_back_after_post_keeps_published_generation() {
    retry_lost_reply(time::Duration::hours(1));
}

fn retry_lost_reply(step_back: time::Duration) {
    for append in [false, true] {
        let (env, mut receiver, now, path) = setup_scope("lost", false);
        receiver.replies.push_back(None);
        env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(receiver.requests(), 1);
        if append {
            grow(&env, &path, now, 2);
        }
        env.run(SOURCE, now - step_back, Some(&mut receiver));
        assert_eq!(
            receiver.unit(1)["generation"],
            receiver.unit(0)["generation"]
        );
        assert!(receiver.unit(1)["revision"].as_u64() > receiver.unit(0)["revision"].as_u64());
        assert_eq!(receiver.requests(), 1 + u64::from(append));
        env.cleanup();
    }
}

#[test]
fn fresh_pass_roll_and_live_send_link_are_independent() {
    for roll in [false, true] {
        let (env, mut receiver, now, path) = setup("flip");
        env.run(SOURCE, now, Some(&mut receiver));
        receiver.roll = roll;
        receiver.send_roll = Some(!roll);
        grow(&env, &path, now, 2);
        env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(
            receiver.unit(1)["generation"] != receiver.unit(0)["generation"],
            roll
        );
        assert!(receiver.unit(1).get("continues").is_none());
        assert_eq!(receiver.unit(1)["start_offset"].as_u64().unwrap() > 0, roll);
        assert_eq!(receiver.requests(), 2);
        if roll {
            assert_eq!(
                record(&env, KEY)["continues"],
                receiver.unit(0)["generation"]
            );
        }
        env.cleanup();
    }
}

#[test]
fn unmeasured_reply_stays_in_its_day_through_same_shard_cold_close() {
    let (env, mut receiver, now, path) = setup("pending");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    File::open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(now.unix_timestamp() as u64))
        .unwrap();
    env.run(SOURCE, now, Some(&mut receiver));
    let g = receiver.unit(0)["generation"].clone();
    assert_eq!(receiver.unit(0)["unmeasured_requests"], 0);
    let later = now + time::Duration::days(3);
    let other = (0..10000)
        .map(|n| format!("neighbour-{n}.jsonl"))
        .find(|name| scope::shard_id(name) == scope::shard_id(KEY))
        .unwrap();
    write_records(
        &env.root.join("p").join(other),
        &as_session(turn(&env.cwd(), later.date(), 4), "other"),
    );
    env.run(SOURCE, later, Some(&mut receiver));
    assert!(env.scope(SOURCE).files[KEY].cold.is_some());
    let closed = receiver.posts[1]
        .iter()
        .find(|u| u["generation"] == g)
        .unwrap();
    assert_eq!(closed["requests"], 1);
    assert_eq!(closed["unmeasured_requests"], 1);
    assert_eq!(closed["day"], receiver.unit(0)["day"]);
    env.cleanup();
}

#[test]
fn rolled_generation_sends_unchanged_list_only_for_a_new_window_load() {
    for compact in [false, true] {
        let (env, mut receiver, now, path) = setup("tool-list");
        let shape = json!({"type":"api-request-shape","shape":{"tools":[{"name":"Read"}]}});
        let mut records = vec![shape.clone()];
        records.extend(turn(&env.cwd(), now.date(), 1));
        write_records(&path, &records);
        env.run(SOURCE, now, Some(&mut receiver));
        let first = receiver.unit(0).clone();
        assert_eq!(first["tools"][0][2], 1);
        assert!(first.get("continues").is_none());
        let mut more = Vec::new();
        if compact {
            more.push(json!({"type":"system","subtype":"compact_boundary","uuid":"owned"}));
        }
        more.push(shape);
        more.extend(turn(&env.cwd(), now.date(), 2));
        append_records(&path, &more);
        env.run(SOURCE, now, Some(&mut receiver));
        let second = receiver.unit(1);
        assert_eq!(second["continues"], first["generation"]);
        assert!(second["start_offset"].as_u64().unwrap() > 0);
        assert_eq!(second["windows_started"], u64::from(compact));
        if compact {
            assert_eq!(second["tools"], first["tools"]);
        } else {
            assert!(second.get("tools").is_none());
        }
        assert_eq!(receiver.requests(), 2);
        env.cleanup();
    }
}

#[test]
fn stale_sibling_survives_an_idle_sweep_and_prior_day_cleanup() {
    let (env, mut receiver, now, path) = setup("stale-sibling");
    // Establish the file's first sight on day one without settling it.
    receiver.replies.push_back(None);
    env.run(SOURCE, now, Some(&mut receiver));
    let next = now + time::Duration::days(1);
    append_records(&path, &turn(&env.cwd(), next.date(), 2));
    receiver
        .replies
        .push_back(Some(vec!["stale".into(), "invalid".into()]));
    let first = env.run(SOURCE, next, Some(&mut receiver));
    assert_eq!(receiver.posts[1].len(), 2);
    assert_eq!(receiver.posts[1][0]["day"], receiver.unit(0)["day"]);
    assert!(first
        .session_days(SOURCE)
        .contains(" stale_before_roll=0 stale_recount=1 "));
    env.run(SOURCE, next, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 2);
    let file = ack_file(&env);
    let mut ack = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    for receipt in ack["windows"].as_object_mut().unwrap().values_mut() {
        if receipt["invalid_build"].is_string() {
            receipt["invalid_build"] = json!("prior-build");
        }
    }
    checkpoint::write_json(&file, &ack).unwrap();
    append_records(&path, &turn(&env.cwd(), next.date(), 3));
    env.run(SOURCE, next, Some(&mut receiver));
    grow(&env, &path, next, 4);
    let settled = env.run(SOURCE, next, Some(&mut receiver));
    assert_eq!(receiver.unit(2)["day"], receiver.posts[1][1]["day"]);
    assert_eq!(
        record(&env, KEY)["continues"],
        receiver.unit(2)["generation"]
    );
    assert!(settled
        .session_days(SOURCE)
        .contains(" stale_before_roll=1 stale_recount=0 "));
    env.cleanup();
}

#[test]
fn lower_zero_offset_recount_counts_stale_at_answer_and_on_published_roll() {
    let (env, mut receiver, now, path) = setup_scope("stale", false);
    let before = read_index(&env.state, SOURCE);
    env.run(
        SOURCE,
        now + time::Duration::milliseconds(1),
        Some(&mut receiver),
    );
    for file in scope::scope_files(&manifest_of(&env, &env.cwd())) {
        fs::remove_file(file).unwrap();
    }
    checkpoint::write_json(&harvest::index_path(&env.state, SOURCE), &before).unwrap();
    receiver.replies.push_back(Some(vec!["stale".into()]));
    let pass = env.run(SOURCE, now, Some(&mut receiver));
    assert!(pass
        .session_days(SOURCE)
        .contains(" stale_before_roll=0 stale_recount=1 "));
    assert_eq!(receiver.unit(1)["start_offset"], 0);
    assert!(receiver.unit(1)["generation"].as_u64() < receiver.unit(0)["generation"].as_u64());
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 2);
    grow(&env, &path, now, 2);
    harvest::tests::set_fail_scope_commit(true);
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_fail_scope_commit(false);
    assert!(failed
        .session_days(SOURCE)
        .contains(" stale_before_roll=0 "));
    receiver.replies.push_back(Some(vec!["stale".into()]));
    let grown = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(grown.scopes_quarantined, 0);
    assert_eq!(grown.files_read, 1);
    assert_eq!(
        receiver.unit(2)["continues"],
        receiver.unit(1)["generation"]
    );
    assert!(grown
        .session_days(SOURCE)
        .contains(" stale_before_roll=1 stale_recount=0 "));
    env.cleanup();
}

#[test]
fn missing_committed_shard_is_forward_only_and_new_opening_replaces_lower_generations() {
    let (env, mut receiver, now, path) = setup("missing-counts");
    receiver.replies.push_back(None);
    env.run(SOURCE, now, Some(&mut receiver));
    damage_shard(&manifest_of(&env, &env.cwd()), KEY, "missing");
    append_records(&path, &turn(&env.cwd(), now.date(), 2));
    let stats = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(stats.scopes_quarantined, 1);
    assert_eq!(receiver.requests(), 1);
    // A reset pins existing files at their ends. Only a genuinely new
    // opening under the same key can replace earlier sums from byte zero.
    fs::remove_file(&path).unwrap();
    let later = now + time::Duration::days(1);
    env.run(SOURCE, later, Some(&mut receiver));
    let mut index = read_index(&env.state, SOURCE);
    index.files.remove(KEY);
    checkpoint::write_json(&harvest::index_path(&env.state, SOURCE), &index).unwrap();
    write_records(&path, &turn(&env.cwd(), later.date(), 3));
    env.run(SOURCE, later, Some(&mut receiver));
    assert_eq!(receiver.unit(1)["start_offset"], 0);
    assert!(
        receiver.unit(1)["generation"].as_u64().unwrap()
            > receiver.unit(0)["generation"].as_u64().unwrap()
    );
    assert_eq!(receiver.requests(), 1);
    env.cleanup();
}

fn ack(env: &Env) -> upload::UploadAck {
    checkpoint::read_json(&ack_file(env))
        .unwrap()
        .unwrap_or_default()
}

#[test]
fn failed_answer_save_does_not_roll_and_resends_above_the_marker() {
    let (env, mut receiver, now, _) = setup("lost-answer");
    window_upload::tests::roll::FAIL_ACK.set(true);
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(failed.windows["scope_failed"], 1);
    assert_eq!(receiver.requests(), 1);
    assert!(ack(&env).windows.is_empty());
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.windows["duplicate"], 1);
    assert_eq!(
        receiver.unit(1)["generation"],
        receiver.unit(0)["generation"]
    );
    assert_eq!(receiver.requests(), 1);
    env.cleanup();
}

#[test]
fn retired_receipts_survive_failed_publication_then_prune_on_idle_retry() {
    for crash in [false, true] {
        let (env, mut receiver, now, path) = setup("retired");
        env.run(SOURCE, now, Some(&mut receiver));
        append_records(&path, &[json!({"type":"ignored"})]);
        harvest::tests::set_fail_scope_commit(true);
        env.run(SOURCE, now, Some(&mut receiver));
        harvest::tests::set_fail_scope_commit(false);
        assert_eq!(ack(&env).windows.len(), 1);
        if crash {
            harvest::tests::set_crash_after(Some(1));
        } else {
            window_upload::tests::roll::FAIL_ACK.set(true);
        }
        env.run(SOURCE, now, Some(&mut receiver));
        harvest::tests::set_crash_after(None);
        assert_eq!(
            record(&env, KEY)["continues"],
            receiver.unit(0)["generation"]
        );
        assert_eq!(ack(&env).windows.len(), 1);
        let retry = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(retry.files_read, 0);
        assert_eq!(receiver.posts.len(), 1);
        assert!(ack(&env).windows.is_empty());
        assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
        env.cleanup();
    }
}

#[test]
fn account_switch_before_admission_fences_published_requests() {
    switch_account(false);
}

#[test]
fn account_switch_after_post_fences_answer_and_preserves_published_requests() {
    switch_account(true);
}

fn switch_account(after: bool) {
    let (env, mut receiver, now, path) = setup("switch");
    receiver.replies.push_back(None);
    env.run(SOURCE, now, Some(&mut receiver));
    grow(&env, &path, now, 2);
    window_upload::tests::roll::SWITCH.set(Some(after));
    let pass = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(pass.windows["fenced"], 1);
    assert_eq!(receiver.posts.len(), 1 + usize::from(after));
    assert_eq!(receiver.requests(), 1 + u64::from(after));
    assert_eq!(
        record(&env, KEY)["through"],
        fs::metadata(&path).unwrap().len()
    );
    let back = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(back.files_read, 0);
    assert_eq!(receiver.requests(), 2);
    let retry = receiver.unit(1 + usize::from(after));
    assert_eq!(retry["generation"], receiver.unit(0)["generation"]);
    assert_eq!(retry["requests"], 2);
    assert!(retry.get("continues").is_none());
    env.cleanup();
}

#[test]
fn changed_shard_joins_held_debt_and_settles_independently() {
    let (env, mut receiver, now, _) = setup("union");
    receiver.replies.push_back(Some(vec!["invalid".into()]));
    env.run(SOURCE, now, Some(&mut receiver));
    let other = (0..100)
        .map(|i| format!("other-{i}.jsonl"))
        .find(|k| scope::shard_id(k) != scope::shard_id(KEY))
        .unwrap();
    write_records(
        &env.root.join("p").join(&other),
        &as_session(turn(&env.cwd(), now.date(), 2), "other"),
    );
    window_upload::tests::roll::FAIL_ACK.set(true);
    env.run(SOURCE, now, Some(&mut receiver));
    let index = read_index(&env.state, SOURCE);
    let id = env.scope(SOURCE).scope_id;
    assert_eq!(index.owed_shards[&id].len(), 2);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.requests(), 1);
    let index = read_index(&env.state, SOURCE);
    assert_eq!(
        index.owed_shards[&id],
        std::collections::BTreeSet::from([scope::shard_id(KEY)])
    );
    assert_eq!(receiver.posts.len(), 3);
    env.cleanup();
}

#[test]
fn malformed_reply_never_rolls_before_an_exact_complete_answer() {
    for words in [
        vec![],
        vec!["unknown".into()],
        vec!["stored".into(), "duplicate".into()],
    ] {
        let (env, mut receiver, now, path) = setup("malformed");
        receiver.replies.push_back(Some(words));
        env.run(SOURCE, now, Some(&mut receiver));
        grow(&env, &path, now, 2);
        env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(
            receiver.unit(1)["generation"],
            receiver.unit(0)["generation"]
        );
        assert_eq!(receiver.requests(), 2);
        grow(&env, &path, now, 3);
        env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(
            receiver.unit(2)["continues"],
            receiver.unit(1)["generation"]
        );
        assert_eq!(receiver.requests(), 3);
        env.cleanup();
    }
}

#[test]
fn deferred_reply_and_next_day_credit_stay_in_the_same_generation() {
    let (env, mut receiver, now, path) = setup("pending-day");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(SOURCE, now, Some(&mut receiver));
    append_records(&path, &[json!({"type":"ignored"})]);
    env.run(SOURCE, now, Some(&mut receiver));
    let next = now + time::Duration::days(1);
    grow(&env, &path, next, 2);
    env.run(SOURCE, next, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 2);
    assert_eq!(receiver.posts[1].len(), 2);
    let first = &receiver.posts[1][0];
    assert_eq!(first["generation"], receiver.unit(0)["generation"]);
    assert_eq!(first["day"], receiver.unit(0)["day"]);
    assert_eq!(first["requests"], 1);
    assert_eq!(first["unmeasured_requests"], 1);
    assert_eq!(receiver.requests(), 2);
    env.cleanup();
}

#[test]
fn upload_cpu_includes_the_final_receipt_once() {
    let (env, mut receiver, now, _) = setup("send-clock");
    window_upload::tests::roll::UPLOAD_CLOCK.set(Some(0));
    let stats = env.run(SOURCE, now, Some(&mut receiver));
    window_upload::tests::roll::UPLOAD_CLOCK.set(None);
    assert!(stats.session_days(SOURCE).contains(" upload_cpu_ms=7 "));
    assert_eq!(receiver.posts.len(), 1);
    env.cleanup();
}
