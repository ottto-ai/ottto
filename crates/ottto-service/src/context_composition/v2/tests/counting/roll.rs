//! Exercise the source pass, including the manifest and both acknowledgement writes.
use super::*;
use std::collections::VecDeque;
use window_upload::Reply;

const SOURCE: Source = Source::Claude;
const KEY: &str = "session.jsonl";

#[derive(Default)]
struct Receiver {
    roll: bool,
    switch_on_post: Option<usize>,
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
        let h: window_upload::Hint = serde_json::from_value(json!({
            "destination":"a", "at":OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
            "labels_on_since":0, "folders":false
        }))?;
        Ok(window_upload::FetchedHint::from(h).with_roll_ok(self.roll))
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
        if self.switch_on_post == Some(self.posts.len()) {
            window_upload::tests::roll::interrupt_after_post(true);
        }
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
            &as_session(claude_turn(&env.cwd(), now.date(), 8), "prior"),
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
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    (env, receiver, now, path)
}

fn ack_file(env: &Env) -> PathBuf {
    upload::ack_path(&env.state, SOURCE, &sha256_hex(&[env.cwd().as_str()]))
}

fn record(env: &Env, key: &str) -> Value {
    json!(env.scope(SOURCE).files[key].parse.counts[0])
}

#[test]
fn crash_before_write_reuses_new_and_existing_identity_even_after_clock_step() {
    for existing in [false, true] {
        for step_back in [false, true] {
            let (env, mut receiver, now, path) = setup("crash-before-shard");
            if existing {
                receiver.roll = false;
                env.run(SOURCE, now, Some(&mut receiver));
                receiver.roll = true;
                append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
            }
            let manifest = manifest_of(&env, &env.cwd());
            let before = state_files(&manifest);
            let n = receiver.posts.len();
            harvest::tests::set_fail_scope_commit(true);
            let failed = env.run(SOURCE, now, Some(&mut receiver));
            harvest::tests::set_fail_scope_commit(false);
            assert_eq!((failed.scopes_failed, failed.scopes_committed), (1, 0));
            for (file, bytes) in state_files(&manifest) {
                if file.ends_with(".zst") {
                    assert_eq!(before.get(&file), Some(&bytes));
                }
            }
            let ack = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
                .unwrap()
                .unwrap();
            let first = receiver.unit(n);
            assert_eq!(ack.ids.len(), 1);
            assert_eq!(
                json!(ack.ids[0]),
                json!([
                    first["file_key"],
                    first["generation"],
                    0,
                    first["revision"],
                    fs::metadata(&path).unwrap().len()
                ])
            );
            assert!(!json!(ack).to_string().contains("frozen"));
            let retry_time = if step_back {
                now - time::Duration::hours(1)
            } else {
                now
            };
            let retry = env.run(SOURCE, retry_time, Some(&mut receiver));
            assert_eq!(retry.scopes_quarantined, 0);
            assert_eq!(retry.windows["duplicate"], 1);
            let resent = receiver.unit(n + 1);
            assert_eq!(resent["generation"], receiver.unit(n)["generation"]);
            assert!(
                resent["revision"].as_u64().unwrap()
                    > receiver.unit(n)["revision"].as_u64().unwrap()
            );
            assert!(record(&env, KEY)["units"].as_object().unwrap().is_empty());
            assert_eq!(receiver.requests(), 1 + u64::from(existing));
            let ack = checkpoint::read_json::<Value>(&ack_file(&env))
                .unwrap()
                .unwrap();
            assert!(ack.get("ids").is_none());
            append_records(&path, &claude_turn(&env.cwd(), now.date(), 3));
            env.run(SOURCE, now, Some(&mut receiver));
            let next = receiver.unit(n + 2);
            assert_eq!(next["continues"], receiver.unit(n)["generation"]);
            assert_ne!(next["generation"], next["continues"]);
            assert!(
                next["revision"].as_u64().unwrap()
                    > receiver.unit(n + 1)["revision"].as_u64().unwrap()
            );
            assert_eq!(receiver.requests(), 2 + u64::from(existing));
            env.cleanup();
        }
    }
}

#[test]
fn lost_answer_then_missing_receipt_retries_only_unanswered_shard() {
    for delete in [false, true] {
        let (env, mut receiver, now, _) = setup("lost-answer");
        receiver.replies.push_back(None);
        let pass = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(pass.scopes_committed, 1);
        assert!(!pass.windows.contains_key("scopes_loaded"));
        assert_eq!(receiver.posts.len(), 1);
        let pending = record(&env, KEY);
        assert_eq!(pending["generation"], receiver.unit(0)["generation"]);
        assert_eq!(pending["units"].as_object().unwrap().len(), 1);
        let ack = checkpoint::read_json::<Value>(&ack_file(&env))
            .unwrap()
            .unwrap();
        assert!(ack.get("ids").is_none());
        if delete {
            fs::remove_file(ack_file(&env)).unwrap();
        }
        let retry = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(retry.files_read, 0);
        assert_eq!(retry.windows["scopes_loaded"], 1);
        assert_eq!(retry.windows["duplicate"], 1);
        assert_eq!(receiver.requests(), 1);
        assert_eq!(record(&env, KEY)["continues"], pending["generation"]);
        assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
        env.cleanup();
    }
}

#[test]
fn missing_committed_shard_is_forward_only_and_new_opening_replaces_lower_generations() {
    let (env, mut receiver, now, path) = setup("missing-counts");
    receiver.replies.push_back(None);
    env.run(SOURCE, now, Some(&mut receiver));
    damage_shard(&manifest_of(&env, &env.cwd()), KEY, "missing");
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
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
    write_records(&path, &claude_turn(&env.cwd(), later.date(), 3));
    env.run(SOURCE, later, Some(&mut receiver));
    assert_eq!(receiver.unit(1)["start_offset"], 0);
    assert!(
        receiver.unit(1)["generation"].as_u64().unwrap()
            > receiver.unit(0)["generation"].as_u64().unwrap()
    );
    assert_eq!(receiver.requests(), 1);
    env.cleanup();
}

#[test]
fn stale_answer_to_a_zero_offset_recount_is_final_with_or_without_roll() {
    for roll in [false, true] {
        let (env, mut receiver, now, path) = setup_scope("stale-recount", false);
        let before = read_index(&env.state, SOURCE);
        env.run(
            SOURCE,
            now + time::Duration::milliseconds(1),
            Some(&mut receiver),
        );
        let higher = receiver.unit(0).clone();

        // Restore the pre-opening index and lose the entire local scope, including
        // its shard and ack. A dangling manifest would instead require quarantine.
        for file in scope::scope_files(&manifest_of(&env, &env.cwd())) {
            fs::remove_file(file).unwrap();
        }
        checkpoint::write_json(&harvest::index_path(&env.state, SOURCE), &before).unwrap();
        receiver.roll = roll;
        receiver.replies.push_back(Some(vec!["stale".into()]));
        let recount = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!((recount.files_read, recount.scopes_quarantined), (1, 0));
        assert_eq!(recount.windows["stale"], 1);
        assert!(recount.session_days(SOURCE).contains(" stale_recount=1 "));
        let unit = receiver.unit(1);
        assert_eq!(unit["file_key"], higher["file_key"]);
        assert_eq!(unit["start_offset"], 0);
        assert!(unit["generation"].as_u64().unwrap() < higher["generation"].as_u64().unwrap());
        assert_eq!(receiver.requests(), 1);
        assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
        let saved = record(&env, KEY);
        assert_eq!(saved["generation"] != unit["generation"], roll);
        assert_eq!(saved["units"].as_object().unwrap().is_empty(), roll);
        if roll {
            assert_eq!(saved["continues"], unit["generation"]);
            assert_eq!(saved["start"], saved["through"]);
            assert!(recount
                .session_days(SOURCE)
                .contains(" stale_before_roll=1 "));
        } else {
            assert_eq!(saved["start"], 0);
            let ack = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
                .unwrap()
                .unwrap();
            assert_eq!(ack.windows.len(), 1);
            let receipt = json!(ack.windows.values().next().unwrap());
            assert_eq!(receipt["answered"], true);
            assert_eq!(receipt["stale"], true);
            assert!(recount
                .session_days(SOURCE)
                .contains(" stale_before_roll=0 "));
        }

        let idle = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!((idle.files_read, idle.scopes_quarantined), (0, 0));
        assert_eq!(receiver.posts.len(), 2);
        assert!(idle
            .session_days(SOURCE)
            .contains(" stale_before_roll=0 stale_recount=0 "));
        let more = claude_turn(&env.cwd(), now.date(), 2);
        append_records(&path, &more);
        let growth = if roll {
            receiver.replies.push_back(Some(vec!["stale".into()]));
            let additive = env.run(SOURCE, now, Some(&mut receiver));
            assert!(receiver.unit(2)["start_offset"].as_u64().unwrap() > 0);
            assert_eq!(additive.windows["stale"], 1);
            assert!(additive
                .session_days(SOURCE)
                .contains(" stale_before_roll=1 stale_recount=0 "));
            additive
        } else {
            env.run(SOURCE, now, None)
        };
        assert_eq!((growth.files_read, growth.scopes_quarantined), (1, 0));
        assert_eq!(growth.bytes_new, body(&more).len() as u64);
        assert_eq!(
            record(&env, KEY)["through"],
            fs::metadata(&path).unwrap().len()
        );
        env.cleanup();
    }
}

#[test]
fn mismatched_answer_rolls_nothing_then_complete_retry_rolls_once() {
    let (env, mut receiver, now, _) = setup("mismatch");
    receiver.replies.extend([Some(vec![]), None]);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 2);
    assert_eq!(
        record(&env, KEY)["generation"],
        receiver.unit(0)["generation"]
    );
    assert_eq!(receiver.requests(), 1);
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.windows["duplicate"], 1);
    assert_eq!(receiver.requests(), 1);
    assert_eq!(
        record(&env, KEY)["continues"],
        receiver.unit(0)["generation"]
    );
    env.cleanup();
}

#[test]
fn only_fully_answered_files_roll_when_one_unit_is_invalid() {
    let (env, mut receiver, now, _) = setup("two-units");
    let other = "second.jsonl";
    write_records(
        &env.root.join("p").join(other),
        &as_session(claude_turn(&env.cwd(), now.date(), 2), "s2"),
    );
    receiver
        .replies
        .push_back(Some(vec!["stored".into(), "invalid".into()]));
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 1);
    assert_eq!(receiver.posts[0].len(), 2);
    let first = &receiver.posts[0][0];
    let (accepted, invalid) = if first["session_id"] == "s1" {
        (KEY, other)
    } else {
        (other, KEY)
    };
    assert_eq!(record(&env, accepted)["continues"], first["generation"]);
    assert_eq!(
        record(&env, invalid)["generation"],
        receiver.posts[0][1]["generation"]
    );
    assert_eq!(record(&env, invalid)["units"].as_object().unwrap().len(), 1);
    assert_eq!(
        read_index(&env.state, SOURCE)
            .owed_shards
            .values()
            .next()
            .unwrap(),
        &BTreeSet::from([scope::shard_id(invalid)])
    );
    assert_eq!(receiver.requests(), 1);
    // Invalid units stay held until a different build can project them.
    let file = ack_file(&env);
    let mut ack = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    for receipt in ack["windows"].as_object_mut().unwrap().values_mut() {
        receipt["invalid_build"] = json!("earlier-build");
    }
    checkpoint::write_json(&file, &ack).unwrap();
    env.run(SOURCE, now, Some(&mut receiver));
    let retry = receiver.unit(1);
    assert_eq!(retry["generation"], receiver.posts[0][1]["generation"]);
    assert!(
        retry["revision"].as_u64().unwrap() > receiver.posts[0][1]["revision"].as_u64().unwrap()
    );
    assert_eq!(receiver.requests(), 2);
    assert_eq!(record(&env, invalid)["continues"], retry["generation"]);
    env.cleanup();
}

#[test]
fn rolled_generation_sends_unchanged_list_only_for_a_new_window_load() {
    for compact in [false, true] {
        let (env, mut receiver, now, path) = setup("tool-list");
        let shape = json!({"type":"api-request-shape","shape":{"tools":[{"name":"Read"}]}});
        let mut records = vec![shape.clone()];
        records.extend(claude_turn(&env.cwd(), now.date(), 1));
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
        more.extend(claude_turn(&env.cwd(), now.date(), 2));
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
fn flipping_flag_preserves_epoch_and_suppresses_continuation_while_off() {
    let (env, mut receiver, now, path) = setup("flag-flip");
    for (n, roll) in [false, true, false, true].into_iter().enumerate() {
        if n > 0 {
            append_records(&path, &claude_turn(&env.cwd(), now.date(), n as u32 + 1));
        }
        receiver.roll = roll;
        env.run(SOURCE, now, Some(&mut receiver));
        let u = receiver.unit(n);
        let r = record(&env, KEY);
        assert_eq!(r["epoch"], 1);
        assert_eq!(r["generation"] != u["generation"], roll);
        assert_eq!(u.get("continues").is_some(), n == 3);
        assert_eq!(receiver.requests(), n as u64 + 1);
    }
    env.cleanup();
}

#[test]
fn first_scope_publishes_before_post_and_recovers_a_lost_ack() {
    let (env, mut receiver, now, _) = setup_scope("first-scope", false);
    let manifest = manifest_of(&env, &env.cwd());
    assert!(!manifest.exists());
    window_upload::tests::roll::interrupt_after_post(false);
    let pass = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(pass.scopes_committed, 1);
    assert_eq!(pass.windows["scopes_loaded"], 1);
    assert!(manifest.exists() && manifest.with_extension("committed").exists());
    let pending = record(&env, KEY);
    assert_eq!(pending["generation"], receiver.unit(0)["generation"]);
    assert_eq!(receiver.requests(), 1);
    let ack = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
        .unwrap()
        .unwrap();
    assert_eq!(ack.ids.len(), 1);
    assert!(ack.windows.values().all(|r| json!(r)["answered"] == false));
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.scopes_quarantined, 0);
    assert_eq!(retry.files_read, 0);
    assert_eq!(retry.windows["duplicate"], 1);
    assert_eq!(receiver.requests(), 1);
    assert_eq!(record(&env, KEY)["continues"], pending["generation"]);
    assert!(checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
        .unwrap()
        .unwrap()
        .ids
        .is_empty());
    env.cleanup();
}

#[test]
fn shorter_recount_waits_for_the_accepted_prefix_across_an_unrelated_commit() {
    let (env, mut receiver, now, path) = setup("short-prefix");
    let prefix = fs::metadata(&path).unwrap().len();
    let second = claude_turn(&env.cwd(), now.date(), 2);
    append_records(&path, &second);
    let x = fs::metadata(&path).unwrap().len();
    harvest::tests::set_fail_scope_commit(true);
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_fail_scope_commit(false);
    assert_eq!(failed.scopes_failed, 1);
    let first = receiver.unit(0).clone();
    assert_eq!(receiver.requests(), 2);

    // Expose just the first complete turn as on a reader cut.
    window_upload::tests::roll::limit_next_read(prefix);
    let held = env.run(SOURCE, now, Some(&mut receiver));
    assert!(held.session_days(SOURCE).contains(" held_short_prefix=1 "));
    assert_eq!(receiver.posts.len(), 1);
    assert_eq!(receiver.requests(), 2);
    let partial = record(&env, KEY);
    assert_eq!(partial["generation"], first["generation"]);
    assert_eq!(partial["through"], prefix);
    assert!(prefix < x);
    let other = (0..100)
        .map(|i| format!("other-{i}.jsonl"))
        .find(|key| scope::shard_id(key) != scope::shard_id(KEY))
        .unwrap();
    write_records(
        &env.root.join("p").join(&other),
        &as_session(claude_turn(&env.cwd(), now.date(), 4), "other"),
    );
    harvest::tests::set_fail_read(Some(&path));
    let unrelated = env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_fail_read(None);
    assert_eq!(unrelated.files_failed, 1);
    assert_eq!(receiver.posts.len(), 2);
    assert_ne!(receiver.unit(1)["file_key"], first["file_key"]);
    let ack = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
        .unwrap()
        .unwrap();
    assert_eq!(ack.ids.len(), 1);
    assert_eq!(ack.ids[0].4, x);
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 3));
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert!(retry.session_days(SOURCE).contains(" held_short_prefix=0 "));
    let resent = receiver.unit(2);
    assert_eq!(resent["generation"], first["generation"]);
    assert!(resent["revision"].as_u64().unwrap() > first["revision"].as_u64().unwrap());
    assert_eq!(resent["requests"], 3);
    assert_eq!(receiver.requests(), 4);
    assert!(checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
        .unwrap()
        .unwrap()
        .ids
        .is_empty());
    env.cleanup();
}

#[test]
fn account_switch_after_answer_restores_prior_counts_without_rolling() {
    for lost in [false, true] {
        let (env, mut receiver, now, path) = setup("switch-after-answer");
        receiver.roll = false;
        if lost {
            receiver.replies.push_back(None);
        }
        env.run(SOURCE, now, Some(&mut receiver));
        let before = record(&env, KEY);
        let prior = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
            .unwrap()
            .unwrap();
        receiver.roll = true;
        append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
        window_upload::tests::roll::interrupt_after_post(true);
        let pass = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(receiver.posts.len(), 2);
        assert_eq!(receiver.unit(1)["requests"], 2);
        assert_eq!(pass.windows["fenced"], 1);
        assert_eq!(pass.scopes_committed, 1);
        assert_eq!(record(&env, KEY), before);
        assert_eq!(
            env.scope(SOURCE).files[KEY].offset,
            fs::metadata(&path).unwrap().len()
        );
        let saved = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
            .unwrap()
            .unwrap();
        assert_eq!(json!(saved.windows), json!(prior.windows));
        // Return to the first destination in a new epoch, without new bytes.
        let back = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(back.files_read, 0);
        assert_eq!(receiver.requests(), 2);
        assert_eq!(receiver.posts.len(), 2);
        let discarded = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
            .unwrap()
            .unwrap();
        assert!(discarded.ids.is_empty());
        assert_eq!(
            discarded.holds[&before["generation"].as_u64().unwrap()],
            fs::metadata(&path).unwrap().len()
        );
        env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(receiver.requests(), 2);
        env.cleanup();
    }
}

#[test]
fn published_successor_cleans_up_after_a_crash_before_final_ack_and_index() {
    let (env, mut receiver, now, _) = setup("ahead-rolled");
    harvest::tests::set_crash_after(Some(1));
    let pass = env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_crash_after(None);
    assert_eq!(pass.scopes_committed, 1);
    let unit = receiver.unit(0);
    let rolled = record(&env, KEY);
    assert_eq!(rolled["continues"], unit["generation"]);
    // Restore the compact reservation as it was before acknowledgement.
    let file = ack_file(&env);
    let mut ack = checkpoint::read_json::<upload::UploadAck>(&file)
        .unwrap()
        .unwrap();
    ack.id_gate = Some((
        rolled["era"].as_u64(),
        rolled["epoch"].as_u64().unwrap(),
        "a".into(),
    ));
    ack.ids.push((
        unit["file_key"].as_str().unwrap().to_owned(),
        unit["generation"].as_u64().unwrap(),
        0,
        unit["revision"].as_u64().unwrap(),
        rolled["start"].as_u64().unwrap(),
    ));
    ack.save(&file).unwrap();
    let retry = env.run(SOURCE, now - time::Duration::hours(1), Some(&mut receiver));
    assert_eq!(retry.files_read, 0);
    assert_eq!(receiver.posts.len(), 1);
    assert!(checkpoint::read_json::<upload::UploadAck>(&file)
        .unwrap()
        .unwrap()
        .ids
        .is_empty());
    let index = read_index(&env.state, SOURCE);
    assert!(index.last_window_ms >= rolled["generation"].as_u64().unwrap() >> 21);
    assert!(index.owed_windows.is_empty());
    env.cleanup();
}

#[test]
fn absent_short_prefix_keeps_its_window_when_a_shard_neighbour_changes() {
    let (env, mut receiver, now, path) = setup("cold-short-prefix");
    let prefix = fs::metadata(&path).unwrap().len();
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
    File::open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(now.unix_timestamp() as u64))
        .unwrap();
    harvest::tests::set_fail_scope_commit(true);
    env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_fail_scope_commit(false);
    assert_eq!(receiver.unit(0)["requests"], 2);
    window_upload::tests::roll::limit_next_read(prefix);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(record(&env, KEY)["through"], prefix);
    let away = env.state.join("absent");
    fs::rename(&path, &away).unwrap();
    let later = now + time::Duration::days(3);
    let other = (0..10000)
        .map(|n| format!("neighbour-{n}.jsonl"))
        .find(|name| scope::shard_id(name) == scope::shard_id(KEY))
        .unwrap();
    write_records(
        &env.root.join("p").join(other),
        &as_session(claude_turn(&env.cwd(), later.date(), 4), "other"),
    );
    let neighbour = env.run(SOURCE, later, Some(&mut receiver));
    assert_eq!(neighbour.files_read, 1);
    assert!(env.scope(SOURCE).files[KEY].cold.is_none());
    assert!(!record(&env, KEY)["window"].is_null());
    fs::rename(&away, &path).unwrap();
    let returned = env.run(SOURCE, later, Some(&mut receiver));
    assert_eq!(returned.files_read, 1);
    assert_eq!(returned.windows["duplicate"], 1);
    let retry = receiver
        .posts
        .last()
        .unwrap()
        .iter()
        .find(|u| u["file_key"] == receiver.unit(0)["file_key"])
        .unwrap();
    assert_eq!(retry["generation"], receiver.unit(0)["generation"]);
    assert_eq!(retry["requests"], 2);
    assert_eq!(receiver.requests(), 3);
    env.cleanup();
}

#[test]
fn stale_sibling_survives_an_idle_sweep_and_prior_day_cleanup() {
    let (env, mut receiver, now, path) = setup("stale-sibling");
    // Establish the file's first sight on day one without settling it.
    receiver.replies.push_back(None);
    env.run(SOURCE, now, Some(&mut receiver));
    let next = now + time::Duration::days(1);
    append_records(&path, &claude_turn(&env.cwd(), next.date(), 2));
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
    append_records(&path, &claude_turn(&env.cwd(), next.date(), 3));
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
fn bounded_groups_share_one_reservation_until_publication() {
    let (env, mut receiver, now, _) = setup("bounded-groups");
    let other = (0..100)
        .map(|n| format!("other-{n}.jsonl"))
        .find(|k| scope::shard_id(k) != scope::shard_id(KEY))
        .unwrap();
    write_records(
        &env.root.join("p").join(&other),
        &as_session(claude_turn(&env.cwd(), now.date(), 2), "other"),
    );
    let manifest = manifest_of(&env, &env.cwd());
    let original = fs::read(&manifest).unwrap();
    window_upload::tests::roll::resident_budget(1);
    harvest::tests::set_fail_scope_commit(true);
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_fail_scope_commit(false);
    assert_eq!(failed.scopes_failed, 1);
    assert_eq!(receiver.posts.len(), 2);
    assert_eq!(fs::read(&manifest).unwrap(), original);
    let ack = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
        .unwrap()
        .unwrap();
    assert_eq!(ack.ids.len(), 2);
    for i in 0..2 {
        assert_eq!(ack.ids[i].1, receiver.unit(i)["generation"]);
    }
    assert!(ack
        .windows
        .values()
        .all(|receipt| json!(receipt)["answered"] == false));
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    window_upload::tests::roll::resident_budget(0);
    assert_eq!(retry.windows["duplicate"], 2);
    assert_eq!(receiver.posts.len(), 4);
    assert_eq!(receiver.requests(), 2);
    assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
    for key in [KEY, other.as_str()] {
        let r = record(&env, key);
        assert!(r["units"].as_object().unwrap().is_empty());
        assert!(ack.ids.iter().any(|id| r["continues"] == id.1));
    }
    assert!(checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
        .unwrap()
        .unwrap()
        .ids
        .is_empty());
    env.cleanup();
}

#[test]
fn only_the_final_fenced_manifest_publishes_group_rolls() {
    for switch in [false, true] {
        let (env, mut receiver, now, _) = setup("group-fence");
        let other = (0..100)
            .map(|n| format!("other-{n}.jsonl"))
            .find(|k| scope::shard_id(k) != scope::shard_id(KEY))
            .unwrap();
        write_records(
            &env.root.join("p").join(&other),
            &as_session(claude_turn(&env.cwd(), now.date(), 2), "other"),
        );
        let manifest = manifest_of(&env, &env.cwd());
        let original = fs::read(&manifest).unwrap();
        receiver.switch_on_post = switch.then_some(2);
        window_upload::tests::roll::resident_budget(1);
        let pass = env.run(SOURCE, now, Some(&mut receiver));
        window_upload::tests::roll::resident_budget(0);
        assert_eq!(receiver.posts.len(), 2);
        let ack = checkpoint::read_json::<upload::UploadAck>(&ack_file(&env))
            .unwrap()
            .unwrap();
        if switch {
            assert_eq!(fs::read(&manifest).unwrap(), original);
            assert_eq!(ack.ids.len(), 2);
            assert_eq!(pass.scopes_committed, 0);
        } else {
            assert_eq!(pass.scopes_committed, 1);
            assert!(ack.ids.is_empty());
            assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
            for key in [KEY, other.as_str()] {
                let r = record(&env, key);
                assert!(r["units"].as_object().unwrap().is_empty());
                assert!(receiver
                    .posts
                    .iter()
                    .any(|units| units[0]["generation"] == r["continues"]));
            }
        }
        env.cleanup();
    }
}

#[test]
fn failed_settlement_and_failed_recovery_keep_cleanup_debt_until_idle_retry() {
    let (env, mut receiver, now, _) = setup("cleanup-debt");
    let prior = read_index(&env.state, SOURCE).scope_generations;
    let file = ack_file(&env);
    for _ in 0..2 {
        window_upload::tests::roll::fail_next_settlement();
        let failed = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(failed.windows["scope_failed"], 1);
        let index = read_index(&env.state, SOURCE);
        assert_eq!(index.scope_generations, prior);
        assert_eq!(index.owed_windows.len(), 1);
        assert_eq!(
            checkpoint::read_json::<upload::UploadAck>(&file)
                .unwrap()
                .unwrap()
                .ids
                .len(),
            1
        );
        assert_eq!(receiver.posts.len(), 1);
        assert!(record(&env, KEY)["units"].as_object().unwrap().is_empty());
    }
    let recovered = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(recovered.files_read, 0);
    assert_eq!(receiver.posts.len(), 1);
    let index = read_index(&env.state, SOURCE);
    assert_ne!(index.scope_generations, prior);
    assert!(index.owed_windows.is_empty());
    assert!(checkpoint::read_json::<upload::UploadAck>(&file)
        .unwrap()
        .unwrap()
        .ids
        .is_empty());
    env.cleanup();
}

#[test]
fn failed_prune_after_recount_keeps_the_old_index_until_recovery() {
    let (env, mut receiver, now, _) = setup("prune-debt");
    let prior = read_index(&env.state, SOURCE).scope_generations;
    harvest::tests::set_fail_scope_commit(true);
    env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_fail_scope_commit(false);
    window_upload::tests::roll::fail_next_settlement();
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(failed.windows["scope_failed"], 1);
    assert_eq!(read_index(&env.state, SOURCE).scope_generations, prior);
    let file = ack_file(&env);
    let ack = || {
        checkpoint::read_json::<upload::UploadAck>(&file)
            .unwrap()
            .unwrap()
    };
    assert_eq!(ack().ids.len(), 1);
    assert_eq!(receiver.posts.len(), 1);
    let recovered = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(recovered.files_read, 0);
    assert_eq!(recovered.windows["duplicate"], 1);
    assert_eq!(receiver.requests(), 1);
    assert!(ack().ids.is_empty());
    assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
    env.cleanup();
}

#[test]
fn upload_cpu_includes_the_final_ack_once_for_resident_and_disk_sends() {
    for published in [true, false] {
        let (env, mut receiver, now, _) = setup_scope("ack-timing", published);
        window_upload::tests::roll::mock_upload_clock(Some(0));
        let pass = env.run(SOURCE, now, Some(&mut receiver));
        window_upload::tests::roll::mock_upload_clock(None);
        assert!(pass.session_days(SOURCE).contains(" upload_cpu_ms=7 "));
        assert_eq!(receiver.posts.len(), 1);
        env.cleanup();
    }
}
