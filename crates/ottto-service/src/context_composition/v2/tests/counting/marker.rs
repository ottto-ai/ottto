//! First-marker recovery and partial scope discovery across source passes.
use super::*;
use window_upload::Reply;

const SOURCE: Source = Source::Claude;
const KEY: &str = "session.jsonl";

#[derive(Default)]
struct Receiver {
    posts: Vec<Vec<Value>>,
    lose_reply: bool,
    typed_at: Option<OffsetDateTime>,
}

impl Receiver {
    fn typed_pass(&mut self, env: &Env, now: OffsetDateTime) -> SourceStats {
        self.typed_at = Some(now);
        env.run(SOURCE, now, Some(self))
    }

    fn unit(&self, i: usize) -> &Value {
        assert_eq!(self.posts[i].len(), 1);
        &self.posts[i][0]
    }
    fn requests(&self) -> u64 {
        // These fixtures have one cumulative generation per file.
        self.posts
            .iter()
            .flatten()
            .map(|unit| {
                (
                    unit["file_key"].as_str().unwrap(),
                    unit["requests"].as_u64().unwrap(),
                )
            })
            .collect::<BTreeMap<_, _>>()
            .values()
            .sum()
    }
}

impl Uploader for Receiver {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        if let Some(at) = self.typed_at {
            return Ok(window_upload::tests::typed_hint(at));
        }
        enabled().window_hint()
    }
    fn post_windows(&mut self, bytes: &[u8]) -> anyhow::Result<Reply> {
        let body: Value = serde_json::from_slice(bytes)?;
        let body = window_upload::tests::decode_columns(&body);
        let units = body["units"].as_array().unwrap();
        self.posts.push(units.clone());
        if std::mem::take(&mut self.lose_reply) {
            anyhow::bail!("reply lost");
        }
        Ok(Reply::Answers(vec!["stored".into(); units.len()]))
    }
}

fn setup(name: &str) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    setup_scope(name, true)
}

fn setup_scope(name: &str, published: bool) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    let env = Env::new(name);
    let mut receiver = Receiver::default();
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

fn ack(env: &Env) -> upload::UploadAck {
    checkpoint::read_json(&ack_file(env))
        .unwrap()
        .unwrap_or_default()
}

fn marker(env: &Env) -> PathBuf {
    scope_path(&env.state, SOURCE, &sha256_hex(&[env.cwd().as_str()])).with_extension("committed")
}

#[test]
fn interrupted_reset_initializes_replacement_before_first_post() {
    for (moved, crash) in [(false, false), (false, true), (true, false)] {
        let (env, mut receiver, now, path) = setup("unapplied-reset");
        env.run(SOURCE, now, Some(&mut receiver));
        let id = env.scope(SOURCE).scope_id.clone();
        let reset = env
            .state
            .join("quarantined-scopes")
            .join(format!("{}-{id}.json", SOURCE.label()));
        checkpoint::write_json(&reset, &day_of(now.date())).unwrap();
        if moved {
            for file in scope::scope_files(&scope_path(&env.state, SOURCE, &id)) {
                fs::remove_file(file).unwrap();
            }
        }
        grow(&env, &path, now, 2);
        let next = now + time::Duration::days(1);
        if crash {
            harvest::tests::set_crash_after(Some(1));
            window_upload::tests::marker::FAIL_INITIAL.set(true);
        }
        let restarted = env.run(SOURCE, next, Some(&mut receiver));
        harvest::tests::set_crash_after(None);
        window_upload::tests::marker::FAIL_INITIAL.set(false);
        assert_eq!(restarted.bytes_new + restarted.bytes_repair, 0);
        if crash {
            assert!(!marker(&env).exists());
            assert!(!read_index(&env.state, SOURCE)
                .scope_generations
                .contains_key(&id));
            env.run(SOURCE, next, Some(&mut receiver));
        }
        assert!(marker(&env).is_file());
        assert_eq!(
            env.scope(SOURCE).files[KEY].offset,
            fs::metadata(&path).unwrap().len()
        );
        assert_eq!(total_tokens(&env.scope(SOURCE).agg), 0);
        let new = env.root.join("p/new.jsonl");
        write_records(&new, &as_session(turn(&env.cwd(), next.date(), 3), "new"));
        env.run(SOURCE, next, Some(&mut receiver));
        assert_eq!(receiver.unit(1)["requests"], 1);
        assert_eq!(receiver.unit(1)["start_offset"], 0);
        env.run(SOURCE, next, Some(&mut receiver));
        assert_eq!(receiver.posts.len(), 2);
        // The finished reset does not hide damage that comes later.
        let files = env.scope(SOURCE).files.len();
        damage_scope_state(&manifest_of(&env, &env.cwd()), "inline_manifest");
        env.run(SOURCE, next, Some(&mut receiver));
        assert_eq!(env.scope(SOURCE).files.len(), files);
        env.cleanup();
    }
}

#[test]
fn failed_recovery_marker_restores_pins_before_idle_catchup() {
    let (env, mut receiver, now, path) = setup_scope("first-marker", false);
    harvest::tests::set_crash_after(Some(1));
    env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_crash_after(None);
    let scope = env.scope(SOURCE);
    let id = &scope.scope_id;
    let generation = record(&env, KEY)["generation"].as_u64().unwrap();
    fs::remove_file(marker(&env)).unwrap();
    assert!(!ack_file(&env).exists());
    assert!(!read_index(&env.state, SOURCE)
        .scope_generations
        .contains_key(id));
    window_upload::tests::marker::FAIL_INITIAL.set(true);
    let recovered = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(recovered.files_read, 0);
    assert_eq!(recovered.pins_rebuilt, 1);
    let index = read_index(&env.state, SOURCE);
    assert_eq!(index.files[KEY].start, fs::metadata(&path).unwrap().len());
    assert_eq!(index.scope_generations[id], scope.generation);
    assert!(index.owed_windows.contains(id));
    assert!(receiver.posts.is_empty());
    assert!(!marker(&env).exists());
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.files_read, 0);
    assert_eq!(retry.windows["markers_created"], 1);
    assert_eq!(receiver.unit(0)["generation"], generation);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 1);
    env.cleanup();
}

#[test]
fn failed_first_marker_survives_crash_after_counted_manifest() {
    let (env, mut receiver, now, _) = setup("pending-before-publication");
    let id = env.scope(SOURCE).scope_id.clone();
    fs::remove_file(marker(&env)).unwrap();
    window_upload::tests::marker::FAIL_INITIAL.set(true);
    harvest::tests::set_crash_after(Some(1));
    let first = env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_crash_after(None);
    assert_eq!(first.scopes_committed, 1);
    assert!(!marker(&env).exists());
    assert!(read_index(&env.state, SOURCE)
        .initializing_windows
        .contains(&id));
    assert!(receiver.posts.is_empty());
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.files_read, 0);
    assert_eq!(retry.windows["markers_created"], 1);
    assert_eq!(receiver.unit(0)["requests"], 1);
    env.cleanup();
}

#[test]
fn legacy_index_without_day_history_gets_its_first_marker() {
    for open in [false, true] {
        let (env, mut receiver, now, path) = setup("unused-marker");
        if open {
            let events = turn(&env.cwd(), now.date(), 1);
            write_records(&path, &events[..1]);
            env.run(SOURCE, now, Some(&mut receiver));
            assert_eq!(record(&env, KEY)["units"], json!({}));
            append_records(&path, &events[1..]);
        }
        assert!(ack(&env).windows.is_empty());
        fs::remove_file(marker(&env)).unwrap();
        let stats = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(stats.windows["markers_created"], 1);
        assert_eq!(stats.windows["reservations"], 1);
        assert_eq!(receiver.unit(0)["requests"], 1);
        env.cleanup();
    }
}

#[test]
fn missing_marker_with_possible_send_history_stays_blocked() {
    for lost_reply in [false, true] {
        let (env, mut receiver, now, path) = setup("lost-marker");
        if lost_reply {
            receiver.lose_reply = true;
        }
        env.run(SOURCE, now, Some(&mut receiver));
        fs::remove_file(marker(&env)).unwrap();
        grow(&env, &path, now, 2);
        for _ in 0..2 {
            env.run(SOURCE, now, Some(&mut receiver));
            assert_eq!(receiver.posts.len(), 1);
            assert!(!marker(&env).exists());
            assert!(read_index(&env.state, SOURCE)
                .owed_windows
                .contains(&env.scope(SOURCE).scope_id));
        }
        env.cleanup();
    }
}

#[test]
fn unreadable_scope_directory_does_not_advance_discovery() {
    let (env, mut receiver, now, _) = setup("scope-enumeration");
    let scopes = env.state.join("scopes");
    let old = env.state.join("previous-scopes");
    fs::rename(&scopes, &old).unwrap();
    fs::write(&scopes, b"blocked").unwrap();
    let before = fs::read(harvest::index_path(&env.state, SOURCE)).unwrap();
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(failed.scan_errors, 1);
    assert_eq!(failed.files_read, 0);
    assert_eq!(
        fs::read(harvest::index_path(&env.state, SOURCE)).unwrap(),
        before
    );
    fs::remove_file(&scopes).unwrap();
    fs::rename(old, scopes).unwrap();
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.requests(), 1);
    env.cleanup();
}

#[test]
fn obstructed_first_marker_recovers_without_rereading() {
    let (env, mut receiver, now, _) = setup("blocked-marker");
    let path = marker(&env);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let blocked = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(blocked.files_read, 1);
    assert!(receiver.posts.is_empty());
    let pending = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(pending.pins_rebuilt, 0);
    assert!(receiver.posts.is_empty());
    fs::remove_dir(&path).unwrap();
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.pins_rebuilt, 0);
    assert_eq!(retry.files_read, 0);
    assert_eq!(retry.windows["markers_created"], 1);
    assert_eq!(receiver.unit(0)["requests"], 1);
    env.cleanup();
}

#[test]
fn unreadable_first_marker_ack_is_checked_again_before_sending() {
    let (env, mut receiver, now, _) = setup("retry-first-ack");
    let id = env.scope(SOURCE).scope_id.clone();
    let saved = ack(&env);
    assert!(saved.windows.is_empty());
    fs::remove_file(marker(&env)).unwrap();
    let path = ack_file(&env);
    if path.exists() {
        fs::remove_file(&path).unwrap();
    }
    fs::create_dir(&path).unwrap();
    let first = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(first.windows["marker_ack_failed"], 1);
    assert_eq!(first.files_read, 1);
    assert!(!marker(&env).exists());
    assert!(receiver.posts.is_empty());
    let index = read_index(&env.state, SOURCE);
    assert_eq!(index.scope_generations[&id], env.scope(SOURCE).generation);
    assert!(index.initializing_windows.contains(&id));
    let blocked = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(blocked.windows["marker_ack_failed"], 1);
    assert_eq!(blocked.pins_rebuilt, 0);
    assert!(receiver.posts.is_empty());

    fs::remove_dir(&path).unwrap();
    saved.save(&path).unwrap();
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.files_read, 0);
    assert!(!retry.windows.contains_key("marker_ack_failed"));
    assert_eq!(retry.windows["markers_created"], 1);
    assert_eq!(receiver.unit(0)["requests"], 1);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 1);
    env.cleanup();
}

#[test]
fn damaged_first_marker_ack_does_not_hold_the_folder() {
    let (env, mut receiver, now, _) = setup("damaged-first-ack");
    fs::remove_file(marker(&env)).unwrap();
    fs::write(ack_file(&env), b"{").unwrap();
    let first = env.run(SOURCE, now, Some(&mut receiver));
    assert!(!first.windows.contains_key("marker_ack_failed"));
    assert_eq!(first.windows["markers_created"], 1);
    assert_eq!(receiver.unit(0)["requests"], 1);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 1);
    env.cleanup();
}

#[test]
fn scope_entry_error_reads_new_files_in_known_folders_and_counts_uncertain_ones() {
    let (env, mut receiver, now, path) = setup("partial-enumeration");
    env.run(SOURCE, now, Some(&mut receiver));
    let before = read_index(&env.state, SOURCE).last_scan_started;
    grow(&env, &path, now, 2);
    let new = env.root.join("p/second.jsonl");
    write_records(&new, &as_session(turn(&env.cwd(), now.date(), 3), "second"));

    let unknown = env.workspace.with_file_name("another-workspace");
    fs::create_dir(&unknown).unwrap();
    write_records(
        &env.root.join("p/third.jsonl"),
        &as_session(turn(&unknown.to_string_lossy(), now.date(), 4), "third"),
    );
    harvest::tests::FAIL_SCOPE_ENTRY.set(true);
    let later = now + time::Duration::seconds(30);
    let partial = env.run(SOURCE, later, Some(&mut receiver));
    assert_eq!(partial.scan_errors, 1);
    assert_eq!(partial.files_read, 2);
    assert_eq!(partial.windows["files_deferred"], 1);
    assert_eq!(receiver.requests(), 3);
    let index = read_index(&env.state, SOURCE);
    assert_eq!(index.last_scan_started, before);
    assert_eq!(index.files["second.jsonl"].scope, index.files[KEY].scope);
    assert!(!index.files.contains_key("third.jsonl"));
    assert_eq!(index.files[KEY].start, fs::metadata(&path).unwrap().len());

    let retry = env.run(SOURCE, later, Some(&mut receiver));
    assert_eq!(retry.files_read, 1);
    assert_eq!(receiver.requests(), 4);
    assert_eq!(
        read_index(&env.state, SOURCE).last_scan_started,
        Some(later.unix_timestamp())
    );
    env.cleanup();
}

#[test]
fn pending_marker_rechecks_history_before_creation() {
    let (env, mut receiver, now, _) = setup("pending-marker-history");
    fs::remove_file(marker(&env)).unwrap();
    window_upload::tests::marker::FAIL_INITIAL.set(true);
    env.run(SOURCE, now, Some(&mut receiver));
    assert!(!marker(&env).exists());
    let mut saved = json!(ack(&env));
    saved["windows"] = json!({"a/1/10": {
        "revision":1, "wire_revision":42, "answered":true, "withheld":false,
        "invalid_build":null, "folder":null
    }});
    checkpoint::write_json(&ack_file(&env), &saved).unwrap();
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.pins_rebuilt, 0);
    assert!(!marker(&env).exists());
    assert!(receiver.posts.is_empty());
    env.cleanup();
}

#[test]
fn upload_cpu_includes_the_final_receipt_once() {
    let (env, mut receiver, now, _) = setup("send-clock");
    window_upload::tests::marker::UPLOAD_CLOCK.set(Some(0));
    let stats = env.run(SOURCE, now, Some(&mut receiver));
    window_upload::tests::marker::UPLOAD_CLOCK.set(None);
    assert!(stats.session_days(SOURCE).contains(" upload_cpu_ms=7 "));
    assert_eq!(receiver.posts.len(), 1);
    env.cleanup();
}

fn neighbour(env: &Env) -> PathBuf {
    let name = (0..10000)
        .map(|n| format!("neighbour-{n}.jsonl"))
        .find(|name| scope::shard_id(name) == scope::shard_id(KEY))
        .unwrap();
    env.root.join("p").join(name)
}

/// The morning after the file's first day: lines of that day are its own.
fn after_birth(name: &str) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    let (env, receiver, _, path) = setup_scope(name, false);
    // Put every request after file birth and beyond the opening verdict wait.
    let birth = checkpoint::born_secs(&fs::metadata(&path).unwrap()).unwrap();
    let now = OffsetDateTime::from_unix_timestamp(birth)
        .unwrap()
        .replace_time(time::Time::MIDNIGHT)
        + time::Duration::hours(32);
    (env, receiver, now, path)
}

fn unfinished_reply(name: &str) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    let (env, receiver, now, path) = after_birth(name);
    let day = now.date();
    let lines = [
        json!({"type":"assistant","uuid":"a","sessionId":"s1","cwd":env.cwd(),
            "timestamp":ts(day,1),"requestId":"r1",
            "message":{"id":"m1","model":"claude-haiku-4-5","stop_reason":"end_turn",
                "content":[{"type":"text","text":"ok"}],
                "usage":{"input_tokens":100,"output_tokens":5}}}),
        json!({"type":"assistant","uuid":"b","sessionId":"s1","cwd":env.cwd(),
            "timestamp":ts(day,2),"requestId":"r2",
            "message":{"id":"m2","model":"claude-haiku-4-5",
                "content":[{"type":"thinking","thinking":"..."}],
                "usage":{"cache_read_input_tokens":100,"cache_creation_input_tokens":7,
                    "cache_creation":{"ephemeral_1h_input_tokens":5,"ephemeral_5m_input_tokens":2},
                    "input_tokens":3,"output_tokens":11}}}),
        json!({"type":"user","uuid":"c","sessionId":"s1","cwd":env.cwd(),
            "timestamp":ts(day,3),"message":{"content":"continue"}}),
    ];
    write_records(&path, &lines);
    (env, receiver, now, path)
}

fn touch(path: &Path, at: OffsetDateTime) {
    File::open(path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(at.unix_timestamp() as u64))
        .unwrap();
}

fn totals(unit: &Value) -> [u64; 5] {
    let mut sums = [0; 5];
    for row in unit["rows"].as_array().unwrap() {
        assert_eq!(row.as_array().unwrap().len(), 22);
        for (i, sum) in sums.iter_mut().enumerate() {
            *sum += row[17 + i].as_u64().unwrap();
        }
    }
    sums
}

#[test]
fn isolated_unfinished_reply_settles_without_a_neighbour() {
    for recent in [false, true] {
        let (env, mut receiver, now, path) = unfinished_reply("isolated-reply");
        receiver.typed_pass(&env, now);
        let held = now + time::Duration::days(2);
        if recent {
            touch(&path, held);
        }
        receiver.typed_pass(&env, held);
        assert!(receiver.posts.is_empty());
        let before = record(&env, KEY);
        assert!(before["window"]["charge"].is_object());
        let due = now + time::Duration::days(3);
        checkpoint::TRANSCRIPT_BYTES.set(0);
        let stats = receiver.typed_pass(&env, due);
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), 0);
        assert_eq!(stats.files_read, 0);
        assert!(!stats.windows.contains_key("charge_left_waiting"));
        let unit = receiver.unit(0);
        assert_eq!(unit["day"], now.date().to_string());
        assert_eq!(unit["generation"], before["generation"]);
        assert_eq!(unit["requests"], 2);
        assert_eq!(totals(unit), [100, 5, 2, 103, 16]);
        let scope = env.scope(SOURCE);
        let cp = &scope.files[KEY];
        assert!(cp.cold.is_none());
        assert!(cp.parse.counts[0]
            .window
            .as_ref()
            .unwrap()
            .current_reply_settled());
        assert!(!read_index(&env.state, SOURCE)
            .owed_windows
            .contains(&scope.scope_id));
        receiver.typed_pass(&env, due);

        // Even a larger final usage for this reply cannot reopen its charge.
        append_records(
            &path,
            &[json!({"type":"assistant","uuid":"d","sessionId":"s1",
            "timestamp":ts(now.date(),4),"requestId":"r2",
            "message":{"id":"m2","model":"claude-haiku-4-5","stop_reason":"end_turn",
                "usage":{"cache_read_input_tokens":100,"cache_creation_input_tokens":7,
                    "cache_creation":{"ephemeral_1h_input_tokens":5,"ephemeral_5m_input_tokens":2},
                    "input_tokens":3,"output_tokens":17}}})],
        );
        assert_eq!(receiver.typed_pass(&env, due).files_read, 1);
        assert!(record(&env, KEY)["window"]["charge"].is_null());
        assert_eq!(receiver.posts.len(), 1);
        env.cleanup();
    }
}

#[test]
fn neighbour_and_expiry_send_the_day_once() {
    for recent in [false, true] {
        let (env, mut receiver, now, path) = unfinished_reply("neighbour-reply");
        let other = neighbour(&env);
        let events = as_session(turn(&env.cwd(), now.date(), 8), "other");
        write_records(&other, &events[..1]);
        receiver.typed_pass(&env, now);
        let generation = record(&env, KEY)["generation"].clone();
        if recent {
            let held = now + time::Duration::days(2);
            touch(&path, held);
            receiver.typed_pass(&env, held);
        }
        append_records(&other, &events[1..]);
        let due = now + time::Duration::days(3);
        let stats = receiver.typed_pass(&env, due);
        assert_eq!(stats.files_read, 1);
        assert_eq!(stats.bytes_new, body(&events[1..]).len() as u64);
        assert_eq!(env.scope(SOURCE).files[KEY].cold.is_some(), !recent);
        receiver.typed_pass(&env, due);
        let mut target = receiver
            .posts
            .iter()
            .flatten()
            .filter(|u| u["generation"] == generation);
        let unit = target.next().unwrap();
        assert_eq!(unit["day"], now.date().to_string());
        assert_eq!(totals(unit), [100, 5, 2, 103, 16]);
        assert!(target.next().is_none());
        env.cleanup();
    }
}

#[test]
fn a_neighbour_settles_a_quarantined_file_and_lets_it_go_cold() {
    let (env, mut receiver, now, path) = unfinished_reply("quarantined-reply");
    let other = neighbour(&env);
    let events = as_session(turn(&env.cwd(), now.date(), 8), "other");
    write_records(&other, &events[..1]);
    receiver.typed_pass(&env, now);
    let generation = record(&env, KEY)["generation"].clone();
    append_records(&path, &[json!({"type":"progress"})]);
    harvest::tests::set_fail_read(Some(&path));
    receiver.typed_pass(&env, now + time::Duration::days(1));
    let failed = receiver.typed_pass(&env, now + time::Duration::days(2));
    harvest::tests::set_fail_read(None);
    assert_eq!(failed.quarantined, 1);
    assert!(record(&env, KEY)["window"]["charge"].is_object());
    assert!(receiver.posts.is_empty());

    append_records(&other, &events[1..]);
    let stats = receiver.typed_pass(&env, now + time::Duration::days(3));
    assert_eq!(stats.files_read, 1);
    assert!(read_index(&env.state, SOURCE).files[KEY].quarantined);
    assert!(env.scope(SOURCE).files[KEY].cold.is_some());
    let mut target = receiver
        .posts
        .iter()
        .flatten()
        .filter(|u| u["generation"] == generation);
    assert_eq!(totals(target.next().unwrap()), [100, 5, 2, 103, 16]);
    assert!(target.next().is_none());
    env.cleanup();
}

#[test]
fn a_day_not_safe_to_settle_goes_out_as_before() {
    enum Read {
        Touch,
        Repair,
        Failed,
    }
    for read in [Read::Touch, Read::Repair, Read::Failed] {
        let (env, mut receiver, now, path) = unfinished_reply("busy-reply");
        receiver.typed_pass(&env, now);
        let due = now + time::Duration::days(3);
        let stats = match read {
            Read::Repair => {
                write_records(&path, &[json!({"type":"progress"})]);
                receiver.typed_at = Some(due);
                let stats = env.run_with(
                    SOURCE,
                    due,
                    Some(&mut receiver),
                    0,
                    &mut FolderResolver::default(),
                );
                assert!(read_index(&env.state, SOURCE).files[KEY].waiting);
                stats
            }
            Read::Touch => {
                touch(&path, due);
                let stats = receiver.typed_pass(&env, due);
                assert_eq!(stats.files_read, 1);
                stats
            }
            Read::Failed => {
                // The old checkpoint is cold enough for harvest to settle it.
                append_records(&path, &[json!({"type":"progress"})]);
                harvest::tests::set_fail_read(Some(&path));
                let stats = receiver.typed_pass(&env, due);
                harvest::tests::set_fail_read(None);
                assert_eq!(stats.files_failed, 1);
                stats
            }
        };
        assert_eq!(stats.windows["charge_left_waiting"], 1);
        assert!(stats
            .session_days(SOURCE)
            .contains("\"charge_left_waiting\": 1"));
        assert_eq!(totals(receiver.unit(0)), [0, 0, 0, 100, 5]);
        assert!(record(&env, KEY)["window"]["charge"].is_object());
        assert_eq!(receiver.posts.len(), 1);
        env.cleanup();
    }
}

#[test]
fn unmeasured_reply_stays_in_its_day_through_same_shard_cold_close() {
    let (env, mut receiver, now, path) = setup("pending");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(SOURCE, now, Some(&mut receiver));
    // Catch up to EOF on a later day without starting a new request.
    append_records(&path, &[json!({"type":"progress","uuid":"ignored"})]);
    File::open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(now.unix_timestamp() as u64))
        .unwrap();
    let caught_up = env.run(SOURCE, now + time::Duration::days(1), Some(&mut receiver));
    assert_eq!(caught_up.files_read, 1);
    assert_eq!(receiver.posts.len(), 1);
    let g = receiver.unit(0)["generation"].clone();
    assert_eq!(receiver.unit(0)["unmeasured_requests"], 0);
    let later = now + time::Duration::days(4);
    write_records(
        &neighbour(&env),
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

fn reply_line(env: &Env, id: &str, time: String, usage: Option<Value>) -> Value {
    let mut line = json!({"type":"assistant","uuid":format!("{id}-{time}"),"sessionId":"s1",
        "cwd":env.cwd(),"timestamp":time,"requestId":id,
        "message":{"id":id,"model":"claude-haiku-4-5","stop_reason":"end_turn","content":[]}});
    if let Some(usage) = usage {
        line["message"]["usage"] = usage;
    }
    line
}

fn sized_mark(env: &Env, time: String) -> Value {
    json!({"type":"system","subtype":"compact_boundary","uuid":"boundary","sessionId":"s1",
        "cwd":env.cwd(),"timestamp":time,"compactMetadata":{"trigger":"auto","preTokens":120}})
}

#[test]
fn a_day_with_only_a_sized_mark_goes_out_with_no_request_and_no_types() {
    let (env, mut receiver, now, path) = after_birth("mark-only-day");
    let next = now + time::Duration::days(1);
    let usage = json!({"input_tokens":100,"output_tokens":0});
    let lines = [
        reply_line(&env, "a", format!("{}T23:59:58Z", now.date()), Some(usage)),
        sized_mark(&env, ts(next.date(), 2)),
    ];
    write_records(&path, &lines);
    let stats = receiver.typed_pass(&env, next);
    let units: Vec<&Value> = receiver.posts.iter().flatten().collect();
    let day = |date: Date| *units.iter().find(|u| u["day"] == date.to_string()).unwrap();
    assert_eq!(units.len(), 2);
    assert_eq!(day(now.date())["requests"], 1);
    assert_eq!(totals(day(now.date())), [0, 0, 0, 100, 0]);
    let marked = day(next.date());
    assert_eq!(marked["requests"], 0);
    assert_eq!(marked["compactions"], 1);
    assert_eq!(marked["compaction_input_sum"], 120);
    assert_eq!(marked["unplaced_tokens"], 20);
    // One more read of the window, in the form without types.
    let rows = marked["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].as_array().unwrap().len(), 17);
    assert_eq!(rows[0][8], 100);
    assert!(marked.get("wake_ups").is_none() && marked.get("start_parts").is_none());
    assert!(!stats.windows.contains_key("unmeasured_capped"));
    env.cleanup();
}

/// An unmeasured reply's day can be answered and gone before the reply is
/// closed. Its late mark then lands on a day that has no request.
#[test]
fn a_late_unmeasured_mark_never_passes_the_requests_of_its_day() {
    let (env, mut receiver, now, path) = after_birth("late-unmeasured");
    let next = now + time::Duration::days(1);
    let usage = json!({"input_tokens":0,"cache_creation_input_tokens":100,"output_tokens":9});
    let before = |second| format!("{}T23:59:{second}Z", now.date());
    let mut open = reply_line(&env, "a", before(58), Some(usage.clone()));
    open["message"]["stop_reason"] = Value::Null;
    let lines = [
        open,
        reply_line(&env, "a", ts(next.date(), 2), Some(usage)),
        reply_line(&env, "b", before(59), None),
    ];
    write_records(&path, &lines);
    receiver.typed_pass(&env, next);
    let units = |env: &Env| record(env, KEY)["units"].as_object().unwrap().len();
    assert_eq!(units(&env), 2);
    let quiet = json!({"type":"system","uuid":"quiet","sessionId":"s1","cwd":env.cwd(),
        "timestamp":ts(next.date(), 10)});
    append_records(&path, &[quiet]);
    receiver.typed_pass(&env, next);
    assert_eq!(units(&env), 1, "the first day is answered and gone");
    append_records(&path, &[sized_mark(&env, ts(next.date(), 20))]);
    let stats = receiver.typed_pass(&env, next);
    for unit in receiver.posts.iter().flatten() {
        let count = |name: &str| unit[name].as_u64().unwrap();
        // The receiver's rule for a unit.
        assert!(count("unmeasured_requests") <= count("requests"));
    }
    let last = &receiver.posts.last().unwrap()[0];
    assert_eq!(last["day"], next.date().to_string());
    assert_eq!(
        (&last["requests"], &last["compactions"]),
        (&json!(0), &json!(1))
    );
    assert_eq!(stats.windows["unmeasured_capped"], 1);
    assert!(stats
        .session_days(SOURCE)
        .contains("\"unmeasured_capped\": 1"));
    env.cleanup();
}

fn readable_window(name: &str) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    let (env, mut receiver, now, path) = setup(name);
    let file = install_path(&env.state, SOURCE.label());
    let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    install["gate"]["labels_confirmed_at"] = json!(1);
    install["gate"]["since_nanos"] = json!(1);
    checkpoint::write_json(&file, &install).unwrap();
    let mut lines = vec![
        json!({"type":"api-request-shape","timestamp":ts(now.date(),1),
        "shape":{"tools":[{"name":"private_tool"}]}}),
    ];
    let mut events = turn(&env.cwd(), now.date(), 1);
    events[1]["message"]["content"][0]["name"] = json!("private_tool");
    lines.extend(events);
    write_records(&path, &lines);
    env.run(SOURCE, now, Some(&mut receiver));
    let saved = record(&env, KEY);
    assert_eq!(saved["withheld"], false);
    assert!(saved["window"]["tools"]
        .to_string()
        .contains("private_tool"));
    (env, receiver, now, path)
}

#[test]
fn legacy_withheld_receipt_masks_changed_tool_list_on_the_next_day() {
    let (env, mut receiver, now, path) = readable_window("legacy-mask");
    let file = ack_file(&env);
    let mut ack = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    let receipt = ack["windows"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    assert_eq!(receipt["answered"], true);
    assert!(receipt.get("frozen").is_none());
    receipt["withheld"] = json!(true);
    checkpoint::write_json(&file, &ack).unwrap();

    let next = now + time::Duration::days(1);
    append_records(
        &path,
        &[
            json!({"type":"api-request-shape","timestamp":ts(next.date(),2),
        "shape":{"tools":[{"name":"Read"}]}}),
        ],
    );
    grow(&env, &path, next, 2);
    harvest::tests::set_crash_after(Some(1));
    env.run(SOURCE, next, Some(&mut receiver));
    harvest::tests::set_crash_after(None);
    assert_eq!(receiver.posts.len(), 1);
    let saved = record(&env, KEY);
    assert_eq!(saved["withheld"], true);
    assert!(!saved.to_string().contains("private_tool"));
    fs::remove_file(file).unwrap();
    env.run(SOURCE, next, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 2);
    for post in &receiver.posts[1..] {
        let unit = post
            .iter()
            .find(|u| u["day"] != receiver.unit(0)["day"])
            .unwrap();
        assert_eq!(unit["generation"], receiver.unit(0)["generation"]);
        assert_eq!(unit["names_withheld"], true);
        assert!(!json!(post).to_string().contains("private_tool"));
        assert!(unit["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t[0] == "other"));
    }
    env.cleanup();
}

#[test]
fn published_shard_joins_prior_debt_until_the_answer_save_succeeds() {
    let (env, mut receiver, now, _) = setup("shard-union");
    receiver.lose_reply = true;
    let first = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(first.windows["full_scan"], 1);
    let id = env.scope(SOURCE).scope_id.clone();
    let prior = scope::shard_id(KEY);
    assert_eq!(
        read_index(&env.state, SOURCE).owed_shards[&id],
        BTreeSet::from([prior])
    );
    let other = (0..100)
        .map(|i| format!("other-{i}.jsonl"))
        .find(|k| scope::shard_id(k) != prior)
        .unwrap();
    write_records(
        &env.root.join("p").join(&other),
        &as_session(turn(&env.cwd(), now.date(), 2), "other"),
    );
    window_upload::tests::marker::FAIL_ACK.set(true);
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(failed.windows["scope_failed"], 1);
    assert!(!failed.windows.contains_key("full_scan"));
    assert_eq!(
        read_index(&env.state, SOURCE).owed_shards[&id],
        BTreeSet::from([prior, scope::shard_id(&other)])
    );
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert!(!retry.windows.contains_key("full_scan"));
    assert_eq!(receiver.posts[1].len(), 2);
    assert_eq!(receiver.posts[2].len(), 2);
    let settled = read_index(&env.state, SOURCE);
    assert!(!settled.owed_windows.contains(&id));
    assert!(!settled.owed_shards.contains_key(&id));
    env.cleanup();
}

#[test]
fn a_pass_sends_the_shard_it_committed_without_reading_it_back() {
    let (env, mut receiver, now, _) = setup("handed-shard");
    let stats = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(stats.windows["shard_handed"], 1);
    assert_eq!(receiver.unit(0)["requests"], 1);
    env.cleanup();
}
