//! Pass-level consent and upload receipt isolation.
use super::*;

mod marker;

#[derive(Default)]
pub(super) struct Flip {
    pub(super) hints: usize,
    payloads: Vec<Value>,
    pub(super) session_days: Vec<Vec<u8>>,
}

pub(super) fn enabled() -> impl Uploader {
    Flip {
        hints: 4,
        ..Default::default()
    }
}

impl Uploader for Flip {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        self.hints += 1;
        // After the warmup, the server changes labels twice between GETs.
        let stamp = if self.hints <= 3 { 0 } else { 1 };
        Ok(window_upload::FetchedHint::from(
            serde_json::from_value::<window_upload::Hint>(json!({
                "destination":"a", "at":OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
                "labels_on_since":stamp, "folders":false
            }))
            .unwrap(),
        ))
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        assert!(!crate::start_token_meter::lent_for_test());
        self.payloads.push(request.clone());
        Ok(UploadReceipt::default())
    }
    fn post_windows(&mut self, body: &[u8]) -> anyhow::Result<window_upload::Reply> {
        assert!(!crate::start_token_meter::lent_for_test());
        self.session_days.push(body.to_vec());
        anyhow::bail!("not answered")
    }
}

#[test]
fn labels_flip_with_paused_pass_never_sends_name() {
    let env = Env::new("counting-label-change");
    let now = base_now();
    let mut uploader = Flip::default();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(uploader.hints, 2);
    assert!(uploader.session_days.is_empty());
    let mut records = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"owned"})];
    records.extend(claude_turn(&env.cwd(), now.date(), 2));
    records[2]["message"]["content"][0]["name"] = json!("masked_name");
    records.extend(claude_turn(&env.cwd(), now.date(), 3));
    append_records(&path, &records);
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(uploader.hints, 4);
    let scope = env.scope(Source::Claude);
    let cp = &scope.files["session.jsonl"];
    assert_eq!(cp.offset, fs::metadata(&path).unwrap().len());
    assert_eq!(cp.parse.counts.len(), 1);
    // This pass saved the ordinary checkpoint, then rewrote it for masking.
    let line = stats.session_days(Source::Claude);
    let bytes = |field: &str| {
        line.split_whitespace()
            .find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key == field).then(|| value.parse::<u64>().unwrap())
            })
            .unwrap()
    };
    let id = scope::shard_id("session.jsonl");
    let manifest = scope_path(&env.state, Source::Claude, &scope.scope_id);
    let shard = manifest.with_extension(format!("s{id:03}.{}.zst", scope.shards[&id].generation));
    let packed = fs::metadata(shard).unwrap().len();
    let masked = serde_json::to_vec(&cp.parse.counts).unwrap().len() as u64;
    let shared = bytes("counts_shared_uncompressed");
    assert!(shared > 0);
    assert_eq!(bytes("counts_all_uncompressed"), shared + masked);
    assert_eq!(bytes("session_shards"), packed);
    assert_eq!(
        bytes("feature_bytes"),
        shared
            + packed
            + bytes("frozen_uncompressed")
            + bytes("receipts_uncompressed")
            + bytes("install")
            + bytes("clock")
    );
    eprintln!("{line}");
    // The sender also commits the mask for a checkpoint that never grows again.
    assert!(!serde_json::to_string(&cp.parse.counts)
        .unwrap()
        .contains("masked_name"));
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 4));
    env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(uploader.hints, 6);
    assert_eq!(uploader.session_days.len(), 2);
    for (bytes, requests) in uploader.session_days.iter().zip([2, 3]) {
        let posted: Value = serde_json::from_slice(bytes).unwrap();
        assert!(!posted.to_string().contains("masked_name"));
        let unit = &posted["units"][0];
        assert_eq!(unit["requests"], requests);
        assert_eq!(unit["names_withheld"], true);
        assert!(unit["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row[1] == "other"));
    }
    let scope = env.scope(Source::Claude);
    let cp = &scope.files["session.jsonl"];
    assert!(!serde_json::to_string(&cp.parse.counts)
        .unwrap()
        .contains("masked_name"));
    assert!(!uploader.payloads.is_empty());
    env.cleanup();
}

#[test]
fn receipts_keyed_by_destination_survive_another_accounts_upload() {
    let env = Env::new("counting-acks");
    let now = base_now();
    let source = Source::Claude;
    write_session(&env, source, "a", now.date());
    let mut capture = Capture::default();
    env.run(source, now, Some(&mut capture));
    let scope = env.scope(source);
    let path = upload::ack_path(&env.state, source, &scope.scope_id);
    let mut ack = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    ack["destination"] = json!("another-account");
    ack["windows"] = json!({"another/1/12":{"revision":3,"answered":true,"invalid_build":null,
        "withheld":true,"folder":null}});
    checkpoint::write_json(&path, &ack).unwrap();
    env.run(source, now + time::Duration::days(1), Some(&mut capture));
    let saved = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    assert_ne!(saved["destination"], ack["destination"]);
    assert_eq!(saved["windows"], ack["windows"]);
    env.cleanup();
}

#[test]
fn unreadable_clock_allows_due_composition_uploads_with_counting_off() {
    composition_with_failed_clock(false);
}

#[test]
fn failed_clock_writes_allow_due_composition_uploads_with_counting_off() {
    composition_with_failed_clock(true);
}

fn composition_with_failed_clock(fail_write: bool) {
    struct Off(Capture);
    impl Uploader for Off {
        fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
            Ok(window_upload::Hint::default().into())
        }

        fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
            self.0.upload(request)
        }
    }

    let now = base_now();
    for source in [Source::Claude, Source::Codex] {
        let mut env = Env::new(&format!("clock-{fail_write}-{}", source.label()));
        let path = env.state.join("wall-clock.json");
        if fail_write {
            // Read a real mark but force every atomic replacement to rename
            // onto a directory, even under a privileged test runner.
            fs::write(&path, br#"{"nanos":1}"#).unwrap();
            let blocked = env.state.join("blocked");
            fs::create_dir(&blocked).unwrap();
            env.clock.write_path = Some(blocked);
        } else {
            // Replace the initial mark saved by Env::install before any hint.
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("wall-clock.json", &path).unwrap();
        }
        assert!(begin_run(&env.state, now, &env.clock).unwrap().is_some());
        write_session(&env, source, "a", now.date());
        let mut off = Off(Capture::default());
        let mut stats = env.run(source, now, Some(&mut off));
        assert_eq!(stats.windows["clock_unreadable"], 1);
        env.clock.finish_source(&mut stats);
        assert_eq!(stats.windows["clock_unreadable"], 2);
        assert!(stats.session_days(source).contains(" clock=0 "));
        assert_eq!(
            (stats.scan_errors, stats.files_read, stats.uploaded),
            (0, 1, 1)
        );
        assert_eq!(off.0.payloads.len(), 1);
        assert!(!off.0.payloads[0]["daily_aggregates"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(env
            .scope(source)
            .files
            .values()
            .all(|cp| cp.parse.counts.is_empty()));
        if fail_write {
            assert_eq!(fs::read(&path).unwrap(), br#"{"nanos":1}"#);
        } else {
            assert_eq!(fs::read_link(&path).unwrap(), Path::new("wall-clock.json"));
        }
        env.cleanup();
    }
}

#[test]
fn counting_off_skips_replay_overlap_on_complete_append() {
    let env = Env::new("no-replay-overlap");
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(Source::Claude, now, None);
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
    let stats = env.run(Source::Claude, now, None);
    assert!(stats.bytes_new > 0);
    assert_eq!(stats.bytes_head, 0);
    env.cleanup();
}

#[test]
fn unchanged_partial_tail_never_repeats_replay_probe() {
    let env = Env::new("partial-replay");
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    let mut uploader = Flip {
        hints: 2,
        payloads: Vec::new(),
        session_days: Vec::new(),
    };
    env.run(Source::Claude, now, Some(&mut uploader));
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"{").unwrap();
    for _ in 0..2 {
        let stats = env.run(Source::Claude, now, Some(&mut uploader));
        assert_eq!(stats.files_read, 1);
        assert_eq!(stats.bytes_head, 0);
        assert_eq!(stats.bytes_new, 0);
    }
    file.write_all(b"}\n").unwrap();
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert!(stats.bytes_head > 0);
    assert_eq!(stats.bytes_new, 3);
    env.cleanup();
}

#[test]
fn local_pass_failure_leaves_open_window_and_checkpoint_untouched() {
    struct Unavailable {
        account: bool,
    }
    impl Uploader for Unavailable {
        fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
            if self.account {
                anyhow::bail!("unreadable account")
            }
            Ok(Default::default())
        }
        fn binding_current(&self, _: &str) -> bool {
            false
        }
        fn upload(&mut self, _: &Value) -> anyhow::Result<UploadReceipt> {
            panic!("read was not skipped")
        }
    }
    let env = Env::new("local-pass-failure");
    let now = base_now();
    let source = Source::Claude;
    let mut uploader = Flip {
        hints: 4,
        payloads: vec![],
        session_days: vec![],
    };
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(source, now, Some(&mut uploader));
    append_records(
        &path,
        &[json!({"type":"system","subtype":"compact_boundary","uuid":"owned"})],
    );
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
    env.run(source, now, Some(&mut uploader));
    let offset = fs::metadata(&path).unwrap().len();
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 3));
    let install = install_path(&env.state, source.label());
    let saved = fs::read(&install).unwrap();
    fs::write(&install, b"{").unwrap();
    let stats = env.run(source, now, Some(&mut uploader));
    assert_eq!((stats.files_read, stats.scan_errors), (0, 1));
    assert_eq!(stats.files_checked, 0);
    fs::write(&install, saved).unwrap();
    for account in [true, false] {
        let stats = env.run(source, now, Some(&mut Unavailable { account }));
        assert_eq!((stats.files_read, stats.scan_errors), (0, 1));
        assert_eq!(env.scope(source).files["session.jsonl"].offset, offset);
    }
    env.run(source, now, Some(&mut uploader));
    let posted: Value = serde_json::from_slice(uploader.session_days.last().unwrap()).unwrap();
    assert_eq!(posted["units"][0]["requests"], 2);
    env.cleanup();
}

#[test]
fn skills_cache_full_repair_and_restart_at_end_retain_the_file_keys() {
    let env = Env::new("cache-repair");
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    let mut uploader = enabled();
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(Source::Claude, now, Some(&mut uploader));
    let mut lines = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"start"})];
    lines.extend(claude_turn(&env.cwd(), now.date(), 2));
    lines[2]["message"]["usage"] = json!({"input_tokens":10});
    lines[2]["message"]["diagnostics"] = json!({"cache_miss_reason":{
        "type":"model_changed"
    }});
    let mut later = lines[2].clone();
    later["message"]["diagnostics"]["cache_miss_reason"]["cache_missed_input_tokens"] = json!(500);
    lines.insert(3, later);
    append_records(&path, &lines);
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert!(stats
        .session_days(Source::Claude)
        .contains(r#""cache_ignored_late_numbers": 1"#));
    let keys = || {
        env.scope(Source::Claude).files["session.jsonl"]
            .parse
            .cache_counted
            .clone()
    };
    let original = keys();
    assert_eq!(original.len(), 1);
    rewrite_by_rename(&path, &claude_turn(&env.cwd(), now.date(), 3));
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(stats.bytes_repair, fs::metadata(&path).unwrap().len());
    assert_eq!(keys(), original);

    let mut scope = env.scope(Source::Claude);
    let manifest = scope_path(&env.state, Source::Claude, &scope.scope_id);
    let cp = scope.files.get_mut("session.jsonl").unwrap();
    let mut encoded = json!(&cp.parse);
    encoded["open"] = json!([[1, "future", "future", null, 1]]);
    cp.parse = serde_json::from_value(encoded).unwrap();
    scope.generation += 1;
    scope
        .save_shard(
            &manifest,
            super::super::scope::shard_id("session.jsonl"),
            scope.generation,
            |_, _| {},
        )
        .unwrap();
    super::super::scope::save_scope(&manifest, Source::Claude, &scope, &mut 0).unwrap();
    lines[2]["message"]["id"] = json!("skipped");
    append_records(&path, &lines);
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(
        (
            stats.checkpoint_restarts,
            stats.bytes_new,
            stats.bytes_repair
        ),
        (1, 0, 0)
    );
    assert_eq!(keys(), original);
    env.cleanup();
}

#[test]
fn codex_meter_ends_before_checkpoint_and_upload_even_after_a_failed_read() {
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    let env = Env::new("composition-codex-meter");
    let now = base_now();
    let mut uploader = Flip {
        hints: 4,
        ..Default::default()
    };
    let (path, _) = write_session(&env, Source::Codex, "c1", now.date());
    env.run(Source::Codex, now, Some(&mut uploader));
    uploader.payloads.clear();
    let stamp = ts(now.date(), 10);
    append_records(
        &path,
        &[
            json!({"timestamp":stamp,"type":"compacted","payload":{"replacement_history":[]}}),
            json!({"timestamp":stamp,"type":"response_item","payload":{
                "type":"function_call_output","output":"ok"}}),
            json!({"timestamp":stamp,"type":"token_usage_record","payload":{
                "usage":{"input_tokens":100,"output_tokens":1}}}),
        ],
    );
    let before = counts();
    harvest::tests::set_fail_read(Some(&path));
    let failed = env.run(Source::Codex, now, Some(&mut uploader));
    harvest::tests::set_fail_read(None);
    assert_eq!(failed.files_failed, 1);
    assert_eq!(counts()[2], before[2] + 1);
    let retried = env.run(Source::Codex, now, Some(&mut uploader));
    assert_eq!(retried.scopes_committed, 1);
    assert!(!uploader.payloads.is_empty());
    assert!(!uploader.session_days.is_empty());
    let after = counts();
    assert_eq!(after[0], before[0] + 2);
    assert_eq!(after[2], before[2] + 2);
    assert_eq!(&after[8..10], &before[8..10]);
    env.cleanup();
}

#[test]
fn harvest_erases_unread_file_in_a_touched_shard() {
    let env = Env::new("unread-erase");
    let now = base_now();
    let idle = env.root.join("p/a.jsonl");
    let active = env.root.join("p").join(&same_shard_names(1)[0]);
    let mut uploader = enabled();
    for path in [&idle, &active] {
        write_records(path, &claude_turn(&env.cwd(), now.date(), 1));
    }
    env.run(Source::Claude, now, Some(&mut uploader));
    let mut lines = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"})];
    lines.extend(claude_turn(&env.cwd(), now.date(), 2));
    lines[2]["message"]["usage"] = json!({"input_tokens":10});
    lines[2]["message"]["diagnostics"] = json!({"cache_miss_reason":{"type":"model_changed"}});
    append_records(&idle, &lines);
    env.run(Source::Claude, now, Some(&mut uploader));
    let before = env.scope(Source::Claude);
    let cp = &before.files["a.jsonl"];
    assert_eq!(cp.parse.cache_numberless.len(), 1);
    assert_eq!(cp.parse.cache_counted.len(), 1);
    assert!(!cp.parse.counts.is_empty());

    window_upload::tests::logout(&env.state);
    append_records(&active, &claude_turn(&env.cwd(), now.date(), 3));
    // No sender runs here. Only harvest can erase the sibling checkpoint.
    let stats = env.run(Source::Claude, now, None);
    assert_eq!(stats.files_read, 1);
    let after = env.scope(Source::Claude);
    let saved = &after.files["a.jsonl"];
    assert_eq!(saved.offset, cp.offset);
    assert!(saved.parse.counts.is_empty());
    assert!(saved.parse.cache_counted.is_empty());
    assert!(saved.parse.cache_numberless.is_empty());
    env.cleanup();
}

#[test]
fn codex_token_weights_preserve_daily_composition_and_session_totals() {
    let env = Env::new("codex-composition");
    let (path, _) = write_session(&env, Source::Codex, "c1", base_now().date());
    let plain = read_whole(Source::Codex, &[&path]);
    let metered = read_whole_as(
        || Reading {
            window_index: Some(window_upload::tests::enabled().0),
            ..Default::default()
        },
        Source::Codex,
        &[&path],
    );
    assert!(!v2_sessions(&plain.agg).is_empty());
    assert_eq!(metered.agg, plain.agg);
    env.cleanup();
}
