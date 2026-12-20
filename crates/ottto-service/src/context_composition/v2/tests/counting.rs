//! Pass-level consent and upload receipt isolation.
use super::*;

#[derive(Default)]
struct Flip {
    hints: usize,
    payloads: Vec<Value>,
    session_days: Vec<Vec<u8>>,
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
        self.payloads.push(request.clone());
        Ok(UploadReceipt::default())
    }
    fn post_windows(&mut self, body: &[u8]) -> anyhow::Result<window_upload::Reply> {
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
    // The ordinary checkpoint already contains the mask from the send.
    let line = stats.session_days(Source::Claude);
    let bytes = |field: &str| {
        line.split_whitespace()
            .find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key == field).then(|| value.parse::<u64>().unwrap())
            })
            .unwrap()
    };
    let masked = serde_json::to_vec(&cp.parse.counts).unwrap().len() as u64;
    let shared = bytes("counts_shared_uncompressed");
    assert!(shared > 0);
    assert_eq!(shared, masked);
    assert_eq!(bytes("counts_all_uncompressed"), shared);
    assert_eq!(bytes("session_shards"), 0);
    assert_eq!(
        bytes("feature_bytes"),
        shared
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
fn session_day_bytes_match_the_checkpoint_ack_install_and_shared_clock() {
    let env = Env::new("session-day-bytes");
    let source = Source::Claude;
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    let mut uploader = Flip::default();
    env.run(source, now, Some(&mut uploader));
    assert!(uploader.session_days.is_empty());

    // Change the label timestamp at pass start and hold it through send.
    // The unanswered upload keeps the receipt and leaves the pieces in the shard.
    uploader.hints = 4;
    let mut records = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"owned"})];
    records.extend(claude_turn(&env.cwd(), now.date(), 2));
    append_records(&path, &records);
    let counted = body(&records).len();
    let file = upload::ack_path(&env.state, source, &env.scope(source).scope_id);
    assert!(checkpoint::read_json::<upload::UploadAck>(&file)
        .unwrap()
        .unwrap()
        .windows
        .is_empty());
    let before = checkpoint::IO_BYTES.with(|io| io.get().1);
    env.clock.sample_clock(
        &env.state,
        OffsetDateTime::now_utc() + time::Duration::days(3),
    );
    let mut stats = env.run(source, now, Some(&mut uploader));
    env.clock.finish_source(&mut stats);
    let state = checkpoint::IO_BYTES.with(|io| io.get().1) - before;
    assert_eq!(stats.state_bytes, state);
    assert_eq!(uploader.session_days.len(), 1);

    let scope = env.scope(source);
    let records = &scope.files["session.jsonl"].parse.counts;
    assert!(!records.is_empty());
    let counts = serde_json::to_vec(records).unwrap().len() as u64;
    let final_bytes = fs::metadata(&file).unwrap().len();
    let ack = checkpoint::read_json::<upload::UploadAck>(&file)
        .unwrap()
        .unwrap();
    let posted: Value = serde_json::from_slice(&uploader.session_days[0]).unwrap();
    let u = &posted["units"][0];
    // Publish the stricter mask and ordinary ack before the reservation.
    assert_eq!(stats.windows["scopes_loaded"], 1);
    let mut prior = ack.clone();
    prior.windows.clear();
    let scratch = env.state.join("expected-ack");
    let install = checkpoint::read_json::<Value>(&install_path(&env.state, source.label()))
        .unwrap()
        .unwrap();
    let gate = &install["gate"];
    prior.id_gate = Some((
        gate["era"].as_u64(),
        gate["epoch"].as_u64().unwrap(),
        "a".into(),
    ));
    prior.ids.push((
        u["file_key"].as_str().unwrap().into(),
        u["generation"].as_u64().unwrap(),
        u["start_offset"].as_u64().unwrap(),
        u["revision"].as_u64().unwrap(),
        fs::metadata(&path).unwrap().len(),
    ));
    if u["names_withheld"] == true {
        prior.windows.insert(
            ack.windows.keys().next().unwrap().clone(),
            serde_json::from_value(json!({
                "revision":0,"answered":false,"invalid_build":null,"withheld":true,"folder":null
            }))
            .unwrap(),
        );
    }
    let reservation = prior.save(&scratch).unwrap();
    prior.ids.clear();
    prior.id_gate = None;
    prior.windows = ack.windows.clone();
    let settled = prior.save(&scratch).unwrap();
    assert_eq!(settled.frozen_uncompressed, 0);
    assert_eq!(prior.windows.len(), 1);
    assert!(ack.ids.is_empty());
    assert_eq!(settled.bytes, final_bytes);
    let packed = reservation.bytes + settled.bytes;
    let receipts = reservation.receipts_uncompressed + settled.receipts_uncompressed;
    let install = fs::metadata(install_path(&env.state, source.label()))
        .unwrap()
        .len();
    let clock = fs::metadata(env.state.join("wall-clock.json"))
        .unwrap()
        .len();
    let total = counts + receipts + install + clock;
    let line = stats.session_days(source);
    assert!(line.starts_with(&format!(
        "session_days source=Claude feature_bytes={total} counts_shared_uncompressed={counts} session_shards=0 frozen_uncompressed=0 receipts_uncompressed={receipts} install={install} clock={clock} state_bytes={state} counts_all_uncompressed={counts} ack_packed={packed} upload_cpu_ms="
    )));

    assert!(line.contains(&format!(
        " counted_bytes={counted} read_cpu_ms_est={:.3} stale_before_roll=0 stale_recount=0 held_short_prefix=0 counts=",
        counted as f64 / 2_000_000.0
    )));
    eprintln!("{line}");

    let mut off = env.run(Source::Codex, now, None);
    env.clock.finish_source(&mut off);
    assert!(off
        .session_days(Source::Codex)
        .starts_with("session_days source=Codex feature_bytes=0 "));
    env.cleanup();
}

#[test]
fn counting_off_charges_only_the_products_own_clock_writes() {
    let env = Env::new("session-day-off");
    let now = base_now();
    let mark = env.state.join("wall-clock.json");
    fs::write(&mark, br#"{"nanos":1}"#).unwrap();
    let mut ahead = OffsetDateTime::now_utc();
    for source in [Source::Claude, Source::Codex] {
        let (path, _) = write_session(&env, source, "a", now.date());
        let before = checkpoint::IO_BYTES.with(|io| io.get().1);
        // As with a hint fetch, two rises precede the locked gate sample.
        ahead += time::Duration::days(1);
        env.clock.sample_clock(&env.state, ahead);
        let first = fs::metadata(&mark).unwrap().len();
        env.clock
            .sample_clock(&env.state, ahead + time::Duration::seconds(1));
        let clock = first + fs::metadata(&mark).unwrap().len();
        let mut stats = env.run(source, now, None);
        env.clock.finish_source(&mut stats);
        let state = checkpoint::IO_BYTES.with(|io| io.get().1) - before;
        // Both synthetic products walk the same root. Isolate their inputs.
        fs::remove_file(path).unwrap();
        assert_eq!(stats.files_read, 1);
        assert_eq!(stats.session_days(source), format!(
            "session_days source={source:?} feature_bytes={clock} counts_shared_uncompressed=0 session_shards=0 frozen_uncompressed=0 receipts_uncompressed=0 install=0 clock={clock} state_bytes={state} counts_all_uncompressed=0 ack_packed=0 upload_cpu_ms=0 counted_bytes=0 read_cpu_ms_est=0.000 stale_before_roll=0 stale_recount=0 held_short_prefix=0 counts={:?}", stats.windows
        ));
    }
    env.cleanup();
}

mod roll;
