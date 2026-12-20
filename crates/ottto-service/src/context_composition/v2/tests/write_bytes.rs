//! Session-day write accounting across source passes.
use super::counting::Flip;
use super::*;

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
    // The unanswered upload leaves the frozen projection on disk.
    uploader.hints = 4;
    let mut records = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"owned"})];
    records.extend(claude_turn(&env.cwd(), now.date(), 2));
    append_records(&path, &records);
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
    let file = upload::ack_path(&env.state, source, &scope.scope_id);
    let packed = fs::metadata(&file).unwrap().len();
    let ack = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    let windows = &ack["windows"];
    let receipt = windows.as_object().unwrap().values().next().unwrap();
    assert_eq!(receipt["frozen"].as_array().unwrap().len(), 1);
    let frozen = serde_json::to_vec(&receipt["frozen"]).unwrap().len() as u64;
    let receipts = serde_json::to_vec(windows).unwrap().len() as u64 - frozen;
    let install = fs::metadata(install_path(&env.state, source.label()))
        .unwrap()
        .len();
    let clock = fs::metadata(env.state.join("wall-clock.json"))
        .unwrap()
        .len();
    let total = counts + frozen + receipts + install + clock;
    let line = stats.session_days(source);
    assert_eq!(line, format!(
        "session_days source=Claude feature_bytes={total} counts_shared_uncompressed={counts} session_shards=0 frozen_uncompressed={frozen} receipts_uncompressed={receipts} install={install} clock={clock} state_bytes={state} counts_all_uncompressed={counts} ack_packed={packed} counts={:?}", stats.windows
    ));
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
            "session_days source={source:?} feature_bytes={clock} counts_shared_uncompressed=0 session_shards=0 frozen_uncompressed=0 receipts_uncompressed=0 install=0 clock={clock} state_bytes={state} counts_all_uncompressed=0 ack_packed=0 counts={:?}", stats.windows
        ));
    }
    env.cleanup();
}
