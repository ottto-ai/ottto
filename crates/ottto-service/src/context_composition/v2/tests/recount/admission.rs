//! A saved selection cannot authorize a new read or post.

use super::*;

#[test]
fn a_receipt_that_remembers_a_lost_start_holds_both_repair_and_recount() {
    for repair in [false, true] {
        let mut c = Case::new("recount-lost-start");
        if repair {
            c.behind();
        } else {
            c.reset_selection();
        }
        let path = upload::ack_path(&c.env.state, SOURCE, &c.env.scope(SOURCE).scope_id);
        let mut ack = checkpoint::read_json::<upload::UploadAck>(&path)
            .unwrap()
            .unwrap();
        ack.destination = format!(
            "device|machine|api|from {}",
            day_of(midnight(c.first).date())
        );
        ack.save(&path).unwrap();

        let before = checkpoint::TRANSCRIPT_BYTES.get();
        let line = c.step();
        assert!(line.contains("reads=0 posts=0"));
        assert!(line.contains("start_unclear=1"));
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), before);
        assert_eq!(c.entry()["tries"], 0);
        assert_eq!(c.generation(), c.live);
        assert!(c.server.marked.is_empty() && c.server.posts.is_empty());

        let start = Some(day_of(midnight(c.first).date()));
        let line = c.server.step(&c.env, SOURCE, start, &mut None).unwrap();
        assert!(line.contains("done=1 "));
        assert_eq!(c.server.marked.len(), usize::from(!repair));
        assert_eq!(c.server.posts.len(), 1);
        c.env.cleanup();
    }
}

#[test]
fn a_pause_stops_before_the_read_the_marks_and_the_post() {
    // The three times a file asks: before its read, its marks and its post.
    for pause in 1..=3 {
        let mut c = Case::fresh(1);
        let marker = scope_path(&c.env.state, SOURCE, &c.env.scope(SOURCE).scope_id)
            .with_extension("committed");
        let before = fs::read(&marker).unwrap();
        let bytes = checkpoint::TRANSCRIPT_BYTES.get();
        c.server.asked.set(0);
        c.server.pause_at = Some(pause);
        let line = c.step();
        assert!(line.contains("recount_stopped"));
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get() > bytes, pause > 1);
        assert_eq!(c.entry()["tries"], usize::from(pause > 1));
        assert_eq!(c.entry()["posted_day"].is_null(), pause < 3);
        assert_eq!(fs::read(&marker).unwrap() == before, pause < 3);
        assert!(c.server.marked.is_empty() && c.server.posts.is_empty());
        assert_eq!(c.generation(), c.live);
        c.server.pause_at = None;
        assert!(c.step().contains("done=1 "));
        assert_eq!(c.server.marked.len(), 1);
        c.env.cleanup();
    }
}

#[test]
fn no_path_sends_a_recount_body_without_the_servers_request() {
    for (field, withdraw) in [(None, false), (Some(0), false), (Some(0), true)] {
        let mut hint = json!({
            "source":"claude_code", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z",
            "context_composition_session_days_contract":"context_composition_session_days:v2",
            "session_days_token_types_ok":1
        });
        if let Some(days) = field {
            hint["session_days_recount_days"] = json!(days);
        }
        let days = crate::snapshot_client::decode_activity_hint(hint)
            .unwrap()
            .session_days_recount_days;
        assert_eq!(days, 0);

        let mut c = Case::fresh(1);
        if withdraw {
            c.server.seconds = 300;
            assert!(c.step().contains("todo=1 "));
            c.server.seconds = 600;
            assert_eq!(c.entry()["tries"], 0);
        }
        c.server.days = days;
        assert_eq!(c.grow(c.first + 1, 2).windows["stored"], 1);
        let line = c.server.step(&c.env, SOURCE, None, &mut None);
        assert_eq!(line.is_some(), withdraw);
        if withdraw {
            assert_eq!(c.entry()["tries"], 0);
        }
        assert_eq!(c.generation(), c.live);
        assert!(!c.server.posts.is_empty());
        assert!(c.server.marked.is_empty());
        c.env.cleanup();

        // A stale answer still calls for a repair of a previous lost post.
        let mut c = Case::new("recount-unasked");
        c.server.days = days;
        assert_eq!(c.grow(c.first + 1, 2).windows["stale"], 1);
        c.server.posts.clear();
        assert!(c
            .step()
            .contains("repaired=1 watched=0 behind=0 reads=1 posts=0"));
        assert_eq!(c.server.posts.len(), 2);
        assert!(c.server.marked.is_empty());
        c.env.cleanup();
    }

    // A refresh during repair delivery can withdraw the request in this very
    // step, or a permission that the next group would still have used.
    let withdrawals: [fn(&mut Server); 3] = [
        |s| s.days = 0,
        |s| s.skills_cache = false,
        |s| s.instruction_paths = false,
    ];
    for withdraw in withdrawals {
        let mut c = Case::new("recount-withdraw");
        c.behind();
        let other = window_upload::file_key(&c.sibling());
        c.change(|j, _| j["files"][&other] = json!({"tries":0}));
        c.server.skills_cache = true;
        c.server.instruction_paths = true;
        c.server.withdraw_after_hint = Some(withdraw);
        let line = c.step();
        assert!(line.contains("todo=1 done=1 repaired=1 watched=0 behind=0 reads=1 posts=0"));
        assert_eq!(c.saved()["files"][&other]["tries"], 0);
        assert_eq!(c.server.posts.len(), 1);
        assert!(c.server.marked.is_empty());
        c.env.cleanup();
    }
}

#[test]
fn a_recount_withdrawn_halfway_keeps_each_file_whole_and_resumes_when_asked_again() {
    let mut c = Case::fresh(1);
    let other = c.sibling();
    c.server.seconds = 300;
    assert!(c.step().contains("todo=2 "));
    c.server.seconds = 600;
    let tomorrow = c.server.day + 1;
    c.change(|j, k| j["files"][k]["wait_until"] = json!(tomorrow));
    let served = c.server.served.clone();
    let saved = |c: &Case, key: &str| json!(c.env.scope(SOURCE).files[key].parse.counts);
    let (kept, before) = (saved(&c, &c.key), saved(&c, &other));

    let line = c.step();
    assert!(line.contains("todo=1 done=1 "));
    assert!(line.contains(r#""held_days": 1"#));
    let done = saved(&c, &other);
    assert_ne!(done, before);

    // Not asked: the finished file keeps its new count, the other its old one.
    c.server.day = tomorrow;
    c.server.days = 0;
    for _ in 0..2 {
        let line = c.step();
        assert!(line.contains("todo=1 done=1 "));
        assert!(line.contains("reads=0 posts=0"));
    }
    assert_eq!(saved(&c, &other), done);
    assert_eq!(saved(&c, &c.key), kept);
    assert_eq!(c.server.served, served);
    assert_eq!(c.server.marked.len(), 1);

    c.server.days = 14;
    let line = c.step();
    assert!(line.contains("todo=0 done=2 "));
    assert!(line.contains("reads=1 posts=1"));
    assert_eq!(saved(&c, &other), done);
    assert!(c.generation() > c.live);
    assert_eq!(c.server.marked.len(), 2);
    c.env.cleanup();
}

#[test]
fn a_file_that_waits_says_why_and_spends_no_try() {
    let mut c = Case::fresh(1);
    // Choose the file first: a pin that already waits is not chosen at all.
    c.server.seconds = 300;
    assert!(c.step().contains("todo=1 "));
    c.server.seconds = 600;
    let mut index = read_index(&c.env.state, SOURCE);
    index.files.get_mut(&c.key).unwrap().waiting = true;
    checkpoint::write_json(&harvest::index_path(&c.env.state, SOURCE), &index).unwrap();
    let line = c.step();
    assert!(line.contains("todo=1 done=0 "));
    assert!(line.contains("reads=0 posts=0"));
    assert!(line.contains(r#""held_full_read": 1"#));
    assert_eq!(c.entry()["tries"], 0);
    assert!(c.server.marked.is_empty());
    c.env.cleanup();
}
