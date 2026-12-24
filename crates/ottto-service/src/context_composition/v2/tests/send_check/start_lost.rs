//! A start date that was saved and is gone: the folders it covered wait for
//! a new sign-in, and nothing else changes.
use super::*;

/// How many folders waited in a pass, and how many went through the upload
/// step and were found unchanged.
fn waits(stats: &SourceStats) -> (usize, u64) {
    let waited = stats.windows.get("uploads_start_lost").copied();
    (waited.unwrap_or(0), stats.upload_unchanged)
}

fn receipt(env: &Env, source: Source) -> upload::UploadAck {
    let scope = env.scope(source);
    let file = upload::ack_path(&env.state, source, &scope.scope_id);
    let ack = checkpoint::read_json::<upload::UploadAck>(&file).unwrap();
    ack.expect("the folder has a receipt")
}

/// One pass of "b" on day `n` from `device`: what it sent, and `waits`.
fn pass_from(handover: &Handover, n: i64, device: &str) -> (Vec<Sent>, (usize, u64)) {
    let mut pass = pass_for("b", &handover.signed_in);
    let stats = run_pass(&handover.env, handover.source, n, device, &mut pass);
    (pass.sent, waits(&stats))
}

fn pass(handover: &Handover, n: i64) -> (Vec<Sent>, (usize, u64)) {
    pass_from(handover, n, "device-b")
}

/// The saved sign-in state is gone completely, which reads like a first
/// install. A folder uploaded under the start sends nothing more: not new
/// work, not the unchanged folder, not the weekly refresh. Its receipt stays
/// as it is. A folder first used afterwards holds no earlier day and goes.
fn a_lost_start_sends_nothing_from_a_folder_it_covered(source: Source) {
    let handover = Handover::new("start-lost", source, Some(1));
    let env = &handover.env;
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(pass(&handover, 2).0.len(), 1);
    let before = serde_json::to_value(receipt(env, source)).unwrap();
    assert!(before["destination"]
        .as_str()
        .is_some_and(|key| key.starts_with("device-b|from ")));

    fs::remove_file(crate::backfill::backfill_state_path(&env.state)).unwrap();
    append_records(&handover.path, &handover.work(3, AFTER));
    // Read in the pass and held at the upload; then not read, and held before
    // it is loaded; then the weekly refresh, seven days after the receipt.
    for (n, waited) in [(3, (1, 1)), (3, (1, 0)), (9, (1, 0))] {
        let (sent, counted) = pass(&handover, n);
        assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
        assert_eq!(counted, waited, "day {n}");
    }
    assert_eq!(serde_json::to_value(receipt(env, source)).unwrap(), before);

    let other = env.workspace.with_file_name("other");
    fs::create_dir_all(&other).unwrap();
    let other = other.to_string_lossy().into_owned();
    write_records(
        &transcript(env, source, "second"),
        &work(source, &other, 12, AGAIN),
    );
    let (sent, counted) = pass(&handover, 12);
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 12, AGAIN), (true, true));
    assert!(!sent[0].body.to_string().contains(BEFORE));
    assert_eq!(counted.0, 1, "the first folder still waits");

    // The saved state put back from an older copy that says "bring the
    // history", with the same connection: nothing saved beside the receipt
    // opens the hold.
    let brought = crate::backfill::BackfillState {
        claim_backfill_policy_full: true,
        ..Default::default()
    };
    crate::backfill::save_backfill_state(&env.state, &brought).unwrap();
    let (sent, counted) = pass(&handover, 12);
    assert!(sent.is_empty(), "{}", sent[0].body);
    assert_eq!(counted.0, 1);

    // A new sign-in uploads to a destination of its own. Starting fresh, the
    // folder goes on from the new start.
    handover.sign_in("b", Some(12));
    append_records(&handover.path, &handover.work(13, AFTER));
    let (sent, counted) = pass_from(&handover, 13, "device-c");
    assert_eq!(counted.0, 0);
    assert!(sent.iter().any(|sent| has(&sent.body, 13, AFTER).0));
    for sent in &sent {
        for n in [0, 1, 2, 3] {
            assert!(!has(&sent.body, n, BEFORE).0, "day {n}");
        }
        assert!(!sent.body.to_string().contains(BEFORE));
    }

    // Bringing the history along, again on its own destination: every kept
    // day goes.
    crate::backfill::save_backfill_state(&env.state, &brought).unwrap();
    let (sent, counted) = pass_from(&handover, 13, "device-d");
    assert_eq!(counted.0, 0);
    assert!(sent
        .iter()
        .any(|sent| has(&sent.body, 0, BEFORE) == (true, true)));
    handover.env.cleanup();
}

/// The saved sign-in state is damaged, then rebuilt without its start (as
/// after the next completed scan): the folder waits through both.
fn a_start_lost_in_a_rebuild_sends_nothing_either(source: Source) {
    let handover = Handover::new("start-damaged", source, Some(1));
    let env = &handover.env;
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(pass(&handover, 2).0.len(), 1);

    fs::write(
        crate::backfill::backfill_state_path(&env.state),
        b"{ not json",
    )
    .unwrap();
    append_records(&handover.path, &handover.work(3, AFTER));
    // Unclear: no day is reached, and nothing is counted as waiting yet.
    let (sent, counted) = pass(&handover, 3);
    assert_eq!((sent.len(), counted.0), (0, 0));

    crate::backfill::clear_prior_history_unverified(&env.state).unwrap();
    let rebuilt = crate::backfill::load_backfill_state(&env.state);
    assert_eq!(harvest::saved_start(&rebuilt, Some("b")), None);
    for n in [3, 9] {
        let (sent, counted) = pass(&handover, n);
        assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
        assert_eq!(counted.0, 1, "day {n}");
    }
    handover.env.cleanup();
}

/// The saved state turns into a link to nothing, which a pass reads as a
/// start that cannot be read: no folder is looked at. Then the link is gone
/// too, which reads as nothing saved: the receipt holds the folder. No step
/// lets an earlier day go, and the receipt stays as it is.
fn a_start_unreadable_and_then_gone_sends_nothing(source: Source) {
    let handover = Handover::new("start-link-gone", source, Some(1));
    let env = &handover.env;
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(pass(&handover, 2).0.len(), 1);
    let before = serde_json::to_value(receipt(env, source)).unwrap();

    let saved = crate::backfill::backfill_state_path(&env.state);
    fs::remove_file(&saved).unwrap();
    std::os::unix::fs::symlink(env.state.join("unmounted"), &saved).unwrap();
    append_records(&handover.path, &handover.work(3, AFTER));
    let (sent, counted) = pass(&handover, 3);
    assert_eq!((sent.len(), counted.0), (0, 0), "unclear: not waiting yet");

    fs::remove_file(&saved).unwrap();
    for n in [3, 9] {
        let (sent, counted) = pass(&handover, n);
        assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
        assert_eq!(counted.0, 1, "day {n}");
    }
    assert_eq!(serde_json::to_value(receipt(env, source)).unwrap(), before);
    handover.env.cleanup();
}

/// Two at once: the start is gone and another account signs in. A pass that
/// still holds the earlier sign-in sends nothing and leaves the receipt. The
/// new account, on a connection of its own, gets only its own days.
fn a_lost_start_and_an_account_change_send_nothing_old(source: Source) {
    let handover = Handover::new("start-lost-switch", source, Some(1));
    let env = &handover.env;
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(pass(&handover, 2).0.len(), 1);
    let before = serde_json::to_value(receipt(env, source)).unwrap();

    fs::remove_file(crate::backfill::backfill_state_path(&env.state)).unwrap();
    append_records(&handover.path, &handover.work(3, AFTER));
    window_upload::tests::change_account(&env.state);
    handover.signed_in.set("c");
    let (sent, _) = pass(&handover, 3);
    assert!(sent.is_empty(), "{}", sent[0].body);
    assert_eq!(serde_json::to_value(receipt(env, source)).unwrap(), before);

    // "c" starts at noon of day 3: its first day is day 4.
    save_start(env, "c", Some(3));
    append_records(&handover.path, &handover.work(4, AGAIN));
    let sent = handover.pass(4, "c", "device-c");
    assert!(sent.iter().any(|sent| has(&sent.body, 4, AGAIN).0));
    for sent in &sent {
        for n in [0, 1, 2, 3] {
            assert!(!has(&sent.body, n, BEFORE).0, "day {n}");
        }
        for word in [BEFORE, AFTER] {
            assert!(!sent.body.to_string().contains(word), "{word}");
        }
    }
    handover.env.cleanup();
}

/// One pass of "b" on day `n` that does not learn from which day names go.
fn waiting_pass(handover: &Handover, n: i64) -> SourceStats {
    let mut pass = pass_for("b", &handover.signed_in);
    pass.names_first = None;
    let stats = run_pass(&handover.env, handover.source, n, "device-b", &mut pass);
    assert_eq!(pass.attempts, 0, "day {n}");
    assert_eq!(stats.windows["uploads_wait_labels_time"], 1);
    assert_eq!(stats.windows.get("starts_not_noted"), None);
    assert_eq!(stats.uploads_start_lost, None, "folders not checked");
    stats
}

/// The account has a start, and for several passes the server does not say
/// from which day names go, so nothing is sent. The start lost then holds the
/// folder as it does after an upload, also one without work since the start.
fn a_start_lost_while_names_wait_sends_nothing(source: Source) {
    for used_since in [true, false] {
        let handover = Handover::new("start-lost-waiting", source, Some(1));
        let env = &handover.env;
        for n in [2, 3, 4] {
            if used_since {
                append_records(&handover.path, &handover.work(n, AFTER));
            }
            waiting_pass(&handover, n);
        }
        let noted = receipt(env, source);
        assert!(noted.destination.starts_with("device-b|from "));
        assert_eq!((noted.generation, noted.posted_at), (0, 0));

        fs::remove_file(crate::backfill::backfill_state_path(&env.state)).unwrap();
        waiting_pass(&handover, 4);
        for n in [5, 13] {
            let (sent, counted) = pass(&handover, n);
            assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
            assert_eq!(counted.0, 1, "day {n}");
        }
        assert_eq!(receipt(env, source).destination, noted.destination);
        handover.env.cleanup();
    }
}

/// The start is noted for each folder as it is read, so a waiting pass that
/// is cut short after one folder leaves it noted. A folder no pass read since
/// the account came is noted too.
fn a_waiting_pass_notes_the_start_at_once(source: Source) {
    let handover = Handover::new("start-noted-at-once", source, Some(1));
    let env = &handover.env;
    let scope = env.scope(source);
    let file = upload::ack_path(&env.state, source, &scope.scope_id);
    let earlier = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    assert_eq!(earlier["destination"], json!("device-a"));
    let noted = || {
        receipt(env, source)
            .destination
            .starts_with("device-b|from ")
    };

    harvest::tests::set_crash_after(Some(1));
    let mut cut = pass_for("b", &handover.signed_in);
    cut.names_first = None;
    let stats = run_pass(env, source, 2, "device-b", &mut cut);
    harvest::tests::set_crash_after(None);
    assert_eq!(stats.scopes_committed, 1);
    assert_eq!(stats.uploads_start_lost, None);
    assert!(noted(), "cut short");
    waiting_pass(&handover, 2);

    // Nothing new in the folder, and the receipt is the earlier account's.
    checkpoint::write_json(&file, &earlier).unwrap();
    assert_eq!(waiting_pass(&handover, 2).scopes_committed, 0);
    assert!(noted(), "not read");

    fs::remove_file(crate::backfill::backfill_state_path(&env.state)).unwrap();
    let (sent, counted) = pass(&handover, 3);
    assert_eq!((sent.len(), counted.0), (0, 1));
    handover.env.cleanup();
}

/// The note keeps a receipt's session-day entries, changes nothing on a
/// receipt of the same start, and is only for an account that has one.
#[test]
fn a_noted_start_keeps_the_rest_of_the_receipt() {
    let dir = crate::test_scratch::ScratchDir::new("start-note");
    let path = dir.join("folder.upload.json");
    let earlier = upload::UploadAck {
        windows: [("synthetic".into(), Default::default())].into(),
        generation: 4,
        destination: "device-a".into(),
        ..Default::default()
    };
    earlier.save(&path).unwrap();
    let saved = || {
        let ack = checkpoint::read_json::<upload::UploadAck>(&path).unwrap();
        let ack = ack.unwrap();
        (ack.destination, ack.generation, ack.windows.len())
    };
    let mut pass = pass_for("b", &Rc::new(Cell::new("b")));
    let mut target = UploadTarget {
        uploader: &mut pass,
        machine_id: "machine-test",
        destination: "device-b",
        policy: Default::default(),
        details_enabled: true,
        names_withheld: true,
        names_first: None,
        start: None,
    };
    upload::note_start(&path, &target).unwrap();
    assert_eq!(saved(), ("device-a".into(), 4, 1));
    target.start = Some(20_000);
    upload::note_start(&path, &target).unwrap();
    assert_eq!(saved(), ("device-b|from 20000".into(), 0, 1));
    let sent = upload::UploadAck {
        destination: target.receipt_key(),
        ..earlier
    };
    sent.save(&path).unwrap();
    upload::note_start(&path, &target).unwrap();
    assert_eq!(saved(), ("device-b|from 20000".into(), 4, 1));
}

/// With the start still there, the first pass that learns the day sends every
/// day since the start, once, and no earlier one.
fn waiting_for_names_loses_no_day(source: Source) {
    let handover = Handover::new("start-names-wait", source, Some(1));
    for n in [2, 3] {
        append_records(&handover.path, &handover.work(n, AFTER));
        waiting_pass(&handover, n);
    }
    let (sent, counted) = pass(&handover, 3);
    assert_eq!((sent.len(), counted.0), (1, 0));
    for n in [2, 3] {
        assert_eq!(has(&sent[0].body, n, AFTER), (true, true), "day {n}");
    }
    for n in [0, 1] {
        assert!(!has(&sent[0].body, n, BEFORE).0, "day {n}");
    }
    assert!(!sent[0].body.to_string().contains(BEFORE));
    assert!(pass(&handover, 3).0.is_empty(), "sent once");
    handover.env.cleanup();
}

/// A receipt's first day with names that is no day counts as not known. The
/// start the same receipt names still holds the folder.
fn a_damaged_names_day_hides_no_start(source: Source) {
    let deep = (0..130).fold(json!(3), |inner, _| json!([inner]));
    for damaged in [json!("2026-12-24"), json!(1u64 << 40), deep] {
        let handover = Handover::new("start-names-damaged", source, Some(1));
        let env = &handover.env;
        append_records(&handover.path, &handover.work(2, AFTER));
        assert_eq!(pass(&handover, 2).0.len(), 1);
        let scope = env.scope(source);
        let file = upload::ack_path(&env.state, source, &scope.scope_id);
        let damage = || {
            let ack = receipt(env, source);
            let mut saved = serde_json::to_value(ack).unwrap();
            saved["names_from"] = damaged.clone();
            checkpoint::write_json(&file, &saved).unwrap();
            assert_eq!(receipt(env, source).names_from, None);
        };
        damage();
        // Not known: the pass looks again, finds the rows it sent, and mends it.
        assert!(pass(&handover, 2).0.is_empty());
        assert_eq!(receipt(env, source).names_from, Some(upload::ALL_DAYS));

        damage();
        fs::remove_file(crate::backfill::backfill_state_path(&env.state)).unwrap();
        let (sent, counted) = pass(&handover, 3);
        assert!(sent.is_empty(), "{damaged}: {}", sent[0].body);
        assert_eq!(counted.0, 1);
        handover.env.cleanup();
    }
}

/// The run health report says how many folders wait, 0 included. A pass that
/// did not look at every folder, because the start is unclear or its first
/// day has not come, reports no number.
fn the_report_counts_the_folders_that_wait(source: Source) {
    let handover = Handover::new("start-lost-report", source, Some(1));
    let env = &handover.env;
    let reported = |n| {
        let mut pass = pass_for("b", &handover.signed_in);
        let stats = run_pass(env, source, n, "device-b", &mut pass);
        let entry = health::HealthEntry::finished("agent", &stats, 0, day(n));
        let worker = health::WorkerCounts::default();
        let body = health::body(&entry, day_of(day(n).date()), "m", worker).unwrap();
        body.get("uploads_start_lost").cloned()
    };
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(reported(2), Some(json!(0)));

    let saved = crate::backfill::backfill_state_path(&env.state);
    fs::write(&saved, b"{ not json").unwrap();
    assert_eq!(reported(3), None, "an unclear start");

    fs::remove_file(&saved).unwrap();
    append_records(&handover.path, &handover.work(3, AFTER));
    // Held after it was read, then held without being read. Each run counts
    // from zero, and the folder once.
    for _ in 0..2 {
        assert_eq!(reported(3), Some(json!(1)));
    }

    save_start(env, "b", Some(5));
    assert_eq!(reported(4), None, "before the first day");
    handover.env.cleanup();
}

/// An account that never had a start is not held back by this: its receipts
/// name no start, and those of the account before it are for another device.
fn an_account_without_a_start_never_waits(source: Source) {
    let handover = Handover::new("start-none", source, None);
    let (sent, counted) = pass(&handover, 1);
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 0, BEFORE), (true, true));
    assert_eq!(counted.0, 0);
    append_records(&handover.path, &handover.work(2, AFTER));
    let (sent, counted) = pass(&handover, 2);
    assert_eq!((sent.len(), counted.0), (1, 0));
    handover.env.cleanup();
}

#[test]
fn claude_sends_nothing_from_a_folder_whose_start_was_lost() {
    a_lost_start_sends_nothing_from_a_folder_it_covered(Source::Claude);
}

#[test]
fn codex_sends_nothing_from_a_folder_whose_start_was_lost() {
    a_lost_start_sends_nothing_from_a_folder_it_covered(Source::Codex);
}

#[test]
fn claude_sends_nothing_after_a_rebuild_lost_the_start() {
    a_start_lost_in_a_rebuild_sends_nothing_either(Source::Claude);
}

#[test]
fn codex_sends_nothing_after_a_rebuild_lost_the_start() {
    a_start_lost_in_a_rebuild_sends_nothing_either(Source::Codex);
}

#[test]
fn claude_sends_nothing_when_the_start_is_unreadable_and_then_gone() {
    a_start_unreadable_and_then_gone_sends_nothing(Source::Claude);
}

#[test]
fn codex_sends_nothing_when_the_start_is_unreadable_and_then_gone() {
    a_start_unreadable_and_then_gone_sends_nothing(Source::Codex);
}

#[test]
fn claude_sends_nothing_old_when_the_start_is_lost_and_the_account_changes() {
    a_lost_start_and_an_account_change_send_nothing_old(Source::Claude);
}

#[test]
fn codex_sends_nothing_old_when_the_start_is_lost_and_the_account_changes() {
    a_lost_start_and_an_account_change_send_nothing_old(Source::Codex);
}

#[test]
fn claude_without_a_start_never_waits() {
    an_account_without_a_start_never_waits(Source::Claude);
}

#[test]
fn codex_without_a_start_never_waits() {
    an_account_without_a_start_never_waits(Source::Codex);
}

#[test]
fn claude_sends_nothing_when_the_start_is_lost_while_names_wait() {
    a_start_lost_while_names_wait_sends_nothing(Source::Claude);
}

#[test]
fn codex_sends_nothing_when_the_start_is_lost_while_names_wait() {
    a_start_lost_while_names_wait_sends_nothing(Source::Codex);
}

#[test]
fn claude_loses_no_day_while_names_wait() {
    waiting_for_names_loses_no_day(Source::Claude);
}

#[test]
fn codex_loses_no_day_while_names_wait() {
    waiting_for_names_loses_no_day(Source::Codex);
}

#[test]
fn claude_keeps_the_start_when_the_names_day_is_damaged() {
    a_damaged_names_day_hides_no_start(Source::Claude);
}

#[test]
fn codex_keeps_the_start_when_the_names_day_is_damaged() {
    a_damaged_names_day_hides_no_start(Source::Codex);
}

#[test]
fn claude_notes_the_start_at_once_while_names_wait() {
    a_waiting_pass_notes_the_start_at_once(Source::Claude);
}

#[test]
fn codex_notes_the_start_at_once_while_names_wait() {
    a_waiting_pass_notes_the_start_at_once(Source::Codex);
}

#[test]
fn claude_reports_how_many_folders_wait() {
    the_report_counts_the_folders_that_wait(Source::Claude);
}

#[test]
fn codex_reports_how_many_folders_wait() {
    the_report_counts_the_folders_that_wait(Source::Codex);
}
