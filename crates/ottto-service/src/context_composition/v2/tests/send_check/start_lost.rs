//! A start date that was saved and is gone: the folders it covered wait for
//! a new sign-in, and nothing else changes.
use super::*;

fn waits(stats: &SourceStats) -> bool {
    format!("{:?}", stats.windows).contains("uploads_start_lost")
}

fn receipt(env: &Env, source: Source) -> upload::UploadAck {
    let scope = env.scope(source);
    let file = upload::ack_path(&env.state, source, &scope.scope_id);
    let ack = checkpoint::read_json::<upload::UploadAck>(&file).unwrap();
    ack.expect("the folder has a receipt")
}

/// One pass of "b" on day `n`: what it sent, and whether a folder waited.
fn pass(handover: &Handover, n: i64) -> (Vec<Sent>, bool) {
    let mut pass = pass_for("b", &handover.signed_in);
    let stats = run_pass(&handover.env, handover.source, n, "device-b", &mut pass);
    (pass.sent, waits(&stats))
}

/// The saved sign-in state is gone completely, which reads like a first
/// install. A folder uploaded under the start sends nothing more: not new
/// work, not the unchanged folder, not the weekly refresh. Its receipt stays.
/// A folder first used afterwards holds no earlier day and goes.
fn a_lost_start_sends_nothing_from_a_folder_it_covered(source: Source) {
    let handover = Handover::new("start-lost", source, Some(1));
    let env = &handover.env;
    append_records(&handover.path, &handover.work(2, AFTER));
    assert_eq!(pass(&handover, 2).0.len(), 1);
    let before = receipt(env, source);
    assert!(before.destination.starts_with("device-b|from "));

    fs::remove_file(crate::backfill::backfill_state_path(&env.state)).unwrap();
    append_records(&handover.path, &handover.work(3, AFTER));
    for n in [3, 3, 12] {
        let (sent, waited) = pass(&handover, n);
        assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
        assert!(waited, "day {n}");
    }
    assert_eq!(receipt(env, source).destination, before.destination);

    let other = env.workspace.with_file_name("other");
    fs::create_dir_all(&other).unwrap();
    let other = other.to_string_lossy().into_owned();
    write_records(
        &transcript(env, source, "second"),
        &work(source, &other, 12, AGAIN),
    );
    let (sent, waited) = pass(&handover, 12);
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 12, AGAIN), (true, true));
    assert!(!sent[0].body.to_string().contains(BEFORE));
    assert!(waited, "the first folder still waits");

    // Signing in again with a new start: the folder goes on from that day.
    handover.sign_in("b", Some(12));
    append_records(&handover.path, &handover.work(13, AFTER));
    let (sent, waited) = pass(&handover, 13);
    assert!(!waited);
    assert_eq!(sent.len(), 1);
    assert!(has(&sent[0].body, 13, AFTER).0);
    for n in [0, 1, 2, 3] {
        assert!(!has(&sent[0].body, n, BEFORE).0, "day {n}");
    }
    assert!(!sent[0].body.to_string().contains(BEFORE));

    // Signing in and bringing the history along: every kept day goes.
    let brought = crate::backfill::BackfillState {
        claim_backfill_policy_full: true,
        ..Default::default()
    };
    crate::backfill::save_backfill_state(&env.state, &brought).unwrap();
    let (sent, waited) = pass(&handover, 13);
    assert!(!waited);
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
    let (sent, waited) = pass(&handover, 3);
    assert_eq!((sent.len(), waited), (0, false));

    crate::backfill::clear_prior_history_unverified(&env.state).unwrap();
    let rebuilt = crate::backfill::load_backfill_state(&env.state);
    assert_eq!(harvest::saved_start(&rebuilt, Some("b")), None);
    for n in [3, 12] {
        let (sent, waited) = pass(&handover, n);
        assert!(sent.is_empty(), "day {n}: {}", sent[0].body);
        assert!(waited, "day {n}");
    }
    handover.env.cleanup();
}

/// An account that never had a start is not held back by this: its receipts
/// name no start, and those of the account before it are for another device.
fn an_account_without_a_start_never_waits(source: Source) {
    let handover = Handover::new("start-none", source, None);
    let (sent, waited) = pass(&handover, 1);
    assert_eq!(sent.len(), 1);
    assert_eq!(has(&sent[0].body, 0, BEFORE), (true, true));
    assert!(!waited);
    append_records(&handover.path, &handover.work(2, AFTER));
    let (sent, waited) = pass(&handover, 2);
    assert_eq!((sent.len(), waited), (1, false));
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
fn claude_without_a_start_never_waits() {
    an_account_without_a_start_never_waits(Source::Claude);
}

#[test]
fn codex_without_a_start_never_waits() {
    an_account_without_a_start_never_waits(Source::Codex);
}
