//! A folder that starts over: the first day its lists name, and the start
//! its receipt goes on naming.
use super::*;

fn first() -> Day {
    day_of(day(2).date())
}

/// One pass of "b" on day `n`: what it sent, and how many folders waited.
fn pass(handover: &Handover, n: i64) -> (Vec<Sent>, usize, SourceStats) {
    let mut pass = pass_for("b", &handover.signed_in);
    pass.names = DailyNames::From(first());
    let stats = run_pass(&handover.env, handover.source, n, "device-b", &mut pass);
    let waited = stats.windows.get("uploads_start_lost").copied();
    (pass.sent, waited.unwrap_or(0), stats)
}

fn work_on(handover: &Handover, n: i64) {
    append_records(&handover.path, &handover.work(n, AFTER));
}

fn lose_start(handover: &Handover) {
    fs::remove_file(crate::backfill::backfill_state_path(&handover.env.state)).unwrap();
}

fn receipt_path(handover: &Handover) -> PathBuf {
    let scope = handover.env.scope(handover.source);
    upload::ack_path(&handover.env.state, handover.source, &scope.scope_id)
}

/// The receipt names the start, and holds nothing from before.
fn assert_receives_nothing(handover: &Handover) {
    let ack = checkpoint::read_json::<upload::UploadAck>(&receipt_path(handover)).unwrap();
    let ack = ack.expect("the receipt stays");
    assert_eq!(ack.destination, format!("device-b|from {}", first()));
    assert_eq!((ack.generation, ack.posted_at), (0, 0));
    assert!(ack.windows.is_empty());
}

/// The app has no record of the folder any more, only its receipt.
fn leave_only_the_receipt(handover: &Handover) {
    let (env, source) = (&handover.env, handover.source);
    let (id, receipt) = (env.scope(source).scope_id, receipt_path(handover));
    for file in scope::scope_files(&scope_path(&env.state, source, &id)) {
        if file != receipt {
            fs::remove_file(file).unwrap();
        }
    }
    let mut index = read_index(&env.state, source);
    index.scope_generations.remove(&id);
    index.files.clear();
    checkpoint::write_json(&harvest::index_path(&env.state, source), &index).unwrap();
}

/// The folder's saved state is damaged on day `n`: it starts over the next day.
/// What it sends that day.
fn start_over(handover: &Handover, n: i64) -> Vec<Sent> {
    let (env, source) = (&handover.env, handover.source);
    let manifest = scope_path(&env.state, source, &env.scope(source).scope_id);
    damage_scope_state(&manifest, "bad_manifest");
    work_on(handover, n);
    let (sent, _, stats) = pass(handover, n);
    assert_eq!((sent.len(), stats.scopes_quarantined), (0, 1));
    pass(handover, n + 1).0
}

/// Under a start, the lists name the later of the start and the day the
/// folder started over, and only the new work goes.
fn a_start_names_the_day_it_started_over(source: Source) {
    let handover = Handover::new("lists-start", source, Some(1));
    work_on(&handover, 2);
    let sent = pass(&handover, 2).0;
    assert_eq!(sent[0].body["history_reset_at"], ymd(2));
    assert!(start_over(&handover, 3).is_empty());
    work_on(&handover, 4);
    let sent = pass(&handover, 4).0;
    assert_eq!(sent.len(), 1);
    let body = &sent[0].body;
    assert_eq!(body["history_reset_at"], ymd(3));
    let days = body["daily_aggregates"].as_array().unwrap();
    assert!(days.iter().all(|row| row["date"] == ymd(4)), "{body}");
    assert!(has(body, 4, AFTER).0, "{body}");
    assert!(pass(&handover, 4).0.is_empty());
    handover.env.cleanup();
}

/// A folder whose start is lost goes on waiting after it starts over.
fn a_lost_start_still_shows_after_starting_over(source: Source) {
    let handover = Handover::new("lists-damaged", source, Some(1));
    work_on(&handover, 2);
    assert_eq!(pass(&handover, 2).0.len(), 1);
    lose_start(&handover);
    assert!(start_over(&handover, 3).is_empty());
    work_on(&handover, 4);
    let (sent, waited, _) = pass(&handover, 4);
    assert_eq!((sent.len(), waited), (0, 1));
    assert_receives_nothing(&handover);
    handover.env.cleanup();
}

/// A receipt that cannot be read holds nothing back: it is moved aside, and
/// the folder goes on without a first day.
fn an_unreadable_receipt_is_moved_aside(source: Source) {
    let handover = Handover::new("lists-unreadable", source, Some(1));
    work_on(&handover, 2);
    assert_eq!(pass(&handover, 2).0.len(), 1);
    lose_start(&handover);
    let receipt = receipt_path(&handover);
    fs::remove_file(&receipt).unwrap();
    fs::create_dir(&receipt).unwrap();
    start_over(&handover, 3);
    work_on(&handover, 4);
    let sent = pass(&handover, 4).0;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].body.get("history_reset_at"), None);
    handover.env.cleanup();
}

/// A lost start also shows in a folder of which only the receipt is left, and
/// which is read as a new one.
fn a_lost_start_still_shows_in_a_folder_read_as_new(source: Source) {
    let handover = Handover::new("lists-new", source, Some(1));
    work_on(&handover, 2);
    assert_eq!(pass(&handover, 2).0.len(), 1);
    lose_start(&handover);
    leave_only_the_receipt(&handover);
    work_on(&handover, 3);
    let (sent, waited, _) = pass(&handover, 3);
    assert_eq!((sent.len(), waited), (0, 1));
    assert_receives_nothing(&handover);
    let read = total_tokens(&handover.env.scope(source).agg);
    assert!(read > 0);
    handover.env.cleanup();
}

/// While the receipt cannot be saved, the folder stops. The old receipt never
/// counts for what is read again: the next pass sends every day of it.
#[test]
fn a_receipt_that_cannot_be_saved_stops_its_folder() {
    let handover = Handover::new("lists-unsaved", Source::Codex, Some(1));
    work_on(&handover, 2);
    assert_eq!(pass(&handover, 2).0.len(), 1);
    leave_only_the_receipt(&handover);
    work_on(&handover, 3);
    window_upload::tests::marker::FAIL_ACK.set(true);
    let (sent, _, stats) = pass(&handover, 3);
    assert_eq!((sent.len(), stats.scopes_failed), (0, 1));

    let sent = pass(&handover, 3).0;
    assert_eq!(sent.len(), 1);
    let days = [0, 1, 2, 3].map(|n| has(&sent[0].body, n, AFTER).0);
    assert_eq!(days, [false, false, true, true]);
    assert!(pass(&handover, 3).0.is_empty());
    handover.env.cleanup();
}

fn ymd(n: i64) -> String {
    upload::ymd(day_of(day(n).date()))
}

#[test]
fn claude_names_the_day_it_started_over() {
    a_start_names_the_day_it_started_over(Source::Claude);
}

#[test]
fn codex_names_the_day_it_started_over() {
    a_start_names_the_day_it_started_over(Source::Codex);
}

#[test]
fn claude_waits_after_starting_over() {
    a_lost_start_still_shows_after_starting_over(Source::Claude);
}

#[test]
fn codex_waits_after_starting_over() {
    a_lost_start_still_shows_after_starting_over(Source::Codex);
}

#[test]
fn claude_goes_on_without_a_readable_receipt() {
    an_unreadable_receipt_is_moved_aside(Source::Claude);
}

#[test]
fn codex_goes_on_without_a_readable_receipt() {
    an_unreadable_receipt_is_moved_aside(Source::Codex);
}

#[test]
fn claude_waits_when_read_as_new() {
    a_lost_start_still_shows_in_a_folder_read_as_new(Source::Claude);
}

#[test]
fn codex_waits_when_read_as_new() {
    a_lost_start_still_shows_in_a_folder_read_as_new(Source::Codex);
}
