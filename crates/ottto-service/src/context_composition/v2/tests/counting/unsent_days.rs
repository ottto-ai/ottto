//! The run report's two numbers about session days that did not go out.
use super::*;

/// The numbers of the run report: days not sent, and the oldest waiting day's age.
fn reported(stats: &SourceStats) -> (Option<u64>, Option<u64>) {
    let entry = health::HealthEntry::finished("claude-code", stats, 0, base_now());
    (
        entry.session_days_not_sent,
        entry.session_days_oldest_unsent_days,
    )
}

#[test]
fn a_waiting_day_is_reported_by_its_age_and_once_when_it_is_dropped() {
    let env = Env::uninstalled("unsent-days");
    let first = base_now() - time::Duration::days(6);
    let day = |n: i64| first + time::Duration::days(n);
    let path = env.root.join("p/s1.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), first.date(), 1));
    let mut uploader = enabled();
    uploader.at = Some(first);
    env.run(Source::Claude, first, Some(&mut uploader));
    record_opening_verdict(&env, Source::Claude, &path, first, false);
    let mut pass = |n: i64| {
        uploader.at = Some(day(n));
        reported(&upload_history(
            &env,
            day(n),
            from_ref(&env.root),
            None,
            &mut uploader,
        ))
    };
    assert_eq!(pass(0), (Some(0), Some(0)));
    assert_eq!(pass(3), (Some(0), Some(3)));

    append_records(&path, &claude_turn(&env.cwd(), day(15).date(), 2));
    harvest::tests::set_fail_scope_commit(true);
    let unsaved = pass(15);
    harvest::tests::set_fail_scope_commit(false);
    assert_eq!(unsaved.0, Some(0));
    assert_eq!(pass(15), (Some(1), Some(0)));
    assert_eq!(pass(15), (Some(0), Some(0)));
    env.cleanup();
}

#[test]
fn a_pass_that_cannot_send_gives_no_age() {
    let env = Env::new("unsent-days-off");
    let stats = env.run(Source::Claude, base_now(), None);
    assert_eq!(reported(&stats), (Some(0), None));
    env.cleanup();
}
