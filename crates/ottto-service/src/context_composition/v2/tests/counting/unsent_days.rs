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
fn a_waiting_day_is_reported_by_its_age_until_it_is_answered() {
    let env = Env::uninstalled("unsent-days");
    let first = base_now() - time::Duration::days(6);
    let path = env.root.join("p/s1.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), first.date(), 1));
    let mut uploader = enabled();
    uploader.at = Some(first);
    env.run(Source::Claude, first, Some(&mut uploader));
    record_opening_verdict(&env, Source::Claude, &path, first, false);
    for (days, accept, age) in [(0, false, None), (3, false, Some(3)), (4, true, Some(0))] {
        let now = first + time::Duration::days(days);
        uploader.at = Some(now);
        uploader.accept = accept;
        let stats = upload_history(&env, now, from_ref(&env.root), None, &mut uploader);
        assert_eq!(reported(&stats), (Some(0), age), "{days}");
    }
    assert_eq!(uploader.session_days.len(), 3);
    env.cleanup();
}

#[test]
fn a_pass_that_cannot_send_gives_no_age() {
    let env = Env::new("unsent-days-off");
    let stats = env.run(Source::Claude, base_now(), None);
    assert_eq!(reported(&stats), (Some(0), None));
    env.cleanup();
}
