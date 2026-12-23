//! What the gate keeps from the times of the answers it was given.
use super::*;

/// An answer older than one already seen for the account is marked: the
/// daily upload then treats the labels switch time as unknown.
#[test]
fn an_older_answer_is_marked_stale() {
    let mut gate = Gate::default();
    gate.observe(hint("a", 12), 1);
    assert!(!gate.stale_hint);
    gate.observe(hint("a", 11), 2);
    assert!(gate.stale_hint);
}

/// An answer that names no account is still compared with the times seen, and
/// gives the server's day.
#[test]
fn an_answer_without_an_account_is_compared_too() {
    let nanos = |day: i64| day * DAY * 1_000_000;
    let epoch =
        crate::context_composition::v2::aggregate::day_of(OffsetDateTime::UNIX_EPOCH.date());
    let mut gate = Gate::default();
    gate.observe(hint("a", 12), 1);
    gate.answered(None);
    assert_eq!((gate.stale_hint, gate.names_through), (false, None));
    gate.answered(Some(nanos(12)));
    assert_eq!(
        (gate.stale_hint, gate.names_through),
        (false, Some(12 + epoch))
    );
    gate.answered(Some(nanos(12) - 1));
    assert_eq!(
        (gate.stale_hint, gate.names_through),
        (true, Some(11 + epoch))
    );
}

#[test]
fn generation_unique_after_index_loss_and_same_clock() {
    let (mut index, mut s) = counted();
    let first = s.counts[0].generation;
    index
        .begin_counts(&mut s, Mode::Full, 0, 0, None, 2, 100)
        .unwrap();
    assert!(s.counts[1].generation > first);
    assert!(s.counts[1].window.is_none());
    let (_, new) = enabled();
    assert_ne!(first, new.counts[0].generation);
    assert_eq!(first >> 21, 100);
    assert!(generation(&mut 0, 1 << 42).is_none());
}
