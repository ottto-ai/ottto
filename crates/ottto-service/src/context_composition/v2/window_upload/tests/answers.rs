//! What the gate keeps from the answers it was given.
use super::*;

/// The first day names may go only moves forward, for each destination on its
/// own, and a pass without an answer has none.
#[test]
fn the_first_day_with_names_only_moves_forward() {
    let mut gate = Gate::default();
    assert_eq!(gate.first_named_day("a", None), (None, false));
    assert_eq!(gate.first_named_day("a", Some(12)), (Some(12), true));
    assert_eq!(gate.first_named_day("a", Some(12)), (Some(12), false));
    assert_eq!(gate.first_named_day("a", Some(11)), (Some(12), false));
    assert_eq!(gate.first_named_day("a", Some(i32::MIN)), (Some(12), false));
    assert_eq!(gate.first_named_day("a", None), (None, false));
    assert_eq!(
        gate.first_named_day("b", Some(i32::MIN)),
        (Some(i32::MIN), true)
    );
    assert_eq!(gate.first_named_day("a", Some(13)), (Some(13), true));
    // Saved with the gate, and read back.
    let saved: Gate = serde_json::from_value(serde_json::to_value(&gate).unwrap()).unwrap();
    assert_eq!(saved.names_first, gate.names_first);
    let empty = serde_json::to_value(Gate::default()).unwrap();
    assert!(empty.get("names_first").is_none());
}

/// The time of an answer gives the server's day, also when it names no account.
#[test]
fn an_answer_gives_the_servers_day() {
    let nanos = |day: i64| day * DAY * 1_000_000;
    let epoch =
        crate::context_composition::v2::aggregate::day_of(OffsetDateTime::UNIX_EPOCH.date());
    let mut gate = Gate::default();
    gate.observe(hint("a", 12), 1);
    gate.answered(None);
    assert_eq!(gate.names_through, None);
    gate.answered(Some(nanos(12)));
    assert_eq!(gate.names_through, Some(12 + epoch));
    gate.answered(Some(nanos(12) - 1));
    assert_eq!(gate.names_through, Some(11 + epoch));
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
