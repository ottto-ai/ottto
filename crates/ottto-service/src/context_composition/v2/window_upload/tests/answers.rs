//! What the gate keeps from the answers it was given.
use super::*;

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
