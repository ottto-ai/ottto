use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counters;
use crate::start_token_meter::{
    count, count_claude, lifetime_high_water, with_test_lend, Lend, MeterSlot, MAX_TEXT_BYTES,
};

/// [behaviour] ctok 1.4.0 v4.8 content counts, without the six-token frame.
/// Separate examples cover character classes, case, borders, contractions,
/// namespace handling, byte fallback, buffer wrap and the newline ladder.
#[test]
fn matches_python_content_counts() {
    with_test_lend(|| {
        for (i, row) in include_str!("tests/fixtures.jsonl").lines().enumerate() {
            let (unit, repeats, expected): (String, usize, u64) =
                serde_json::from_str(row).unwrap();
            let actual = count_claude(&unit.repeat(repeats));
            assert_eq!(actual, Some(expected), "case {}", i + 1);
        }
    });
}

/// [behaviour] A slot holds one counter: a Claude count drops the built
/// meter first and builds none of its own.
#[test]
fn a_claude_count_drops_the_built_meter_first() {
    let before = counters();
    assert_eq!(count_claude("word"), None, "no lend");
    let lend = Lend::open(MeterSlot::default());
    assert_eq!(count("hello world"), Some(2));
    assert_eq!(count_claude(" Word"), Some(3));
    let parked = lend.close();
    assert!(parked.is_empty());
    let lend = Lend::open(parked);
    assert_eq!(count("hello"), Some(1));
    drop(lend);
    assert_eq!(lifetime_high_water(), 1);
    let after = counters();
    let change = |i: usize| after[i] - before[i];
    assert_eq!((change(0), change(2), change(7)), (2, 2, 1));
}

/// [behaviour] The bound is on the whole text, checked before counting.
#[test]
fn a_text_over_the_bound_is_not_counted_and_is_reported() {
    let before = counters();
    let mut text = "é".repeat(MAX_TEXT_BYTES / 2);
    with_test_lend(|| {
        assert!(count_claude(&text).is_some());
        text.push('!');
        assert_eq!(count_claude(&text), None);
    });
    assert_eq!(counters()[12] - before[12], 1);
}
