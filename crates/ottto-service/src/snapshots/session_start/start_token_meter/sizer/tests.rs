use super::*;
use crate::start_token_meter::{
    assert_no_meter, count, count_within, lent_for_test, with_built, with_test_lend, Lend,
    MeterSlot, MAX_PIECE_BYTES,
};
use std::sync::atomic::Ordering::Relaxed;

fn alive() -> usize {
    with_built(|built| built[0].load(Relaxed))
}

/// [behaviour] Keep the nominal image price and round length in Unicode scalars.
#[test]
fn estimates_keep_the_composition_units() {
    for family in [Family::Claude, Family::Codex, Family::Unknown] {
        assert_eq!(nominal_image(family), 1300);
        for (width, height, detail) in
            [(0, 0, None), (1, 1, Some("low")), (4096, 800, Some("high"))]
        {
            let image = size(
                family,
                Item::Image {
                    width,
                    height,
                    detail,
                },
            );
            assert_eq!(image.tokens, 1300);
            assert_eq!(image.method, Method::ImageV1);
            assert_eq!(image.quality, Quality::Estimated);
        }
    }
    for (text, expected) in [("", 0), ("🦆字é!", 1), ("abcde", 2)] {
        for item in [
            Item::Reply(text),
            Item::Attachment(text),
            Item::Characters(text.chars().count()),
        ] {
            let estimate = size(Family::Claude, item);
            assert_eq!(estimate.tokens, expected);
            assert_eq!(estimate.quality, Quality::Estimated);
            assert_eq!(estimate.method, Method::LengthV1);
            assert_eq!(estimate.reason, Some(Reason::LengthOnly));
        }
    }
    assert_eq!(
        size(Family::Unknown, Item::Reply("abc")).reason,
        Some(Reason::UnknownFamily)
    );
    assert_eq!(alive(), 0);
}

/// [behaviour] Oversize input takes the whole length before building. Neither
/// that fallback nor an unavailable meter can masquerade as an exact count.
#[test]
fn fallback_is_counted_and_exact_only_callers_get_no_partial_spans() {
    use crate::local_resource_diagnostics::{capture, start_tokens};
    let text = "é".repeat(MAX_TEXT_BYTES / 2) + "!";
    let spans = [0..2, 2..text.len()];
    let missing = size(Family::Codex, Item::Start("abc", &[]));
    assert_eq!(missing.reason, Some(Reason::MeterUnavailable));
    assert_eq!(missing.tokens, 1);
    let ((), records) = capture(|| {
        with_test_lend(|| {
            let estimate = size(Family::Codex, Item::Start(&text, &spans));
            assert_eq!(estimate.tokens, 262_145);
            assert_eq!(estimate.quality, Quality::Estimated);
            assert_eq!(estimate.method, Method::LengthV1);
            assert_eq!(estimate.reason, Some(Reason::TextOverBound));
            assert!(estimate.within.is_empty());
            assert_eq!(count_within(&text, &spans), None);
            assert_eq!(alive(), 0);
        });
        start_tokens::flush_sizer();
        start_tokens::flush_sizer();
    });
    let counts: Vec<_> = records
        .iter()
        .filter(|r| r["stage"] == "token_sizer")
        .collect();
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0]["counts"]["text_over_bound"], 2);
    assert_eq!(alive(), 0);
}

/// [behaviour] Two concurrent pages park independently. Each releases a built
/// counter on a family switch and again on normal, error and unwind exits.
#[test]
fn concurrent_pages_release_their_own_counter_on_every_exit() {
    let both = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for failed in [false, true] {
            let both = &both;
            scope.spawn(move || {
                let lend = Lend::open(MeterSlot::default());
                let first = size(Family::Codex, Item::Start("hello world", &[]));
                let parked = lend.close();
                both.wait();
                assert_eq!(first.tokens, 2);
                assert_eq!(first.method, Method::O200kBaseV1);
                assert_eq!(first.quality, Quality::Exact);
                assert_eq!(first.reason, None);
                assert_eq!(
                    serde_json::to_value(&first.method).unwrap(),
                    crate::start_token_meter::METHOD
                );
                assert_eq!(alive(), 1);
                assert!(!lent_for_test());
                let finish = || -> Result<(), ()> {
                    let _lend = Lend::open(parked);
                    assert_eq!(size(Family::Claude, Item::Reply("hello")).tokens, 2);
                    assert_eq!(alive(), 0);
                    assert_eq!(count("hello"), Some(1));
                    assert_eq!(alive(), 1);
                    if failed {
                        count(&"z".repeat(MAX_PIECE_BYTES + 1)).ok_or(())?;
                    }
                    Ok(())
                };
                assert_eq!(finish().is_err(), failed);
                assert_eq!(alive(), 0);
                assert_no_meter("page exit");
                let unwind = std::panic::catch_unwind(|| {
                    let _lend = Lend::open(MeterSlot::default());
                    let tokens = count("hello");
                    std::panic::panic_any(tokens);
                });
                assert_eq!(
                    unwind.unwrap_err().downcast_ref::<Option<u64>>(),
                    Some(&Some(1))
                );
                assert!(!lent_for_test());
                assert_eq!(alive(), 0);
            });
        }
    });
}
