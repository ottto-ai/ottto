use super::*;
use serde_json::{json, Value};

fn fixture() -> Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/snapshot-audit/context-size-counts-v1.json"
    )))
    .unwrap()
}

fn row(size: u64) -> PauseRow {
    PauseRow {
        at: "2026-09-30T23:45:00Z".into(),
        bucket_start: "2026-09-30T23:00:00Z".into(),
        model: "claude-opus-4-5".into(),
        context_bucket: Some("long"),
        requests: 1,
        effective_input_context: size,
        input: 2_000,
        read: 210_000,
        write_5m: 28_000,
        write_1h: 0,
        output: 1750,
        boundary: false,
    }
}

/// [format] The receiver's unordered input, including all three optional omissions.
#[test]
fn matches_receiver_fixture() {
    let mut fixture = fixture();
    let mut rows = vec![row(240_000), row(240_000)];
    assert_eq!(
        json!(ContextSizeCounts::new(&rows, None)),
        fixture["without_bust_requests"]
    );
    rows.push(PauseRow {
        bucket_start: "2026-10-01T00:00:00Z".into(),
        model: "gpt-5".into(),
        context_bucket: None,
        input: 0,
        read: 0,
        write_5m: 0,
        write_1h: 1024,
        output: 250,
        ..row(0)
    });
    fixture["member"]["cells"].as_array_mut().unwrap().reverse();
    assert_eq!(
        json!(ContextSizeCounts::new(&rows, Some(0))),
        fixture["member"]
    );
}

/// [behaviour] Each 100K edge belongs to the higher band. No partial sums.
#[test]
fn own_prompt_edges_and_overflow() {
    let fixture = fixture();
    for i in 1..=10 {
        for size in [i * 100_000 - 1, i * 100_000] {
            let member = json!(ContextSizeCounts::new(&[row(size)], None));
            assert_eq!(
                member["cells"][0]["size_band"],
                fixture["size_bands"][(size / 100_000).min(9) as usize]
            );
        }
    }
    let mut huge = row(1);
    huge.output = u64::MAX;
    assert!(ContextSizeCounts::new(&[huge, row(1)], None).is_none());
    assert!(ContextSizeCounts::new(&[], None).is_none());
}

/// [behaviour] A loss must exceed ten percent and reach two thousand tokens.
#[test]
fn bust_edges_and_missing_cache_evidence() {
    let slot = |read, write| RequestSlot {
        cache_read_tokens: read,
        cache_creation_tokens: write,
        ..Default::default()
    };
    for (read, write, current, expected) in [
        (10_000, 20_000, 27_000, 0),
        (10_000, 20_000, 26_999, 1),
        (10_000, 0, 8_001, 0),
        (10_000, 0, 8_000, 1),
        (u64::MAX, u64::MAX, u64::MAX, 1),
    ] {
        assert_eq!(
            bust(&slot(Some(read), Some(write)), &slot(Some(current), None)),
            Some(expected)
        );
    }
    let known = slot(Some(50_000), Some(0));
    assert_eq!(bust(&slot(Some(50_000), None), &known), None);
    assert_eq!(bust(&known, &slot(None, Some(0))), None);
}
