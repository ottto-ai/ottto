use super::*;
use crate::snapshots::usage::cache_observations::{comparable, OwnedRequest, RequestSlot};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const MODEL: &str = "claude-synthetic-1";
const HOUR: &str = "2026-11-30T09:00:00Z";
/// Seconds after 2026-11-30T09:00:00Z, as a response time.
fn at(seconds: i64) -> String {
    OffsetDateTime::from_unix_timestamp(1_796_029_200 + seconds)
        .unwrap()
        .format(&Rfc3339)
        .unwrap()
}
fn row(at: String, input: u64, read: u64, write_5m: u64, write_1h: u64) -> PauseRow {
    PauseRow {
        at,
        bucket_start: HOUR.into(),
        model: MODEL.into(),
        context_bucket: None,
        requests: 1,
        effective_input_context: input,
        output: 0,
        input,
        read,
        write_5m,
        write_1h,
        boundary: false,
    }
}
/// A request `seconds` in with a prefix of `prefix` tokens, all uncached.
fn sized(seconds: i64, prefix: u64) -> PauseRow {
    row(at(seconds), prefix, 0, 0, 0)
}
/// One cell per request: each row gets its own hour label, in row order, so
/// the sorted cells are the requests in order.
fn per_request(mut rows: Vec<PauseRow>) -> Vec<CachePauseCell> {
    for (index, row) in rows.iter_mut().enumerate() {
        row.bucket_start = format!("2026-11-{:02}T{:02}:00:00Z", 1 + index / 24, index % 24);
    }
    let cells = cells(&rows);
    assert_eq!(cells.len(), rows.len(), "one cell per request");
    cells
}
/// (lifetime, gap_bin, outcome, switched, prior_size_band, reusable).
type Class = (
    &'static str,
    &'static str,
    &'static str,
    bool,
    Option<&'static str>,
    u64,
);
fn class(cell: &CachePauseCell) -> Class {
    (
        cell.lifetime,
        cell.gap_bin,
        cell.outcome,
        cell.switched,
        cell.prior_size_band,
        cell.reusable_tokens,
    )
}
fn values(cell: &CachePauseCell) -> [u64; 6] {
    [
        cell.requests,
        cell.prefix_tokens,
        cell.cache_read_tokens,
        cell.write_5m_tokens,
        cell.write_1h_tokens,
        cell.reusable_tokens,
    ]
}

/// [behaviour] The first request is `first`, warm at read exactly half the
/// prefix and rebuilt one token under, with no reuse, band or switch.
#[test]
fn first_request_is_warm_at_half_and_never_banded_or_reused() {
    for (input, outcome) in [(100, "warm"), (101, "rebuilt")] {
        let cells = cells(&[row(at(0), input, 1_000, 0, 900)]);
        assert_eq!(cells.len(), 1);
        assert_eq!(
            class(&cells[0]),
            ("1h", "first", outcome, false, None, 0),
            "input {input}"
        );
        assert_eq!(values(&cells[0]), [1, input + 1_900, 1_000, 0, 900, 0]);
    }
    // The boundary rule needs a previous request: a first one ignores it.
    let mut first = row(at(0), 100, 1_000, 0, 900);
    first.boundary = true;
    assert_eq!(cells(&[first])[0].outcome, "warm");
}

/// [behaviour] Pause bins sit at 300 s and 3,600 s on whole seconds; a band
/// appears exactly on 5_60m and gt_60m cells; a backward clock is no pause.
#[test]
fn pause_bins_and_band_presence_follow_the_response_gap() {
    let times = [
        "2026-11-30T09:00:00Z",
        "2026-11-30T09:04:59.999Z",
        "2026-11-30T09:09:59.999Z",
        "2026-11-30T10:09:58.999Z",
        "2026-11-30T11:09:58.999Z",
        "2026-11-30T11:00:00Z",
    ];
    let rows = times
        .iter()
        .map(|time| row((*time).into(), 150_000, 0, 0, 0))
        .collect();
    let bins = per_request(rows)
        .iter()
        .map(|cell| (cell.gap_bin, cell.prior_size_band))
        .collect::<Vec<_>>();
    assert_eq!(
        bins,
        [
            ("first", None),
            ("lt_5m", None),
            ("5_60m", Some("100_200k")),
            ("5_60m", Some("100_200k")),
            ("gt_60m", Some("100_200k")),
            ("lt_5m", None),
        ]
    );
}

/// [behaviour] Every band edge, lower edge inclusive, on a 5_60m and on a
/// gt_60m cell: the band is the previous counted request's prefix.
#[test]
fn every_band_edge_is_pinned_on_both_pause_bins() {
    let edges = [
        (0, "lt_100k"),
        (99_999, "lt_100k"),
        (100_000, "100_200k"),
        (199_999, "100_200k"),
        (200_000, "200_300k"),
        (299_999, "200_300k"),
        (300_000, "300_400k"),
        (399_999, "300_400k"),
        (400_000, "400_500k"),
        (499_999, "400_500k"),
        (500_000, "500_600k"),
        (599_999, "500_600k"),
        (600_000, "600_700k"),
        (699_999, "600_700k"),
        (700_000, "700_800k"),
        (799_999, "700_800k"),
        (800_000, "800_900k"),
        (899_999, "800_900k"),
        (900_000, "900k_plus"),
        (u64::MAX, "900k_plus"),
    ];
    for (tokens, band) in edges {
        assert_eq!(size_band(tokens), band, "{tokens} tokens");
    }
    for (gap, bin) in [(600, "5_60m"), (4_000, "gt_60m")] {
        let mut rows = edges[..19]
            .iter()
            .enumerate()
            .map(|(n, (tokens, _))| sized(gap * n as i64, *tokens))
            .collect::<Vec<_>>();
        rows.push(sized(gap * 19, 1_000));
        let cells = per_request(rows);
        for (n, (tokens, band)) in edges[..19].iter().enumerate() {
            let cell = &cells[n + 1];
            assert_eq!(
                (cell.gap_bin, cell.prior_size_band),
                (bin, Some(*band)),
                "previous prefix {tokens}"
            );
        }
    }
}

/// [behaviour] The band is the size before the pause, not after it.
#[test]
fn band_is_the_previous_requests_size() {
    let cells = per_request(vec![sized(0, 150_000), sized(600, 350_000)]);
    assert_eq!(cells[1].prior_size_band, Some("100_200k"));
}

/// [behaviour] Lifetime is unknown before the first write, then carried by
/// requests that write nothing.
#[test]
fn lifetime_is_unknown_until_a_write_then_carried() {
    let rows = vec![
        row(at(0), 10, 0, 0, 0),
        row(at(10), 10, 0, 0, 500),
        row(at(20), 10, 500, 0, 0),
        row(at(30), 10, 500, 100, 0),
        row(at(40), 10, 600, 0, 0),
    ];
    let lifetimes = per_request(rows)
        .iter()
        .map(|cell| (cell.lifetime, cell.switched))
        .collect::<Vec<_>>();
    assert_eq!(
        lifetimes,
        [
            ("unknown", false),
            ("1h", false),
            ("1h", false),
            ("5m", true),
            ("5m", false)
        ]
    );
}

/// [behaviour] A switch is a change between two known lifetimes; its
/// direction is the cell's own lifetime.
#[test]
fn switches_in_both_directions() {
    let rows = vec![
        row(at(0), 10, 0, 0, 500),
        row(at(10), 10, 500, 100, 0),
        row(at(20), 10, 500, 0, 100),
    ];
    let lifetimes = per_request(rows)
        .iter()
        .map(|cell| (cell.lifetime, cell.switched))
        .collect::<Vec<_>>();
    assert_eq!(lifetimes, [("1h", false), ("5m", true), ("1h", true)]);
}

/// [behaviour] A request that wrote to both buckets is `unknown`, never
/// switched, and leaves the carried lifetime unchanged.
#[test]
fn both_buckets_written_is_unknown_and_keeps_the_carried_lifetime() {
    let rows = vec![
        row(at(0), 10, 0, 0, 500),
        row(at(10), 10, 500, 50, 50),
        row(at(20), 10, 600, 0, 0),
        row(at(30), 10, 600, 0, 40),
    ];
    let lifetimes = per_request(rows)
        .iter()
        .map(|cell| (cell.lifetime, cell.switched))
        .collect::<Vec<_>>();
    assert_eq!(
        lifetimes,
        [
            ("1h", false),
            ("unknown", false),
            ("1h", false),
            ("1h", false)
        ]
    );
}

/// [behaviour] 1h, then both buckets, then 5m: the 5m request follows an
/// unknown lifetime, so it is not a switch; the next 1h request is.
#[test]
fn a_switch_after_a_both_bucket_request_is_not_counted() {
    let rows = vec![
        row(at(0), 10, 0, 0, 500),
        row(at(10), 10, 500, 50, 50),
        row(at(20), 10, 600, 40, 0),
        row(at(30), 10, 600, 0, 40),
    ];
    let lifetimes = per_request(rows)
        .iter()
        .map(|cell| (cell.lifetime, cell.switched))
        .collect::<Vec<_>>();
    assert_eq!(
        lifetimes,
        [
            ("1h", false),
            ("unknown", false),
            ("5m", false),
            ("1h", true)
        ]
    );
}

fn owned(model: &str, effort: Option<&str>, prompt: u64) -> OwnedRequest {
    OwnedRequest {
        slot: RequestSlot {
            request_ref: format!("req-{prompt}"),
            occurred_at: at(0),
            model: Some(model.into()),
            effort: effort.map(Into::into),
            prompt_tokens: Some(prompt),
            ..Default::default()
        },
        ordering: "sequential".into(),
        compaction_before: false,
        configuration_changed: false,
        configuration_witness: None,
        idle_seconds: None,
    }
}

/// [behaviour] Each cause of the detector's boundary rule makes `other`
/// with no reuse; a comparable request is warm by its read share.
#[test]
fn each_boundary_cause_is_other_with_no_reuse() {
    let previous = owned(MODEL, Some("high"), 1_000);
    let mut compacted = owned(MODEL, Some("high"), 1_000);
    compacted.compaction_before = true;
    let causes = [
        ("compaction", compacted),
        ("model", owned("claude-synthetic-2", Some("high"), 1_000)),
        ("effort", owned(MODEL, Some("low"), 1_000)),
        ("prompt under half", owned(MODEL, Some("high"), 499)),
    ];
    assert!(comparable(&previous, &owned(MODEL, Some("high"), 500)));
    for (cause, current) in causes {
        let boundary = !comparable(&previous, &current);
        assert!(boundary, "{cause} is a boundary");
        let mut second = row(at(600), 10, 900, 0, 0);
        second.boundary = boundary;
        let cells = per_request(vec![row(at(0), 10, 0, 0, 900), second]);
        assert_eq!(
            class(&cells[1]),
            ("1h", "5_60m", "other", false, Some("lt_100k"), 0),
            "{cause}"
        );
    }
}

/// [behaviour] Reuse is clamped per request: the read when it exceeds the
/// smaller prefix, else the smaller of the two prefixes.
#[test]
fn reuse_is_the_read_or_the_smaller_prefix() {
    for (previous, input, read, reusable) in [
        (1_000, 1_500, 1_500, 1_500),
        (1_000, 1_500, 500, 1_000),
        (3_000, 1_500, 500, 2_000),
    ] {
        let cells = per_request(vec![sized(0, previous), row(at(60), input, read, 0, 0)]);
        assert_eq!(cells[1].reusable_tokens, reusable, "previous {previous}");
    }
}

/// [money] Ten returns to 1 hour after a 5-60 minute pause (8 rebuilt, 2
/// warm) and their switches to 5 minutes, summed exactly by cell.
#[test]
fn ten_returns_to_one_hour_sum_exactly() {
    let mut rows = vec![row(at(0), 10, 0, 0, 1_000)];
    let mut clock = 0;
    for n in 0..10 {
        clock += 60;
        rows.push(row(at(clock), 10, 1_000, 100, 0));
        clock += 600;
        rows.push(if n == 3 || n == 7 {
            row(at(clock), 10, 1_000, 0, 100)
        } else {
            row(at(clock), 10, 100, 0, 1_000)
        });
    }
    let summary = cells(&rows)
        .iter()
        .map(|cell| (class(cell), values(cell)))
        .collect::<Vec<_>>();
    let band = Some("lt_100k");
    assert_eq!(
        summary,
        [
            (
                ("1h", "5_60m", "rebuilt", true, band, 8_880),
                [8, 8_880, 800, 0, 8_000, 8_880]
            ),
            (
                ("1h", "5_60m", "warm", true, band, 2_220),
                [2, 2_220, 2_000, 0, 200, 2_220]
            ),
            (
                ("1h", "first", "rebuilt", false, None, 0),
                [1, 1_010, 0, 0, 1_000, 0]
            ),
            (
                ("5m", "lt_5m", "warm", true, None, 11_000),
                [10, 11_100, 10_000, 1_000, 0, 11_000]
            ),
        ]
    );
    // A chain that never leaves 1 hour has no switch.
    let mut steady = vec![row(at(0), 10, 0, 0, 1_000)];
    steady.extend((1..6).map(|n| row(at(n * 120), 10, 1_000, 0, 50)));
    let steady = cells(&steady);
    assert_eq!(steady.len(), 2);
    assert!(steady.iter().all(|cell| !cell.switched));
    assert_eq!(
        (steady[1].gap_bin, values(&steady[1])),
        ("lt_5m", [5, 5_300, 5_000, 0, 250, 5_250])
    );
}

/// Requests whose cells differ by one key each: a long and a short context
/// pause with the same band, two pauses that differ only by band, and a
/// switch to 5 minutes after an hour-long pause in a later hour.
fn split_rows() -> Vec<PauseRow> {
    let mut long = row(at(600), 50_000, 10_000, 0, 0);
    long.context_bucket = Some("long");
    let mut short = row(at(1_200), 50_000, 10_000, 0, 0);
    short.context_bucket = Some("short");
    let mut back = row(at(7_200), 400, 200_000, 100, 0);
    back.bucket_start = "2026-11-30T11:00:00Z".into();
    vec![
        row(at(0), 10, 0, 0, 1_000),
        long,
        short,
        sized(1_800, 150_000),
        sized(2_400, 1_000),
        sized(3_000, 1_000),
        back,
    ]
}

/// [money] Cells that differ only by context bucket, or only by band, stay
/// apart, and together they sum to the unsplit rows.
#[test]
fn split_keys_keep_every_token() {
    let rows = split_rows();
    let cells = cells(&rows);
    let keys = cells
        .iter()
        .map(|cell| {
            (
                cell.bucket_start.as_str(),
                cell.context_bucket,
                cell.lifetime,
                cell.gap_bin,
                cell.prior_size_band,
            )
        })
        .collect::<Vec<_>>();
    let nine = "2026-11-30T09:00:00Z";
    assert_eq!(
        keys,
        [
            (nine, None, "1h", "5_60m", Some("100_200k")),
            (nine, None, "1h", "5_60m", Some("lt_100k")),
            (nine, None, "1h", "first", None),
            (nine, Some("long"), "1h", "5_60m", Some("lt_100k")),
            (nine, Some("short"), "1h", "5_60m", Some("lt_100k")),
            (
                "2026-11-30T11:00:00Z",
                None,
                "5m",
                "gt_60m",
                Some("lt_100k")
            ),
        ]
    );
    assert_eq!(cells[1].requests, 2, "same key, one cell");
    let summed = cells.iter().fold([0; 5], |mut sum, cell| {
        for (total, value) in sum.iter_mut().zip(values(cell)) {
            *total += value;
        }
        sum
    });
    let expected = rows.iter().fold([0; 5], |sum, r| {
        [
            sum[0] + r.requests,
            sum[1] + r.input + r.read + r.write_5m + r.write_1h,
            sum[2] + r.read,
            sum[3] + r.write_5m,
            sum[4] + r.write_1h,
        ]
    });
    assert_eq!(summed, expected);
}

/// [money] Split pairs: two requests in one hour and model, with the same
/// lifetime, pause bin, outcome and switch, that differ only by the previous
/// request's size band, or only by context bucket, stay two cells, each with
/// its own sums; all cells together still sum to the rows.
#[test]
fn split_pairs_stay_two_cells_with_their_own_sums() {
    type Key = (
        Option<&'static str>,
        &'static str,
        &'static str,
        &'static str,
        bool,
        Option<&'static str>,
    );
    let keyed = |cells: &[CachePauseCell]| {
        cells
            .iter()
            .map(|cell| {
                assert_eq!(
                    (cell.bucket_start.as_str(), cell.model.as_str()),
                    (HOUR, MODEL)
                );
                let key: Key = (
                    cell.context_bucket,
                    cell.lifetime,
                    cell.gap_bin,
                    cell.outcome,
                    cell.switched,
                    cell.prior_size_band,
                );
                (key, values(cell))
            })
            .collect::<Vec<_>>()
    };
    let totals = |rows: &[PauseRow], cells: &[CachePauseCell]| {
        let from_rows = rows.iter().fold([0; 5], |sum, r| {
            [
                sum[0] + r.requests,
                sum[1] + r.input + r.read + r.write_5m + r.write_1h,
                sum[2] + r.read,
                sum[3] + r.write_5m,
                sum[4] + r.write_1h,
            ]
        });
        let from_cells = cells.iter().fold([0; 5], |mut sum, cell| {
            for (total, value) in sum.iter_mut().zip(values(cell)) {
                *total += value;
            }
            sum
        });
        assert_eq!(from_cells, from_rows, "the cells sum to the rows");
    };

    // a. Only the prior size band differs: 250,000 then 350,000 tokens
    // before two warm 1-hour returns after 10-minute pauses.
    let band_rows = vec![
        row(at(0), 240_000, 0, 0, 10_000),
        row(at(600), 5_000, 340_000, 0, 5_000),
        row(at(1_200), 2_000, 300_000, 0, 8_000),
    ];
    let band_cells = cells(&band_rows);
    assert_eq!(band_cells.len(), 3);
    assert_eq!(
        keyed(&band_cells),
        [
            (
                (None, "1h", "5_60m", "warm", false, Some("200_300k")),
                [1, 350_000, 340_000, 0, 5_000, 340_000],
            ),
            (
                (None, "1h", "5_60m", "warm", false, Some("300_400k")),
                [1, 310_000, 300_000, 0, 8_000, 310_000],
            ),
            (
                (None, "1h", "first", "rebuilt", false, None),
                [1, 250_000, 0, 0, 10_000, 0],
            ),
        ]
    );
    totals(&band_rows, &band_cells);

    // b. Only the context bucket differs: two warm 1-hour returns a minute
    // apart, one short and one long.
    let in_context = |row: PauseRow, bucket| PauseRow {
        context_bucket: Some(bucket),
        ..row
    };
    let context_rows = vec![
        in_context(row(at(0), 1_000, 0, 0, 9_000), "short"),
        in_context(row(at(60), 500, 9_000, 0, 500), "short"),
        in_context(row(at(120), 1_500, 10_000, 0, 500), "long"),
    ];
    let context_cells = cells(&context_rows);
    assert_eq!(context_cells.len(), 3);
    assert_eq!(
        keyed(&context_cells),
        [
            (
                (Some("long"), "1h", "lt_5m", "warm", false, None),
                [1, 12_000, 10_000, 0, 500, 10_000],
            ),
            (
                (Some("short"), "1h", "first", "rebuilt", false, None),
                [1, 10_000, 0, 0, 9_000, 0],
            ),
            (
                (Some("short"), "1h", "lt_5m", "warm", false, None),
                [1, 10_000, 9_000, 0, 500, 10_000],
            ),
        ]
    );
    totals(&context_rows, &context_cells);
}

/// [format] The member's wire shape: absent optional keys are omitted and a
/// partial list may be empty. The fixture is shared with the receiver; its
/// values were written by hand from `split_rows`.
#[test]
fn wire_shape_matches_the_contract_fixture() {
    let complete = CachePauseCounts::new(true, Some(true), &split_rows());
    let partial = CachePauseCounts::new(false, None, &[]);
    let artifact = serde_json::json!({ "complete": complete, "partial": partial });
    if let Ok(output) = std::env::var("OTTTO_CACHE_PAUSE_COUNTS_OUT") {
        let mut body = serde_json::to_string_pretty(&artifact).unwrap();
        body.push('\n');
        std::fs::write(output, body).unwrap();
        return;
    }
    let pinned: serde_json::Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/snapshot-audit/cache-pause-counts-v1.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(artifact, pinned, "cache pause counts wire changed");
}
