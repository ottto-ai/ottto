//! Cache pause counts through the production scan: the counted request set
//! against the money rows, coverage, copies, the subagent flag and the
//! cold Full, Tail and restart routes. Synthetic transcripts, made-up sizes.
use super::*;
use crate::snapshots::claude_request_census::CLAUDE_REQUEST_CENSUS_DERIVATION;

const HAIKU_5_5: &str = "claude-haiku-5-5";

/// A response with chosen usage: uncached input, cache read, 5-minute and
/// 1-hour writes, output.
fn usage_line(session: &str, request: &str, at: &str, model: &str, usage: [u64; 5]) -> String {
    let [input, read, write_5m, write_1h, output] = usage;
    json!({"type":"assistant", "sessionId":session, "version":"2.1.309",
        "timestamp":at, "requestId":request,
        "message":{"id":format!("msg-{request}"), "model":model,
            "usage":{"input_tokens":input, "output_tokens":output,
                "cache_read_input_tokens":read,
                "cache_creation_input_tokens":write_5m + write_1h,
                "cache_creation":{"ephemeral_5m_input_tokens":write_5m,
                    "ephemeral_1h_input_tokens":write_1h}}}})
    .to_string()
        + "\n"
}

fn counts(page: &Page, session: &str) -> serde_json::Value {
    let item = body(page, session).expect("the session's body");
    serde_json::to_value(&item.cache_pause_counts).unwrap()
}

/// Per (hour, model, context bucket): requests, uncached input, read, 5m
/// and 1h writes. Size cells also carry billed output.
type Sums = BTreeMap<(String, String, Option<String>), [u64; 6]>;

fn add(sums: &mut Sums, key: (String, String, Option<String>), values: [u64; 6]) {
    let sum = sums.entry(key).or_default();
    for (total, value) in sum.iter_mut().zip(values) {
        *total += value;
    }
}

/// The emitted money rows, read from the body's own usage buckets.
fn money_sums(page: &Page, session: &str) -> Sums {
    let mut sums = billed(page, session);
    for values in sums.values_mut() {
        values[5] = 0;
    }
    sums
}

fn sizes(page: &Page, session: &str) -> serde_json::Value {
    let value = serde_json::to_value(&body(page, session).unwrap().context_size_counts).unwrap();
    assert_eq!(cell_sums(&value), billed(page, session));
    value
}

fn billed(page: &Page, session: &str) -> Sums {
    let item = serde_json::to_value(body(page, session).unwrap()).unwrap();
    let mut sums = Sums::new();
    for bucket in item["usage_buckets"].as_array().unwrap() {
        for row in bucket["model_usage"].as_array().unwrap() {
            let field = |name: &str| row[name].as_u64().unwrap();
            add(
                &mut sums,
                (
                    bucket["bucket_start"].as_str().unwrap().to_owned(),
                    row["model"].as_str().unwrap().to_owned(),
                    row["selector_context"]["context_bucket"]
                        .as_str()
                        .map(str::to_owned),
                ),
                [
                    field("request_count"),
                    field("input_tokens"),
                    field("cache_read_tokens"),
                    field("cache_creation_5m_tokens"),
                    field("cache_creation_1h_tokens"),
                    field("output_tokens"),
                ],
            );
        }
    }
    sums
}

/// The member's cells summed by the same key.
fn cell_sums(member: &serde_json::Value) -> Sums {
    let mut sums = Sums::new();
    for cell in member["cells"].as_array().unwrap() {
        let field = |name: &str| cell[name].as_u64().unwrap();
        let written =
            field("cache_read_tokens") + field("write_5m_tokens") + field("write_1h_tokens");
        add(
            &mut sums,
            (
                cell["bucket_start"].as_str().unwrap().to_owned(),
                cell["model"].as_str().unwrap().to_owned(),
                cell["context_bucket"].as_str().map(str::to_owned),
            ),
            [
                field("requests"),
                field("prefix_tokens") - written,
                field("cache_read_tokens"),
                field("write_5m_tokens"),
                field("write_1h_tokens"),
                cell["output_tokens"].as_u64().unwrap_or(0),
            ],
        );
    }
    sums
}

/// One cell of a member, in the wire's key order.
fn cell(
    hour: &str,
    model: &str,
    context_bucket: Option<&str>,
    class: (&str, &str, &str, bool, Option<&str>),
    values: [u64; 6],
) -> serde_json::Value {
    let (lifetime, gap_bin, outcome, switched, band) = class;
    let [requests, prefix, read, write_5m, write_1h, reusable] = values;
    let mut cell = json!({"bucket_start": hour, "model": model, "lifetime": lifetime,
        "gap_bin": gap_bin, "outcome": outcome, "switched": switched,
        "requests": requests, "prefix_tokens": prefix, "cache_read_tokens": read,
        "write_5m_tokens": write_5m, "write_1h_tokens": write_1h,
        "reusable_tokens": reusable});
    if let Some(context_bucket) = context_bucket {
        cell["context_bucket"] = json!(context_bucket);
    }
    if let Some(band) = band {
        cell["prior_size_band"] = json!(band);
    }
    cell
}

fn member(coverage: &str, cells: Vec<serde_json::Value>) -> serde_json::Value {
    json!({"schema_version": 1, "coverage": coverage, "cells": cells})
}

const SEVEN: &str = "2026-08-02T07:00:00Z";
const EIGHT: &str = "2026-08-02T08:00:00Z";

/// [money] Positive control: on a clean file the cells hold exactly the
/// money rows' requests and tokens per hour, model and context bucket (keys
/// read from the emitted usage buckets). A zero-usage response is neither a
/// cell nor the previous request of the next pause.
#[test]
fn clean_file_cells_equal_its_money_rows() {
    with_e2(|| {
        let mut c = corpus("pause-counts-clean");
        let lines = [
            usage_line(ROOT, "r1", AT, HAIKU_5_5, [1_000, 0, 0, 50_000, 5]),
            usage_line(
                ROOT,
                "r2",
                "2026-08-02T07:02:00Z",
                HAIKU_5_5,
                [200, 50_000, 0, 300, 5],
            ),
            usage_line(ROOT, "zero", "2026-08-02T07:16:00Z", HAIKU_5_5, [0; 5]),
            usage_line(
                ROOT,
                "r3",
                "2026-08-02T07:20:00Z",
                HAIKU_5_5,
                [500, 120_000, 0, 2_000, 5],
            ),
            usage_line(
                ROOT,
                "r4",
                "2026-08-02T08:30:00Z",
                HAIKU_5_5,
                [500, 10_000, 0, 112_000, 5],
            ),
        ];
        c.root(ROOT, &lines.concat());
        let page = page(&c, ScanIndex::default(), 100, false);
        let counted = counts(&page, ROOT);
        let warm = |gap, band| ("1h", gap, "warm", false, band);
        let rebuilt = |gap, band| ("1h", gap, "rebuilt", false, band);
        let long = Some("long");
        let short = Some("short");
        assert_eq!(
            counted,
            member(
                "complete",
                vec![
                    cell(
                        SEVEN,
                        HAIKU_5_5,
                        long,
                        warm("5_60m", Some("lt_100k")),
                        [1, 122_500, 120_000, 0, 2_000, 120_000]
                    ),
                    cell(
                        SEVEN,
                        HAIKU_5_5,
                        short,
                        rebuilt("first", None),
                        [1, 51_000, 0, 0, 50_000, 0]
                    ),
                    cell(
                        SEVEN,
                        HAIKU_5_5,
                        short,
                        warm("lt_5m", None),
                        [1, 50_500, 50_000, 0, 300, 50_500]
                    ),
                    cell(
                        EIGHT,
                        HAIKU_5_5,
                        long,
                        rebuilt("gt_60m", Some("100_200k")),
                        [1, 122_500, 10_000, 0, 112_000, 122_500]
                    ),
                ]
            )
        );
        assert_eq!(cell_sums(&counted), money_sums(&page, ROOT));
        let sizes = sizes(&page, ROOT);
        assert_eq!(sizes["bust_requests"], 1);
        assert_eq!(sizes["cells"].as_array().unwrap().len(), 3);
    });
}

/// [money] With telemetry attached the cell keys are still the emitted
/// money keys. A request whose model only the telemetry names is left out
/// and the list says partial; the cells stay a subset of the money rows.
#[test]
fn attached_telemetry_keeps_money_keys_and_a_modelless_request_is_partial() {
    with_e2(|| {
        let mut c = corpus("pause-counts-attached");
        c.root(
            ROOT,
            &(line(ROOT, "a", AT, 10) + &line(ROOT, "b", "2026-08-02T07:01:00Z", 20)),
        );
        c.evidence(&[api("a", 10, 100), api("b", 20, 200)], &[]);
        let clean = page(&c, ScanIndex::default(), 100, false);
        let counted = counts(&clean, ROOT);
        assert_eq!(counted["coverage"], "complete");
        assert_eq!(cell_sums(&counted), money_sums(&clean, ROOT));
        sizes(&clean, ROOT);

        let mut c = corpus("pause-counts-attached-modelless");
        let modelless = line(ROOT, "c", "2026-08-02T07:02:00Z", 30)
            .replace(",\"model\":\"claude-haiku-4-5\"", "");
        assert!(
            !modelless.contains("\"model\""),
            "the fixture names no model"
        );
        c.root(
            ROOT,
            &(line(ROOT, "a", AT, 10) + &line(ROOT, "b", "2026-08-02T07:01:00Z", 20) + &modelless),
        );
        c.evidence(
            &[api("a", 10, 100), api("b", 20, 200), api("c", 30, 300)],
            &[],
        );
        let partial = page(&c, ScanIndex::default(), 100, false);
        assert!(body(&partial, ROOT).unwrap().context_size_counts.is_none());
        let counted = counts(&partial, ROOT);
        assert_eq!(counted["coverage"], "partial");
        let cells = cell_sums(&counted);
        let money = money_sums(&partial, ROOT);
        assert_eq!(cells.values().map(|sum| sum[0]).sum::<u64>(), 2);
        assert_eq!(money.values().map(|sum| sum[0]).sum::<u64>(), 3);
        for (key, sum) in &cells {
            let paid = money.get(key).expect("every cell key is a money key");
            assert!(sum.iter().zip(paid).all(|(cell, paid)| cell <= paid));
        }
    });
}

/// [behaviour] Coverage: an id-less response or a resolver conflict leaves
/// the other requests counted under `partial`; a replayed id that carries a
/// different response makes `partial` with no cells.
#[test]
fn coverage_is_partial_when_a_request_may_be_missing() {
    with_e2(|| {
        let first = cell(
            SEVEN,
            "claude-haiku-4-5",
            None,
            ("unknown", "first", "rebuilt", false, None),
            [1, 20, 3, 5, 2, 0],
        );
        let next = cell(
            SEVEN,
            "claude-haiku-4-5",
            None,
            ("unknown", "lt_5m", "rebuilt", false, None),
            [1, 30, 3, 5, 2, 20],
        );
        let idless =
            line(ROOT, "x", "2026-08-02T07:00:30Z", 15).replace(",\"requestId\":\"x\"", "");
        assert!(!idless.contains("requestId"));
        let conflict = line(ROOT, "conflict", "2026-08-02T07:00:30Z", 2);
        let replay = line(ROOT, "a", "2026-08-02T07:00:30Z", 15).replace("msg-a", "msg-a-again");
        for (name, middle, expected) in [
            (
                "pause-counts-idless",
                idless,
                member("partial", vec![first.clone(), next.clone()]),
            ),
            (
                "pause-counts-conflict",
                conflict.clone() + &conflict.replace("claude-haiku-4-5", "claude-sonnet-4-5"),
                member("partial", vec![first.clone(), next.clone()]),
            ),
            ("pause-counts-replay", replay, member("partial", Vec::new())),
        ] {
            let mut c = corpus(name);
            c.root(
                ROOT,
                &(line(ROOT, "a", AT, 10) + &middle + &line(ROOT, "b", "2026-08-02T07:01:00Z", 20)),
            );
            let page = page(&c, ScanIndex::default(), 100, false);
            assert_eq!(counts(&page, ROOT), expected, "{name}");
            assert!(serde_json::to_value(body(&page, ROOT).unwrap())
                .unwrap()
                .get("context_size_counts")
                .is_none());
        }
    });
}

const B_LATE: (&str, &str, &str) = ("b-late", "2026-08-02T07:02:30Z", OLD_WRITER);
const COPY_BIRTH: &str = "2026-08-02T07:02:40Z";

/// The resume's own two requests, both buckets written each time.
fn own_cells() -> serde_json::Value {
    member(
        "complete",
        vec![
            cell(
                SEVEN,
                "claude-haiku-4-5",
                None,
                ("unknown", "first", "rebuilt", false, None),
                [1, 20, 3, 5, 2, 0],
            ),
            cell(
                SEVEN,
                "claude-haiku-4-5",
                None,
                ("unknown", "lt_5m", "rebuilt", false, None),
                [1, 20, 3, 5, 2, 20],
            ),
        ],
    )
}

/// [money] A resumed file repeats its original's responses, the last one
/// within the copy slack of its birth, which the cache rows keep. The money
/// fold sets the copies aside, so the cells hold the resume's own requests
/// only and its first own request is `first`, read after the original
/// settled and with both files on one page.
#[test]
fn resumed_copy_is_counted_only_where_money_counts_it() {
    with_e2(|| {
        let copy_lines = resumed(COPY, &[A, B_LATE, C, D]);
        let mut c = corpus("pause-counts-resume-settled");
        c.root(ROOT, &resumed(ROOT, &[A, B_LATE]));
        let old = ScanIndex::default();
        let first = ready(&c, &E2ScanFixture::default(), old.clone(), 100, false);
        let prior = settle(&c, &old, first, &mut e2_progress());
        c.write_at(&file(COPY), &copy_lines, COPY_BIRTH);
        let later = ready(&c, &E2ScanFixture::default(), prior, 100, false);
        let copy = body(&later, COPY).unwrap();
        assert_eq!(copy.request_count, 2, "money sets the copies aside");
        assert_eq!(counts(&later, COPY), own_cells());

        let mut c = corpus("pause-counts-resume-one-page");
        c.root(ROOT, &resumed(ROOT, &[A, B_LATE]));
        c.write_at(&file(COPY), &copy_lines, COPY_BIRTH);
        let both = ready(
            &c,
            &E2ScanFixture::default(),
            ScanIndex::default(),
            100,
            false,
        );
        assert_eq!(body(&both, COPY).unwrap().request_count, 2);
        assert_eq!(counts(&both, COPY), own_cells());
        assert_eq!(sizes(&both, COPY), sizes(&later, COPY));
    });
}

/// [money] Without the original, all four responses are billed and have
/// size cells. Only the three inside the cache window count for pauses.
#[test]
fn unproven_copy_counts_in_cells_as_in_money() {
    with_e2(|| {
        let mut c = corpus("pause-counts-resume-alone");
        c.write_at(&file(COPY), &resumed(COPY, &[A, B_LATE, C, D]), COPY_BIRTH);
        let page = page(&c, ScanIndex::default(), 100, false);
        assert_eq!(body(&page, COPY).unwrap().request_count, 4);
        assert_eq!(sizes(&page, COPY)["cells"][0]["requests"], 4);
        assert_eq!(
            counts(&page, COPY),
            member(
                "complete",
                vec![
                    cell(
                        SEVEN,
                        "claude-haiku-4-5",
                        None,
                        ("unknown", "first", "rebuilt", false, None),
                        [1, 20, 3, 5, 2, 0],
                    ),
                    cell(
                        SEVEN,
                        "claude-haiku-4-5",
                        None,
                        ("unknown", "lt_5m", "rebuilt", false, None),
                        [2, 40, 6, 10, 4, 40],
                    ),
                ]
            )
        );
    });
}

/// [money] A billed request before the cache window starts a size and
/// bust comparison across hours and models, also after a saved read.
#[test]
fn earlier_billed_requests_count_for_sizes_and_busts_only() {
    with_e2(|| {
        let mut c = corpus("sizes-across-birth");
        let early = usage_line(COPY, "a", "2026-08-02T06:50:00Z", HAIKU_5_5, [1, 0, 120_000, 0, 3]);
        let path = c.write_at(&file(COPY), &(early + &resumed(COPY, &[C])), COPY_BIRTH);
        let (session, index) = StateV2ColdSession::publish(
            Source::Claude,
            &ScanIndex::default(),
            &c.base.join("state"),
        );
        let prior = commit(&session, page(&c, index, 100, true));
        append(&path, &resumed(COPY, &[D]));
        let cold = page(&c, ScanIndex::default(), 100, false);
        let tail = hinted(&c, prior, 100, true, &[path]);
        assert!(tail.modes.0 == 0 && tail.modes.1 > 0);
        let expected = sizes(&cold, COPY);
        assert_eq!(expected["cells"].as_array().unwrap().len(), 2);
        assert_eq!(expected["bust_requests"], 1);
        assert_eq!(sizes(&tail, COPY), expected);
        assert_eq!(counts(&cold, COPY), own_cells());
        assert_eq!(counts(&tail, COPY), own_cells());
        assert_eq!(cache_list(&cold, COPY), cache_list(&tail, COPY));
    });
}

/// [money] An earlier response can withhold sizes without changing the
/// cache window, even when its id also occurs inside that window.
#[test]
fn uncountable_earlier_requests_keep_the_cache_window() {
    with_e2(|| {
        let own = usage_line(COPY, "c", C.1, HAIKU_5_5, [1, 90_000, 10_000, 0, 3])
            + &usage_line(COPY, "d", D.1, HAIKU_5_5, [1, 0, 100_000, 0, 3]);
        let mut c = corpus("sizes-own");
        c.write_at(&file(COPY), &own, COPY_BIRTH);
        let plain = page(&c, ScanIndex::default(), 100, false);
        assert_eq!(cache_list(&plain, COPY).1, ["d"]);
        let early = resumed(COPY, &[A]);
        let mut advised: serde_json::Value = serde_json::from_str(&early).unwrap();
        advised["message"]["usage"]["iterations"] = json!([
            {"type":"message","input_tokens":10,"output_tokens":10},
            {"type":"advisor_message","model":"claude-opus-4-8","input_tokens":30,"output_tokens":4}
        ]);
        let modelless = early.replace(",\"model\":\"claude-haiku-4-5\"", "");
        assert!(!modelless.contains("\"model\""));
        let repeated = line(COPY, "c", AT, 100).replace("msg-c", "msg-other");
        for (name, prefix, coverage) in [
            ("modelless", modelless, "complete"),
            ("advisor", format!("{advised}\n"), "complete"),
            ("repeated", repeated, "partial"),
        ] {
            let mut c = corpus(&format!("sizes-{name}"));
            c.write_at(&file(COPY), &(prefix + &own), COPY_BIRTH);
            let full = page(&c, ScanIndex::default(), 100, false);
            assert!(body(&full, COPY).unwrap().context_size_counts.is_none(), "{name}");
            let mut pauses = counts(&plain, COPY);
            pauses["coverage"] = json!(coverage);
            assert_eq!(counts(&full, COPY), pauses, "{name}");
            assert_eq!(cache_list(&full, COPY), cache_list(&plain, COPY), "{name}");
        }
    });
}

/// [regress] A `/branch` fork repeats its root's response inside the copy
/// slack. With the root on the page money skips the copy, and so do the
/// cells: the fork's first own request is `first`, not switched. [behaviour]
/// The fork alone (its root never read) counts the copy in money, and the
/// cells count it the same way.
#[test]
fn fork_copy_is_counted_only_where_money_counts_it() {
    with_e2(|| {
        let copied = "2026-08-02T07:02:30Z";
        let fork = fork_ref(COPY, ROOT)
            + &line(COPY, "original", copied, 10)
            + &line(COPY, "own", "2026-08-02T07:04:00Z", 20);
        let model = "claude-haiku-4-5";
        let own_first = cell(
            SEVEN,
            model,
            None,
            ("unknown", "first", "rebuilt", false, None),
            [1, 30, 3, 5, 2, 0],
        );

        let mut c = corpus("pause-counts-fork-with-root");
        c.root(ROOT, &line(ROOT, "original", copied, 10));
        c.write_at(&file(COPY), &fork, COPY_BIRTH);
        let both = page(&c, ScanIndex::default(), 100, false);
        assert_eq!(
            body(&both, COPY).unwrap().request_count,
            1,
            "money skips the copy"
        );
        assert_eq!(counts(&both, COPY), member("complete", vec![own_first]));
        assert_eq!(
            counts(&both, ROOT),
            member(
                "complete",
                vec![cell(
                    SEVEN,
                    model,
                    None,
                    ("unknown", "first", "rebuilt", false, None),
                    [1, 20, 3, 5, 2, 0],
                )]
            ),
            "the root counts its own response"
        );

        let mut c = corpus("pause-counts-fork-alone");
        c.write_at(&file(COPY), &fork, COPY_BIRTH);
        let alone = page(&c, ScanIndex::default(), 100, false);
        assert_eq!(
            body(&alone, COPY).unwrap().request_count,
            2,
            "money counts the copy"
        );
        assert_eq!(
            counts(&alone, COPY),
            member(
                "complete",
                vec![
                    cell(
                        SEVEN,
                        model,
                        None,
                        ("unknown", "first", "rebuilt", false, None),
                        [1, 20, 3, 5, 2, 0],
                    ),
                    cell(
                        SEVEN,
                        model,
                        None,
                        ("unknown", "lt_5m", "rebuilt", false, None),
                        [1, 30, 3, 5, 2, 20],
                    ),
                ]
            )
        );
        assert_eq!(cell_sums(&counts(&alone, COPY)), money_sums(&alone, COPY));
    });
}

/// [behaviour] Subagent files carry the provider's `isBuiltIn` flag from
/// their sidecar: true, false, or absent without one. The root has none.
#[test]
fn subagent_builtin_flag_comes_from_the_sidecar() {
    with_e2(|| {
        let mut c = corpus("pause-counts-builtin");
        c.root(ROOT, &line(ROOT, "root", AT, 10));
        for (agent, meta) in [
            (0, Some(r#"{"agentType":"Explore","isBuiltIn":true}"#)),
            (1, Some(r#"{"agentType":"reviewer","isBuiltIn":false}"#)),
            (2, None),
        ] {
            // Only a sidechain record admits a subagent file's posture.
            let mut record: serde_json::Value =
                serde_json::from_str(&line(ROOT, &format!("agent-{agent}"), AT, 5)).unwrap();
            record["isSidechain"] = json!(true);
            let path = c.agent(agent, &format!("{record}\n"));
            if let Some(meta) = meta {
                std::fs::write(path.with_extension("meta.json"), meta).unwrap();
            }
        }
        let page = page(&c, ScanIndex::default(), 100, false);
        for session in [
            ROOT,
            &format!("{ROOT}_agent-000"),
            &format!("{ROOT}_agent-002"),
        ] {
            assert_eq!(sizes(&page, session)["cells"][0]["requests"], 1);
        }
        let flag = |session: &str| counts(&page, session)["subagent_builtin"].clone();
        assert_eq!(flag(ROOT), serde_json::Value::Null);
        assert_eq!(flag(&format!("{ROOT}_agent-000")), json!(true));
        assert_eq!(flag(&format!("{ROOT}_agent-001")), json!(false));
        assert_eq!(flag(&format!("{ROOT}_agent-002")), serde_json::Value::Null);
        assert!(counts(&page, &format!("{ROOT}_agent-002"))["cells"]
            .as_array()
            .is_some_and(|cells| cells.len() == 1));
    });
}

/// [money] A Tail append after a restart that crosses a 5-60 minute pause,
/// an hour-long pause, a size band and an hour gives the cold Full's bodies,
/// and a quiet restart reads nothing. Positive control: two accounts, a
/// switch, a side call, an evidence gap and tagged rows.
#[test]
fn tail_append_across_pauses_matches_cold_full() {
    with_e2(|| {
        let (c, path) = placement_corpus("pause-counts-tail");
        let (session, index) = StateV2ColdSession::publish(
            Source::Claude,
            &ScanIndex::default(),
            &c.base.join("state"),
        );
        let prior = commit(&session, page(&c, index, 100, true));
        let model = "claude-haiku-4-5";
        // The subagent grows too, so the Tail page re-emits the whole family.
        let agent = c.root.join(format!("{ROOT}/subagents/agent-000.jsonl"));
        append(
            &agent,
            &line(ROOT, "agent-later", "2026-08-02T08:46:00Z", 3),
        );
        append(
            &path,
            &(usage_line(
                ROOT,
                "x1",
                "2026-08-02T07:40:00Z",
                model,
                [1_000, 0, 249_000, 0, 5],
            ) + &usage_line(
                ROOT,
                "x2",
                "2026-08-02T08:45:00Z",
                model,
                [500, 240_000, 0, 9_500, 5],
            )),
        );
        let cold_page = page(&c, ScanIndex::default(), 100, false);
        let cells = counts(&cold_page, ROOT)["cells"].clone();
        assert!(
            cells.as_array().unwrap().contains(&cell(
                EIGHT,
                model,
                None,
                ("1h", "gt_60m", "warm", true, Some("200_300k")),
                [1, 250_000, 240_000, 0, 9_500, 250_000],
            )),
            "the appended return to 1 hour: {cells}"
        );
        // After a both-bucket request the lifetime was unknown: no switch.
        assert!(cells.as_array().unwrap().iter().any(|cell| {
            cell["gap_bin"] == "5_60m"
                && cell["lifetime"] == "5m"
                && cell["switched"] == false
                && cell["prior_size_band"] == "lt_100k"
        }));
        let cold = result(&cold_page, Mode::ColdFull);
        assert!(
            accounts(&cold).len() >= 2,
            "positive control: two placed accounts"
        );
        let tail = hinted(&c, prior, 100, true, &[path, agent]);
        assert_eq!(tail.modes.0, 0, "same cursor, no Full");
        assert!(tail.modes.1 > 0, "the append is read by Tail");
        money_oracle::assert_equivalent(&cold, &result(&tail, Mode::Restart));
        let index = commit(&session, tail);
        let ((quiet, _), consumed) = fixture::observe_consumed(|| {
            let quiet = page(&c, index, 100, true);
            let modes = quiet.modes;
            (quiet, modes)
        });
        assert!(quiet.scan.snapshots.is_empty());
        assert_eq!(consumed, 0, "quiet restart: no transcript consumption");
    });
}

/// [money] A progressive reply with multiple iterations contributes one peak
/// but all billed tokens. Without an exact request axis it cannot certify busts.
#[test]
fn progressive_reply_uses_largest_prompt_and_terminal_billing() {
    with_e2(|| {
        let mut c = corpus("size-progressive");
        let first = usage_line(ROOT, "a", AT, HAIKU_5_5, [1, 0, 0, 0, 1]);
        let mut last: serde_json::Value = serde_json::from_str(&usage_line(
            ROOT,
            "a",
            "2026-08-02T07:01:00Z",
            HAIKU_5_5,
            [120_000, 0, 0, 0, 4],
        ))
        .unwrap();
        last["message"]["usage"]["iterations"] = json!([
            {"input_tokens":200_000,"output_tokens":3},
            {"input_tokens":120_000,"output_tokens":4}
        ]);
        c.root(ROOT, &format!("{first}{last}\n"));
        let full = page(&c, ScanIndex::default(), 100, false);
        assert_eq!(
            sizes(&full, ROOT),
            json!({"schema_version":1,"cells":[{
                "bucket_start":SEVEN,"model":HAIKU_5_5,"context_bucket":"long",
                "size_band":"200_300k","requests":1,"prefix_tokens":320_000,
                "cache_read_tokens":0,"write_5m_tokens":0,"write_1h_tokens":0,"output_tokens":7
            }]})
        );
    });
}

/// [money] The marker ends the saved interval, even if the response after
/// it is zero. The next pair spans a model and hour change and still counts.
#[test]
fn compaction_and_bust_pairs_survive_tail_restart_and_upgrade() {
    with_e2(|| {
        for (mode, upgrade) in [
            (Mode::Ram, false),
            (Mode::DiskRestore, false),
            (Mode::Restart, false),
            (Mode::Restart, true),
        ] {
            let mut c = corpus(&format!("size-tail-{mode:?}-{upgrade}"));
            let marker = json!({"type":"system","subtype":"compact_boundary","sessionId":ROOT,
                "timestamp":"2026-08-02T07:01:00Z","compactMetadata":{"trigger":"auto","preTokens":100_000}});
            let path = c.root(
                ROOT,
                &(usage_line(ROOT, "a", AT, HAIKU_5_5, [1, 90_000, 10_000, 0, 3])
                    + &format!("{marker}\n")),
            );
            let (session, index) = StateV2ColdSession::publish(
                Source::Claude,
                &ScanIndex::default(),
                &c.base.join("state"),
            );
            let scanner = E2ScanFixture::capturing_identity();
            let mut first = c.raw(&scanner, index, 100, true, &[]);
            first.enrich(&c);
            let mut prior = commit(&session, first);
            if upgrade {
                prior = fixture::upgrade_from_legacy_store(&prior, &c.base.join("legacy.json"));
            }
            append(
                &path,
                &(usage_line(ROOT, "zero", "2026-08-02T07:02:00Z", HAIKU_5_5, [0; 5])
                    + &usage_line(
                        ROOT,
                        "b",
                        "2026-08-02T07:03:00Z",
                        HAIKU_5_5,
                        [1, 0, 50_000, 0, 4],
                    )
                    + &usage_line(ROOT, "c", EIGHT, "claude-haiku-4-5", [1, 0, 0, 0, 5])),
            );
            let full = page(&c, ScanIndex::default(), 100, false);
            assert_eq!(sizes(&full, ROOT)["bust_requests"], 1);
            // The response without usage is no cache request: the rebuild
            // follows "a", keeps the compaction and is no unexpected loss.
            let list = body(&full, ROOT).unwrap().cache_observations.as_ref();
            let rebuilt = serde_json::to_value(&list.unwrap().operations[0]).unwrap();
            assert_eq!(rebuilt["observation"]["affected_request_ref"], "b");
            assert_eq!(rebuilt["observation"]["previous"]["request_ref"], "a");
            assert!(rebuilt["observation"]["baseline_request_ref"].is_null());
            assert_eq!(rebuilt["observation"]["observation_kind"], "expected_rebuild");
            assert_eq!(rebuilt["observation"]["explanation_code"], "compaction");
            let mut grown = if mode == Mode::Ram {
                c.raw(&scanner, prior, 100, true, &[path])
            } else {
                c.raw(
                    &E2ScanFixture::capturing_identity(),
                    prior,
                    100,
                    true,
                    &[path],
                )
            };
            grown.enrich(&c);
            if !upgrade {
                assert!(grown.modes.1 > 0);
            }
            money_oracle::assert_equivalent(&result(&full, Mode::ColdFull), &result(&grown, mode));
            grown.finish();
        }
    });
}

/// [behaviour] A missing flat counter or a contradictory split cannot prove a
/// cache baseline. Both still have the billed size cells.
#[test]
fn incomplete_cache_evidence_omits_only_busts() {
    with_e2(|| {
        for missing in [true, false] {
            let mut c = corpus(if missing {
                "size-missing"
            } else {
                "size-conflict"
            });
            let mut a: serde_json::Value =
                serde_json::from_str(&usage_line(ROOT, "a", AT, HAIKU_5_5, [1, 0, 50_000, 0, 5]))
                    .unwrap();
            let usage = &mut a["message"]["usage"];
            if missing {
                usage
                    .as_object_mut()
                    .unwrap()
                    .remove("cache_creation_input_tokens");
            } else {
                usage["cache_creation_input_tokens"] = json!(1);
            }
            c.root(ROOT, &(format!("{a}\n") + &line(ROOT, "b", EIGHT, 10)));
            let full = page(&c, ScanIndex::default(), 100, false);
            assert!(sizes(&full, ROOT).get("bust_requests").is_none());
        }
    });
}

/// [money] Advisor tokens are billed on a row of their own that no size cell
/// holds, so the list is omitted, never sent partial. The same reply without
/// the advisor keeps it.
#[test]
fn an_advisor_part_omits_the_size_list() {
    const ADVISOR: &str = "claude-opus-4-8";
    with_e2(|| {
        for advised in [true, false] {
            let mut c = corpus(&format!("size-advisor-{advised}"));
            let mut reply: serde_json::Value =
                serde_json::from_str(&usage_line(ROOT, "a", AT, HAIKU_5_5, [10, 0, 0, 0, 2]))
                    .unwrap();
            let mut iterations =
                vec![json!({"type":"message","input_tokens":10,"output_tokens":2})];
            if advised {
                iterations.push(json!({"type":"advisor_message","model":ADVISOR,
                    "input_tokens":30,"output_tokens":4}));
            }
            reply["message"]["usage"]["iterations"] = json!(iterations);
            c.root(ROOT, &format!("{reply}\n"));
            let full = page(&c, ScanIndex::default(), 100, false);
            let advisor_rows: Vec<_> = billed(&full, ROOT)
                .into_iter()
                .filter(|((_, model, _), _)| model == ADVISOR)
                .map(|(_, sums)| sums)
                .collect();
            if advised {
                assert_eq!(advisor_rows, [[0, 30, 0, 0, 0, 4]]);
                assert!(body(&full, ROOT).unwrap().context_size_counts.is_none());
            } else {
                assert!(advisor_rows.is_empty());
                assert_eq!(sizes(&full, ROOT)["cells"][0]["prefix_tokens"], 10);
            }
        }
    });
}

/// A subagent response: only a sidechain record admits its file's posture.
fn agent_line(request: &str, at: &str, tokens: u64) -> String {
    let mut record: serde_json::Value =
        serde_json::from_str(&line(ROOT, request, at, tokens)).unwrap();
    record["isSidechain"] = json!(true);
    format!("{record}\n")
}

/// How the index holds a family file that is not on the page.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outside {
    /// Read on from its saved place.
    Unverified,
    Verified,
    Twin,
    /// Read only up to a sealed prefix.
    SealedPrefix,
    /// Its census record is of another revision.
    Stale,
    /// Its census record was made by an older reading of the transcript.
    OlderReading,
}

/// Read `c` Full, `outside` on from its saved place after `suffix`, then only
/// `grown` after its own. The page is not enriched yet.
fn grown_alone(
    c: &Corpus,
    (outside, suffix): (&Path, &str),
    (session_id, grown, own_suffix): (&str, &Path, &str),
) -> Page {
    // The saved places live as long as the session.
    let (session, index) = StateV2ColdSession::publish(
        Source::Claude,
        &ScanIndex::default(),
        &c.base.join("state"),
    );
    let prior = commit(&session, page(c, index, 100, true));
    append(outside, suffix);
    let hint = [outside.to_path_buf()];
    let prior = commit(&session, hinted(c, prior, 100, true, &hint));
    append(grown, own_suffix);
    let scanner = E2ScanFixture::capturing_identity();
    let page = c.raw(&scanner, prior, 100, true, &[grown.to_path_buf()]);
    assert_eq!(page.modes.0, 0, "same cursor, no Full");
    let read = page.scan.snapshots.iter().map(|i| &i.source_session_id);
    assert_eq!(read.collect::<Vec<_>>(), [session_id], "one file on the page");
    page
}

/// `page` enriched with the family file `outside` held as `case`.
fn enriched(c: &Corpus, page: &Page, outside: &Path, case: Outside) -> Page {
    let mut page = twin(page);
    let key = outside.to_str().unwrap();
    let census = page.index.claude_request_census_mut_for_test();
    let record = census.get(key).unwrap().clone();
    assert!(record.unverified_for_test(), "read on from its saved place");
    census.insert_for_test(
        key,
        record
            .with_unverified_for_test(!matches!(
                case,
                Outside::Verified | Outside::OlderReading
            ))
            .with_twin_for_test(case == Outside::Twin)
            .with_derivation_for_test(if case == Outside::OlderReading {
                CLAUDE_REQUEST_CENSUS_DERIVATION + 1
            } else {
                CLAUDE_REQUEST_CENSUS_DERIVATION
            }),
    );
    let entry = page.index.files.get_mut(key).unwrap();
    match case {
        Outside::SealedPrefix => {
            entry.scan_identity_version = Some("semantic_sync:v2+sampled_unverified:v2:0:p".into())
        }
        Outside::Stale => entry.source_file_fingerprint = "f".repeat(64),
        Outside::Unverified | Outside::Verified | Outside::Twin | Outside::OlderReading => {}
    }
    page.enrich(c);
    page
}

/// The session's cache list, and its rows' affected requests in order.
fn cache_list<'a>(
    page: &'a Page,
    session: &str,
) -> (
    &'a crate::snapshots::cache_observations::CacheObservations,
    Vec<&'a str>,
) {
    use crate::snapshots::cache_observations::Operation;
    let list = body(page, session).unwrap().cache_observations.as_ref();
    let list = list.expect("a cache list");
    let rows = list.operations.iter().map(|operation| match operation {
        Operation::Upsert { observation } => observation.affected_request_ref.as_str(),
        Operation::Retract { event_id } => panic!("a scan never retracts: {event_id}"),
    });
    (list, rows.collect())
}

/// Rereads `kept` tokens from cache, or rebuilds the whole prompt with 0.
fn cached_line(request: &str, at: &str, kept: u64) -> String {
    usage_line(ROOT, request, at, HAIKU_5_5, [1, kept, 100_000 - kept, 0, 3])
}

fn cached_agent_line(request: &str, at: &str, kept: u64) -> String {
    cached_line(request, at, kept).replacen('{', "{\"isSidechain\":true,", 1)
}

/// [regress] A subagent file read on from its saved place and outside the page
/// keeps the root's cache rows, pause and size counts. They equal a cold
/// read's, also once that file is verified. A path twin, a sealed prefix or a
/// record of another revision still withholds them.
#[test]
fn a_family_file_outside_the_page_keeps_the_rows_and_counts() {
    with_e2(|| {
        let mut c = corpus("pause-counts-outside");
        let root = c.root(
            ROOT,
            &(cached_line("r1", AT, 90_000) + &cached_line("r2", "2026-08-02T07:02:00Z", 0)),
        );
        let agent = c.agent(0, &agent_line("a1", "2026-08-02T07:02:30Z", 5));
        let read = grown_alone(
            &c,
            (&agent, &agent_line("a2", "2026-08-02T07:04:00Z", 6)),
            (ROOT, &root, &cached_line("r3", "2026-08-02T08:30:00Z", 0)),
        );
        let cold = page(&c, ScanIndex::default(), 100, false);
        assert_eq!(cache_list(&cold, ROOT).1, ["r2", "r3"]);
        let expected = (counts(&cold, ROOT), sizes(&cold, ROOT));
        assert_eq!(cell_sums(&expected.0), money_sums(&cold, ROOT));
        let alone = |case| enriched(&c, &read, &agent, case);
        for case in [Outside::Unverified, Outside::Verified] {
            let page = alone(case);
            assert_eq!((counts(&page, ROOT), sizes(&page, ROOT)), expected);
            assert_eq!(cache_list(&page, ROOT), cache_list(&cold, ROOT), "{case:?}");
        }
        for case in [Outside::Twin, Outside::SealedPrefix, Outside::Stale] {
            let page = alone(case);
            let item = body(&page, ROOT).unwrap();
            assert!(item.cache_pause_counts.is_none(), "{case:?}");
            assert!(item.context_size_counts.is_none(), "{case:?}");
            assert!(item.cache_observations.is_none(), "{case:?}");
        }

        // The pause and size counts alone are no reason to send a session again.
        let page = alone(Outside::Unverified);
        let item = body(&page, ROOT).unwrap().clone();
        let mut bare = item.clone();
        bare.cache_pause_counts = None;
        bare.context_size_counts = None;
        assert_eq!(
            crate::snapshots::snapshot_fingerprint(SOURCE, &bare),
            crate::snapshots::snapshot_fingerprint(SOURCE, &item)
        );
        assert_eq!(
            snapshot_upload_body_witness(&bare),
            snapshot_upload_body_witness(&item)
        );
        let mut progress = e2_progress();
        let (status, sent, _) = upload(&[bare], &mut progress, ack);
        assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
        assert_eq!(sent.len(), 1);
        let (status, sent, _) = upload(&[item], &mut progress, ack);
        assert_eq!(status.unwrap(), ResumableUploadResult::Completed);
        assert!(sent.is_empty(), "accepted without the counts, not sent again");
    });
}

/// [money] A subagent file repeats the root's last response. With the root read
/// on from its saved place and outside the page, the response counts at the
/// root: the subagent's money, counts and cache rows leave it out, as when
/// both are on one page. A root record that is no proof for the money fold
/// decides nothing: the subagent bills the response and lists its row.
#[test]
fn a_root_response_repeated_by_a_subagent_counts_once_with_the_root_outside() {
    // The fork's kept tokens, then the agent's first own response: within the
    // copy slack of a cold fork, or after it and lower than a warm fork.
    for (kept, own_at, own_kept, root_rows, billed_rows) in [
        (0, "2026-08-02T07:01:30Z", 90_000, &["fork"][..], ["fork", "a2"]),
        (90_000, "2026-08-02T07:02:30Z", 30_000, &[], ["a1", "a2"]),
    ] {
        with_e2(|| {
            let mut c = corpus("pause-counts-outside-root");
            let fork = "2026-08-02T07:01:00Z";
            let root = c.root(
                ROOT,
                &(cached_line("r1", AT, 90_000) + &cached_line("fork", fork, kept)),
            );
            let agent = c.agent(
                0,
                &(cached_agent_line("fork", fork, kept)
                    + &cached_agent_line("a1", own_at, own_kept)),
            );
            let child = format!("{ROOT}_agent-000");
            let read = grown_alone(
                &c,
                (&root, &line(ROOT, "r2", "2026-08-02T07:04:00Z", 30)),
                (
                    &child,
                    &agent,
                    &cached_agent_line("a2", "2026-08-02T07:20:00Z", 0),
                ),
            );
            let cold = page(&c, ScanIndex::default(), 100, false);
            assert_eq!(body(&cold, ROOT).unwrap().request_count, 3);
            assert_eq!(body(&cold, &child).unwrap().request_count, 2);
            assert_eq!(cache_list(&cold, ROOT).1, root_rows);
            assert_eq!(cache_list(&cold, &child).1, ["a2"]);
            assert_eq!(cache_list(&cold, &child).0.coverage, "complete");
            let expected = (counts(&cold, &child), sizes(&cold, &child));
            for case in [Outside::Unverified, Outside::Verified] {
                let page = enriched(&c, &read, &root, case);
                assert_eq!(body(&page, &child).unwrap().request_count, 2, "{case:?}");
                assert_eq!((counts(&page, &child), sizes(&page, &child)), expected);
                assert_eq!(cell_sums(&counts(&page, &child)), money_sums(&page, &child));
                assert_eq!(cache_list(&page, &child), cache_list(&cold, &child));
            }
            let page = enriched(&c, &read, &root, Outside::OlderReading);
            assert_eq!(body(&page, &child).unwrap().request_count, 3);
            assert_eq!(cache_list(&page, &child).1, billed_rows);
        });
    }
}

/// [money] A subagent file shares a request with an older one outside the page.
/// Its counts equal its own money, whether the older file was read on from its
/// saved place or verified. The money fold bills the request in both files, so
/// the later file, alone on its page, lists the request's row too.
#[test]
fn a_request_two_subagents_hold_is_counted_as_money_counts_it() {
    with_e2(|| {
        let mut c = corpus("pause-counts-outside-subagent");
        c.root(ROOT, &line(ROOT, "r1", AT, 10));
        let both = cached_agent_line("both", "2026-08-02T07:01:00Z", 0);
        let older = c.agent(
            0,
            &(both.clone() + &cached_agent_line("a1", "2026-08-02T07:01:30Z", 90_000)),
        );
        let later = c.agent(
            1,
            &(both + &cached_agent_line("b1", "2026-08-02T07:04:00Z", 90_000)),
        );
        let child = format!("{ROOT}_agent-001");
        let read = grown_alone(
            &c,
            (&older, &agent_line("a2", "2026-08-02T07:05:00Z", 6)),
            (
                &child,
                &later,
                &cached_agent_line("b2", "2026-08-02T07:20:00Z", 0),
            ),
        );
        let [unverified, verified] = [Outside::Unverified, Outside::Verified].map(|case| {
            let page = enriched(&c, &read, &older, case);
            assert_eq!(body(&page, &child).unwrap().request_count, 3, "{case:?}");
            assert_eq!(cell_sums(&counts(&page, &child)), money_sums(&page, &child));
            let (list, rows) = cache_list(&page, &child);
            assert_eq!(rows, ["both", "b2"], "{case:?}");
            assert_eq!(list.coverage, "complete");
            (counts(&page, &child), sizes(&page, &child), list.clone())
        });
        assert_eq!(unverified, verified);
    });
}

/// [money] Three subagent files start with the root's last response and share a
/// second one the root does not hold. Every file lists exactly the cold
/// requests its own money bills, the same read together and read alone: the
/// root's response at the root, the other one in each file.
#[test]
fn a_family_lists_the_rows_of_the_requests_each_file_bills() {
    // Each file's own response is within the copy slack of the shared one, or
    // after it.
    for (at, own_at) in (0..3).flat_map(|at| {
        ["2026-08-02T07:01:15Z", "2026-08-02T07:03:30Z"].map(move |own_at| (at, own_at))
    }) {
        with_e2(|| {
            let mut c = corpus("cache-rows-three-subagents");
            let fork = "2026-08-02T07:01:00Z";
            let root = c.root(
                ROOT,
                &(cached_line("r1", AT, 90_000) + &cached_line("fork", fork, 0)),
            );
            let agents = ["a", "b", "c"].map(|own| {
                cached_agent_line("fork", fork, 0)
                    + &cached_agent_line("shared", "2026-08-02T07:01:05Z", 0)
                    + &cached_agent_line(own, own_at, 90_000)
            });
            let mut paths = Vec::new();
            for (index, lines) in agents.iter().enumerate() {
                paths.push(c.agent(index, lines));
            }
            let child = format!("{ROOT}_agent-00{at}");
            let read = grown_alone(
                &c,
                (&root, &line(ROOT, "r2", "2026-08-02T07:04:00Z", 30)),
                (
                    &child,
                    &paths[at],
                    &cached_agent_line("late", "2026-08-02T07:20:00Z", 0),
                ),
            );
            let together = page(&c, ScanIndex::default(), 100, false);
            assert_eq!(cache_list(&together, ROOT).1, ["fork"]);
            assert_eq!(body(&together, ROOT).unwrap().request_count, 3);
            for index in 0..3 {
                let session = format!("{ROOT}_agent-00{index}");
                let (billed, rows) = if index == at {
                    (3, &["shared", "late"][..])
                } else {
                    (2, &["shared"][..])
                };
                assert_eq!(body(&together, &session).unwrap().request_count, billed);
                assert_eq!(cache_list(&together, &session).1, rows);
                assert_eq!(cache_list(&together, &session).0.coverage, "complete");
                assert_eq!(
                    cell_sums(&counts(&together, &session)),
                    money_sums(&together, &session)
                );
            }
            for case in [Outside::Unverified, Outside::Verified] {
                let alone = enriched(&c, &read, &root, case);
                assert_eq!(body(&alone, &child).unwrap().request_count, 3);
                assert_eq!(cache_list(&alone, &child), cache_list(&together, &child));
                let read = (counts(&alone, &child), sizes(&alone, &child));
                assert_eq!(cell_sums(&read.0), money_sums(&alone, &child));
                assert_eq!(read, (counts(&together, &child), sizes(&together, &child)));
            }
        });
    }
}

/// [money] A subagent file repeats the root's response and holds the same
/// request id once more with other cache counters. The id names no one request, so the
/// file sends a partial list with no rows: it neither lists nor retracts one.
#[test]
fn a_request_id_with_two_different_responses_sends_no_rows() {
    with_e2(|| {
        let mut c = corpus("cache-rows-conflicting-id");
        let fork = cached_line("fork", AT, 0);
        c.root(ROOT, &fork);
        let again = cached_agent_line("fork", "2026-08-02T07:01:00Z", 90_000)
            .replace("msg-fork", "msg-fork-again");
        c.agent(
            0,
            &(cached_agent_line("fork", AT, 0)
                + &again
                + &cached_agent_line("a1", "2026-08-02T07:01:10Z", 90_000)),
        );
        let cold = page(&c, ScanIndex::default(), 100, false);
        let (list, rows) = cache_list(&cold, &format!("{ROOT}_agent-000"));
        assert_eq!((list.coverage.as_str(), rows.len()), ("partial", 0));
        assert_eq!(cache_list(&cold, ROOT).1, ["fork"]);
    });
}

/// [money] A subagent file holds the root's request id twice, with the same
/// cache counters and different billed writes. The money fold sets one of the
/// two aside and bills the other here, so the file lists the request's row.
#[test]
fn a_request_id_billed_once_and_set_aside_once_keeps_its_row() {
    with_e2(|| {
        let mut c = corpus("cache-rows-repeated-id");
        let fork = cached_line("fork", AT, 0);
        c.root(ROOT, &fork);
        let copy = |line: String| line.replacen('{', "{\"isSidechain\":true,", 1);
        let again = usage_line(ROOT, "fork", AT, HAIKU_5_5, [1, 0, 0, 100_000, 3])
            .replace("msg-fork", "msg-fork-again");
        c.agent(
            0,
            &(copy(fork)
                + &copy(again)
                + &cached_agent_line("a1", "2026-08-02T07:01:10Z", 90_000)),
        );
        let cold = page(&c, ScanIndex::default(), 100, false);
        let child = format!("{ROOT}_agent-000");
        assert_eq!(body(&cold, &child).unwrap().request_count, 2);
        assert_eq!(cache_list(&cold, &child).1, ["fork"]);
    });
}

/// [regress] Claude Code's own message has no request id and no tokens: the
/// session keeps complete counts, read cold or on from its saved place. One
/// token, a missing or unreadable counter, or an advisor part does not.
#[test]
fn a_message_without_id_and_tokens_keeps_the_counts_complete() {
    let own = {
        let line = usage_line(ROOT, "x", "2026-08-02T07:01:00Z", "<synthetic>", [0; 5]);
        let mut line: serde_json::Value = serde_json::from_str(&line).unwrap();
        line.as_object_mut().unwrap().remove("requestId");
        line["message"]["usage"]["iterations"] = serde_json::Value::Null;
        line
    };
    let with = |field: &str, value: serde_json::Value| {
        let mut line = own.clone();
        line["message"]["usage"][field] = value;
        Some(line)
    };
    let missing = {
        let mut line = own.clone();
        let usage = line["message"]["usage"].as_object_mut().unwrap();
        usage.remove("cache_read_input_tokens");
        Some(line)
    };
    let call = |kind: &str, input: serde_json::Value| {
        json!([{"type":kind, "model":HAIKU_5_5, "input_tokens":input, "output_tokens":0}])
    };
    // The same message twice: the second line reads as empty, the first not.
    let twice = with("iterations", call("message", json!("bad")))
        .map(|bad| json!([bad, own.clone()]));
    let cases = [
        ("none", None, true),
        ("twice", twice, false),
        (
            "other-name",
            with("cacheCreation", json!({"ephemeral1hInputTokens":"bad"})),
            false,
        ),
        ("empty", Some(own.clone()), true),
        ("token", with("output_tokens", json!(1)), false),
        ("missing", missing, false),
        ("call", with("iterations", call("message", json!("bad"))), false),
        ("advisor", with("iterations", call("advisor_message", json!(7))), false),
        (
            "split",
            with("cache_creation", json!({"ephemeral_1h_input_tokens":"bad"})),
            false,
        ),
    ];
    with_e2(|| {
        let mut plain = None;
        for (name, own, complete) in cases {
            let mut c = corpus(&format!("counts-own-message-{name}"));
            let own = own.map_or_else(String::new, |own| match own.as_array() {
                Some(lines) => lines.iter().map(|line| format!("{line}\n")).collect(),
                None => format!("{own}\n"),
            });
            let path = c.root(ROOT, &(cached_line("r1", AT, 90_000) + &own));
            let (session, index) = StateV2ColdSession::publish(
                Source::Claude,
                &ScanIndex::default(),
                &c.base.join("state"),
            );
            let prior = commit(&session, page(&c, index, 100, true));
            append(&path, &cached_line("r2", "2026-08-02T07:02:00Z", 0));
            let cold = page(&c, ScanIndex::default(), 100, false);
            let on = hinted(&c, prior, 100, true, &[path]);
            assert!(on.modes.0 == 0 && on.modes.1 > 0, "{name}: read on");
            for page in [cold, on] {
                let coverage = &counts(&page, ROOT)["coverage"];
                if !complete {
                    assert_eq!(coverage, "partial", "{name}");
                    assert!(body(&page, ROOT).unwrap().context_size_counts.is_none());
                    continue;
                }
                assert_eq!(coverage, "complete", "{name}");
                let read = (counts(&page, ROOT), sizes(&page, ROOT));
                assert_eq!(plain.get_or_insert(read.clone()), &read, "{name}");
            }
        }
    });
}
