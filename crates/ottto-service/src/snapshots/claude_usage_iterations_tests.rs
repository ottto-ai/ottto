//! Claude usage stated only in `usage.iterations[]` (one entry per API call).
//!
//! Real transcripts carry part of a response's usage only in its iterations,
//! and the top level never exceeds their sum. Each billed kind counts the
//! larger of the two, never both. Fixtures are synthetic usage blocks only.
//!
//! An `advisor_message` iteration is the advisor tool's sub-inference on
//! another model: priced under that model, never inside the top level.
use crate::snapshots::*;
use serde_json::json;

const SESSION_EQUAL: &str = "1d164000-0000-4000-8000-00000000000a";
const SESSION_PARTIAL: &str = "1d164000-0000-4000-8000-00000000000b";

/// Billed kinds in order: input, output, cache read, cache write 5m and 1h.
type Billed = [u64; 5];

fn billed(input: u64, output: u64, read: u64, write_5m: u64, write_1h: u64) -> Value {
    json!({"input_tokens": input, "output_tokens": output, "cache_read_input_tokens": read,
        "cache_creation_input_tokens": write_5m + write_1h,
        "cache_creation": {"ephemeral_5m_input_tokens": write_5m, "ephemeral_1h_input_tokens": write_1h}})
}

fn counted(usage: &UsageTotals) -> Billed {
    [
        usage.input_tokens,
        usage.output_tokens,
        usage.cache_read_tokens,
        usage.cache_creation_5m_tokens,
        usage.cache_creation_1h_tokens,
    ]
}

/// Each observed class: (name, top level, iterations, counted usage).
fn classes() -> Vec<(&'static str, Value, Vec<Value>, Billed)> {
    let last = billed(3, 90, 70_000, 2_000, 0);
    let last_1h = billed(1, 10, 600, 0, 100);
    vec![
        (
            "top level equals the sum",
            billed(3, 50, 1_000, 200, 0),
            vec![billed(3, 50, 1_000, 200, 0)],
            [3, 50, 1_000, 200, 0],
        ),
        (
            // Flat fields all zero; the nested write restates the iteration's.
            "only the iteration carries usage",
            json!({"input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0,
                "cache_creation_input_tokens": 0,
                "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 1_684}}),
            vec![billed(2, 312, 894_911, 0, 1_684)],
            [2, 312, 894_911, 0, 1_684],
        ),
        (
            "top level restates the last of two calls",
            last.clone(),
            vec![billed(5, 120, 80_000, 4_000, 0), last],
            [8, 210, 150_000, 6_000, 0],
        ),
        (
            "1h writes, top level restates the last call",
            last_1h.clone(),
            vec![billed(1, 10, 500, 0, 300), last_1h],
            [2, 20, 1_100, 0, 400],
        ),
    ]
}

fn response(session: &str, n: usize, top: &Value, iterations: &[Value], at: &str) -> Value {
    let mut usage = top.clone();
    usage["iterations"] = json!(iterations);
    json!({"type": "assistant", "sessionId": session, "uuid": format!("u{n}"), "cwd": "/synthetic",
        "timestamp": at, "requestId": format!("req_{n}"), "message": {"id": format!("msg_{n}"),
        "model": "claude-opus-4-8", "role": "assistant", "usage": usage}})
}

/// [regress] A response whose usage sits only in `iterations[]`, in full or
/// beyond the top level's last call, is counted once per kind, and passes the
/// positive-usage check; a top level equal to the sum is not double counted.
#[test]
fn claude_usage_takes_the_larger_of_top_level_and_iterations_per_kind() {
    for (class, top, iterations, expected) in classes() {
        let line = response(
            SESSION_PARTIAL,
            0,
            &top,
            &iterations,
            "2026-11-02T10:00:00Z",
        );
        let usage = claude_code_delta_usage(&line).expect(class);
        assert_eq!(counted(&usage), expected, "{class}");
        assert!(
            recognized_positive_usage_shape(SnapshotSource::ClaudeCode, &line),
            "{class}"
        );
    }
}

/// [regress] A refusal fallback's declined first attempt, a call naming
/// another model than the line, is counted by `usage_iteration_model_differs`;
/// a call on the line's model, or naming none, is not.
#[test]
fn claude_iteration_on_another_model_is_counted() {
    let count = |line: &Value| {
        let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
        let ((), counts) = crate::local_resource_diagnostics::cache_lifecycle::observe(|| {
            apply_claude_code_line(line, &mut accumulator)
        });
        counts.usage_iteration_model_differs
    };
    let on = |model: &str, mut usage: Value| {
        usage["model"] = json!(model);
        usage
    };
    let at = "2026-11-02T10:00:00Z";
    let served = billed(2, 60, 50_500, 500, 0);
    let calls = [
        on("claude-sonnet-4-5", billed(4, 30, 50_000, 1_000, 0)),
        on("claude-opus-4-8", served.clone()),
    ];
    assert_eq!(count(&response(SESSION_PARTIAL, 0, &served, &calls, at)), 1);
    let same = [on("claude-opus-4-8", served.clone())];
    assert_eq!(count(&response(SESSION_PARTIAL, 0, &served, &same, at)), 0);
    // An advisor call is priced under its own model: not a fallback.
    let mut advised = on("claude-sonnet-4-5", billed(4, 30, 0, 0, 0));
    advised["type"] = json!("advisor_message");
    let advisor = [on("claude-opus-4-8", served.clone()), advised];
    assert_eq!(
        count(&response(SESSION_PARTIAL, 0, &served, &advisor, at)),
        0
    );
    for (class, top, iterations, _) in classes() {
        let line = response(SESSION_PARTIAL, 0, &top, &iterations, at);
        assert_eq!(count(&line), 0, "{class}");
    }
}

/// A numeric usage key the parser does not read, at the top level or in an
/// iteration, is counted by `usage_unknown_numeric_key`; known or non-numeric
/// keys are not, and the emitted items are byte-identical either way.
#[test]
fn claude_unknown_numeric_usage_keys_are_counted_without_changing_items() {
    let at = "2026-11-02T10:00:00Z";
    let parse = |line: &Value| {
        let (items, counts) = crate::local_resource_diagnostics::cache_lifecycle::observe(|| {
            let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
            apply_claude_code_line(line, &mut accumulator);
            accumulator.finalize_claude_responses();
            let path = std::path::Path::new("/synthetic/session.jsonl");
            accumulator.into_items(path, at, "fp".into(), None)
        });
        assert_eq!(items.len(), 1);
        (
            serde_json::to_string(&items).unwrap(),
            counts.usage_unknown_numeric_key,
        )
    };
    let mut top = billed(3, 50, 1_000, 200, 0);
    top["output_tokens_details"] = json!({"thinking_tokens": 20});
    let mut calls = [billed(3, 50, 1_000, 200, 0)];
    calls[0]["model"] = json!("claude-opus-4-8");
    let (known, count) = parse(&response(SESSION_PARTIAL, 0, &top, &calls, at));
    assert_eq!(count, 0);
    let (mut numeric_top, mut numeric_calls) = (top.clone(), calls.clone());
    numeric_top["new_tokens"] = json!(7);
    numeric_calls[0]["new_tokens"] = json!(9.5);
    let line = response(SESSION_PARTIAL, 0, &numeric_top, &numeric_calls, at);
    assert_eq!(parse(&line), (known.clone(), 2));
    let mut other = top.clone();
    other["new_label"] = json!("x");
    other["new_flag"] = json!(true);
    other["new_null"] = Value::Null;
    other["new_object"] = json!({"new_tokens": 1});
    let line = response(SESSION_PARTIAL, 0, &other, &calls, at);
    assert_eq!(parse(&line), (known, 0));
}

/// [money] Emitted money and placement equal a transcript whose top level
/// already states every call, so the fold adds exactly the iterations-only
/// usage.
/// A session with only top-level-equals-sum lines emits the top-level totals,
/// as before the fold.
#[test]
fn claude_iterations_fold_matches_a_complete_top_level() {
    let dir = crate::test_scratch::ScratchDir::canonical("claude-usage-iterations");
    let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
    let scan = |name: &str, complete: bool| {
        let root = dir.join(name);
        fs::create_dir_all(&root).unwrap();
        let equal = (0..3)
            .map(|n| {
                let usage = billed(3 + n as u64, 50, 1_000, 200, 0);
                let iterations = std::slice::from_ref(&usage);
                response(SESSION_EQUAL, 10 + n, &usage, iterations, &now).to_string() + "\n"
            })
            .collect::<String>();
        let partial = classes()
            .into_iter()
            .enumerate()
            .map(|(n, (_, top, iterations, [i, o, r, w5, w1]))| {
                let top = if complete {
                    billed(i, o, r, w5, w1)
                } else {
                    top
                };
                response(SESSION_PARTIAL, n, &top, &iterations, &now).to_string() + "\n"
            })
            .collect::<String>();
        fs::write(root.join(format!("{SESSION_EQUAL}.jsonl")), equal).unwrap();
        fs::write(root.join(format!("{SESSION_PARTIAL}.jsonl")), partial).unwrap();
        let (index, result) =
            crate::snapshots::source_erasure_tests::cold_full(&root, &now, ScanIndex::default());
        let route = sampled_scan::transition_fixture::scan_money(
            SnapshotSource::ClaudeCode,
            &index,
            &result,
        );
        (route, result)
    };
    let (complete, _) = scan("complete", true);
    let (as_written, result) = scan("as-written", false);
    // The oracle's money fields and placement, not the whole body: a top level
    // stating the sum of two calls also states a larger single prompt, so the
    // context watermarks rightly differ.
    use sampled_scan::transition_fixture::money_oracle::{
        assert_placement_equivalent, diff, FIELDS,
    };
    assert_eq!(complete.snapshots.len(), 2);
    assert_placement_equivalent(&complete, &as_written);
    let mut differences = Vec::new();
    for (entity, body) in &complete.snapshots {
        for field in FIELDS {
            let other = &as_written.snapshots[entity][*field];
            diff(
                &format!("{entity}/{field}"),
                &body[*field],
                other,
                &mut differences,
            );
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));

    let emitted = |session: &str| {
        let item = result
            .snapshots
            .iter()
            .find(|item| item.source_session_id == session)
            .expect(session);
        [
            item.input_tokens,
            item.output_tokens,
            item.cache_read_tokens,
            item.cache_creation_5m_tokens,
            item.cache_creation_1h_tokens,
        ]
    };
    assert_eq!(emitted(SESSION_EQUAL), [12, 150, 3_000, 600, 0]);
    // Top-level totals [7, 150, 71_600, 2_200, 1_784] plus the
    // iterations-only remainder [8, 442, 975_411, 4_000, 300].
    assert_eq!(emitted(SESSION_PARTIAL), [15, 592, 1_047_011, 6_200, 2_084]);
}

const SESSION_ADVISOR: &str = "1d164000-0000-4000-8000-00000000000c";

/// One assistant record in Claude Code's transcript envelope (2.1.347),
/// with a Sonnet executor and Anthropic's documented advisor usage shape.
fn advisor_record(n: usize, request: bool, top: Value, iterations: Value, at: &str) -> Value {
    let mut usage = top;
    usage["service_tier"] = json!("standard");
    usage["iterations"] = iterations;
    let mut record = json!({"parentUuid": format!("p{n}"), "isSidechain": false,
        "userType": "external", "cwd": "/synthetic", "sessionId": SESSION_ADVISOR,
        "version": "2.1.347", "gitBranch": "main", "type": "assistant",
        "uuid": format!("a{n}"), "timestamp": at,
        "message": {"id": format!("msg_adv{n}"), "type": "message", "role": "assistant",
            "model": "claude-sonnet-5-5", "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn", "stop_sequence": null, "usage": usage}});
    if request {
        record["requestId"] = json!(format!("req_adv{n}"));
    }
    record
}

fn call(kind: &str, model: Option<&str>, input: u64, output: u64, read: u64) -> Value {
    let mut call = json!({"type": kind, "input_tokens": input, "output_tokens": output,
        "cache_read_input_tokens": read, "cache_creation_input_tokens": 0});
    if let Some(model) = model {
        call["model"] = json!(model);
    }
    call
}

fn flat(input: u64, output: u64, read: u64) -> Value {
    json!({"input_tokens": input, "output_tokens": output, "cache_read_input_tokens": read,
        "cache_creation_input_tokens": 0,
        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}})
}

/// [money] [regress] An advisor iteration's tokens are priced under the
/// advisor model, on a row with no request of its own; the executor keeps its
/// own tokens and the request. A record the fold cannot own alone (no request
/// id) and an advisor entry naming no model stay on the executor's row. Every
/// token counts once. No real advisor transcript was available; the record
/// uses Anthropic's documented `usage.iterations[]` example.
#[test]
fn claude_advisor_iterations_are_priced_under_the_advisor_model() {
    let dir = crate::test_scratch::ScratchDir::canonical("claude-advisor-iterations");
    let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
    let opus = Some("claude-opus-5-5");
    let records = [
        // Executor 412 + 1,348 in, 89 + 442 out, 412 read; advisor 823 / 1,612.
        advisor_record(
            0,
            true,
            flat(1_760, 531, 412),
            json!([
                call("message", None, 412, 89, 0),
                call("advisor_message", opus, 823, 1_612, 0),
                call("message", None, 1_348, 442, 412)
            ]),
            &now,
        ),
        advisor_record(
            1,
            false,
            flat(5, 6, 0),
            json!([
                call("message", None, 5, 6, 0),
                call("advisor_message", opus, 7, 8, 0)
            ]),
            &now,
        ),
        advisor_record(
            2,
            true,
            flat(9, 10, 0),
            json!([
                call("message", None, 9, 10, 0),
                call("advisor_message", None, 11, 12, 0)
            ]),
            &now,
        ),
    ];
    let line = claude_code_delta_usage(&records[0]).unwrap();
    assert_eq!(counted(&line), [1_760, 531, 412, 0, 0]);

    let root = dir.join("projects");
    fs::create_dir_all(&root).unwrap();
    let contents = records
        .iter()
        .map(|record| record.to_string() + "\n")
        .collect::<String>();
    fs::write(root.join(format!("{SESSION_ADVISOR}.jsonl")), contents).unwrap();
    let (_, result) =
        crate::snapshots::source_erasure_tests::cold_full(&root, &now, ScanIndex::default());
    let item = result
        .snapshots
        .iter()
        .find(|item| item.source_session_id == SESSION_ADVISOR)
        .expect("advisor session");
    let rows = |model: &str| {
        item.model_usage
            .iter()
            .filter(|row| row.model == model)
            .fold([0u64; 4], |[requests, input, output, read], row| {
                [
                    requests + row.request_count,
                    input + row.input_tokens,
                    output + row.output_tokens,
                    read + row.cache_read_tokens,
                ]
            })
    };
    assert_eq!(rows("claude-opus-5-5"), [0, 823, 1_612, 0]);
    // 1,760 / 531 / 412, the id-less record whole (12 / 14) and the
    // model-less advisor entry on its executor (9 + 11 / 10 + 12).
    assert_eq!(rows("claude-sonnet-5-5"), [3, 1_792, 567, 412]);
    assert_eq!(
        [
            item.request_count,
            item.input_tokens,
            item.output_tokens,
            item.cache_read_tokens
        ],
        [3, 2_615, 2_179, 412]
    );
}

/// [money] [regress] One response keeps one accounting basis. Records that
/// already count advisor tokens in the response's own usage (an older
/// parser's, here an advisor entry naming no model, or an executor-less
/// first record) keep the next record on that basis, so the response
/// resolves instead of failing as a conflict; a response whose first records
/// carry no advisor tokens splits when its advisor appears late.
#[test]
fn claude_advisor_basis_is_kept_per_response() {
    let dir = crate::test_scratch::ScratchDir::canonical("claude-advisor-basis");
    let now = OffsetDateTime::now_utc();
    let at = |back: i64| {
        (now - ::time::Duration::seconds(back))
            .format(&Rfc3339)
            .unwrap()
    };
    let opus = Some("claude-opus-5-5");
    let record = |n: usize, top: Value, iterations: Value, when: &str| {
        advisor_record(n, true, top, iterations, when)
    };
    let records = [
        // Rolled up (no advisor model), then split: 150 then 120 + 50.
        record(
            0,
            flat(150, 1, 0),
            json!([
                call("message", None, 100, 1, 0),
                call("advisor_message", None, 50, 0, 0)
            ]),
            &at(4),
        ),
        record(
            0,
            flat(120, 1, 0),
            json!([
                call("message", None, 120, 1, 0),
                call("advisor_message", opus, 50, 0, 0)
            ]),
            &at(3),
        ),
        // No executor usage yet, then executor 30 + advisor 40.
        record(
            1,
            flat(0, 0, 0),
            json!([call("advisor_message", opus, 40, 0, 0)]),
            &at(4),
        ),
        record(
            1,
            flat(30, 1, 0),
            json!([
                call("message", None, 30, 1, 0),
                call("advisor_message", opus, 40, 0, 0)
            ]),
            &at(3),
        ),
        // Executor only, then its advisor appears late: split.
        record(2, flat(25, 1, 0), json!([]), &at(4)),
        record(
            2,
            flat(25, 1, 0),
            json!([
                call("message", None, 25, 1, 0),
                call("advisor_message", opus, 60, 0, 0)
            ]),
            &at(3),
        ),
    ];
    let root = dir.join("projects");
    fs::create_dir_all(&root).unwrap();
    let contents = records
        .iter()
        .map(|record| record.to_string() + "\n")
        .collect::<String>();
    fs::write(root.join(format!("{SESSION_ADVISOR}.jsonl")), contents).unwrap();
    let now = at(0);
    let (_, result) =
        crate::snapshots::source_erasure_tests::cold_full(&root, &now, ScanIndex::default());
    let item = result
        .snapshots
        .iter()
        .find(|item| item.source_session_id == SESSION_ADVISOR)
        .expect("advisor session");
    let rows = |model: &str| {
        item.model_usage
            .iter()
            .filter(|row| row.model == model)
            .fold([0u64; 2], |[requests, input], row| {
                [requests + row.request_count, input + row.input_tokens]
            })
    };
    // 170 and 70 on their rolled-up basis, 25 split from its late 60.
    assert_eq!(rows("claude-sonnet-5-5"), [3, 265]);
    assert_eq!(rows("claude-opus-5-5"), [0, 60]);
    assert_eq!([item.request_count, item.input_tokens], [3, 325]);
}

/// Parse two records of one response into one emitted item; `before` runs
/// between them (a saved book's state).
fn parse_response(
    first: &Value,
    second: &Value,
    before: impl FnOnce(&mut SnapshotAccumulator),
) -> SnapshotItem {
    let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    apply_claude_code_line(first, &mut accumulator);
    before(&mut accumulator);
    apply_claude_code_line(second, &mut accumulator);
    accumulator.finalize_claude_responses();
    let path = std::path::Path::new("/synthetic/session.jsonl");
    let mut items = accumulator.into_items(path, "2026-12-15T10:00:00Z", "fp".into(), None);
    assert_eq!(items.len(), 1);
    items.remove(0)
}

fn model_input(item: &SnapshotItem) -> Vec<(String, u64)> {
    let mut rows = BTreeMap::<String, u64>::new();
    for row in &item.model_usage {
        *rows.entry(row.model.clone()).or_default() += row.input_tokens;
    }
    rows.into_iter().collect()
}

/// [money] [regress] A response first admitted before the advisor split's
/// rule epoch (a book saved by an older build) keeps its advisor tokens in
/// its own usage on every later record; a response first admitted at the
/// split epoch splits. An advisor entry naming no model after the split is
/// never counted on top of the advisor part.
#[test]
fn claude_advisor_split_follows_the_response_epoch() {
    let opus = Some("claude-opus-5-5");
    let first = advisor_record(0, true, flat(100, 1, 0), json!([]), "2026-12-15T09:00:00Z");
    let grown = advisor_record(
        0,
        true,
        flat(160, 2, 0),
        json!([
            call("message", None, 160, 2, 0),
            call("advisor_message", opus, 50, 0, 0)
        ]),
        "2026-12-15T09:00:01Z",
    );
    let sonnet = |input: u64| ("claude-sonnet-5-5".to_string(), input);
    let opus_row = |input: u64| ("claude-opus-5-5".to_string(), input);
    let older = parse_response(&first, &grown, |accumulator| {
        let key = accumulator.claude_responses.slot_keys()[0].to_owned();
        accumulator
            .claude_responses
            .get_mut(&key)
            .expect("first record retained")
            .rule_epoch = crate::snapshots::claude_request_money::e2::ADVISOR_SPLIT_EPOCH - 1;
    });
    assert_eq!(model_input(&older), [sonnet(210)]);
    let current = parse_response(&first, &grown, |_| {});
    assert_eq!(model_input(&current), [opus_row(50), sonnet(160)]);

    let split = advisor_record(
        1,
        true,
        flat(100, 1, 0),
        json!([
            call("message", None, 100, 1, 0),
            call("advisor_message", opus, 50, 0, 0)
        ]),
        "2026-12-15T09:00:00Z",
    );
    let unnamed = advisor_record(
        1,
        true,
        flat(120, 2, 0),
        json!([
            call("message", None, 120, 2, 0),
            call("advisor_message", None, 50, 0, 0)
        ]),
        "2026-12-15T09:00:01Z",
    );
    let kept = parse_response(&split, &unnamed, |_| {});
    assert_eq!(model_input(&kept), [opus_row(50), sonnet(100)]);
}
