//! Claude Code writes `api-request-blob` diagnostic lines that repeat a tool
//! call and its answer. One call and one answer, repeated by such lines:
//! what the composition totals, the session days and the cost reader count.
use super::*;
use crate::snapshots::claude_request_money::e2::cache_oracle as money;

const ANSWER: &str = "clean output of one short command";

fn assistant(id: &str, time: &str, read: u64, write: u64, output: u64) -> Value {
    let mut line = money::change(0);
    line["timestamp"] = json!(format!("2026-08-02T{time}Z"));
    line["requestId"] = json!(id);
    line["message"] = json!({"id":id,"role":"assistant","model":"claude-haiku-4-5",
        "stop_reason":"end_turn","content":[],
        "usage":{"input_tokens":0,"cache_read_input_tokens":read,
            "cache_creation_input_tokens":write,"output_tokens":output}});
    line
}

/// Request, answer, `repeats` diagnostic copies of both, next request. As in
/// real transcripts, the copies carry no time and no usage.
fn lines(repeats: usize) -> Vec<Value> {
    let mut first = assistant("a", "10:00:00", 0, 100, 5);
    first["message"]["content"] = json!([{"type":"tool_use","id":"call","name":"Bash",
        "input":{"command":"git status --short"}}]);
    let mut answer = result(ANSWER);
    answer["timestamp"] = json!("2026-08-02T10:00:01Z");
    answer["message"]["role"] = json!("user");
    let copy = |line: &Value| {
        json!({"type":"api-request-blob","hash":"sample","sessionId":"session",
            "message":{"role":line["message"]["role"],"content":line["message"]["content"]}})
    };
    let copies = [copy(&first), copy(&answer)];
    let mut lines = vec![first, answer];
    for _ in 0..repeats {
        lines.extend(copies.clone());
    }
    lines.push(assistant("b", "10:00:10", 100, 20, 3));
    lines
}

/// The line as Claude Code writes it, or with its type after other keys.
fn text(mut line: Value, type_first: bool) -> String {
    if !type_first || line["type"] != "api-request-blob" {
        return line.to_string();
    }
    line.as_object_mut().unwrap().remove("type");
    line.to_string()
        .replacen('{', r#"{"type":"api-request-blob","#, 1)
}

/// (calls, tokens by tool, tokens by kind, tokens carried by later requests)
fn composition_totals(lines: Vec<Value>, type_first: bool) -> (u64, u64, u64, u64) {
    let day = ::time::Date::from_calendar_date(2026, ::time::Month::August, 2)
        .unwrap()
        .to_julian_day();
    let (_, mut state) = enabled();
    let mut agg = aggregate::Aggregate::default();
    let mut stats = Default::default();
    let mut out = LineSink {
        names_all_days: true,
        names_through: None,
        replay: Default::default(),
        replay_seed: None,
        history_cutoff: None,
        sink: Sink {
            base: &Default::default(),
            agg: &mut agg,
            contribution: &mut Default::default(),
            window: aggregate::Window::ending(day),
            generation: 1,
        },
        names: Names::Raw,
        stats: &mut stats,
        copied_before: None,
        fallback_day: day,
    };
    for line in lines {
        claude::handle_line(&mut out, &mut state, text(line, type_first).as_bytes());
    }
    assert_eq!(out.stats.bad_lines, 0);
    assert!(state.open_calls.is_empty(), "the call was answered");
    let tools = || agg.day_tools.values();
    (
        tools().map(|t| t.calls).sum(),
        tools().map(|t| t.tokens).sum(),
        agg.days.values().map(|b| b.tokens).sum(),
        agg.days.values().map(|b| b.residency).sum(),
    )
}

#[test]
fn composition_totals_count_a_repeated_result_once() {
    let once = composition_totals(lines(0), true);
    assert_eq!(once.0, 1);
    assert!(once.1 > 0 && once.3 > 0, "{once:?}");
    for type_first in [true, false] {
        for repeats in 1..=2 {
            assert_eq!(
                composition_totals(lines(repeats), type_first),
                once,
                "{repeats} repeats, type first: {type_first}"
            );
        }
    }
}

#[test]
fn session_days_count_a_repeated_result_once() {
    let once = finish_claude(lines(0));
    assert_eq!(once.head[0], 2);
    assert_eq!(row(&once, "git").2[0], 1);
    let types = once.types.iter().flat_map(|(_, rows)| rows);
    let git: Vec<_> = types.filter(|(key, ..)| &*key.0 == "git").collect();
    assert_eq!(git.len(), 1, "{once:?}");
    assert!(git[0].2.iter().sum::<u64>() > 0);
    for type_first in [true, false] {
        for repeats in 1..=2 {
            let lines = lines(repeats)
                .into_iter()
                .map(|line| text(line, type_first));
            let sums = read(Source::Claude, lines, true, CopiedMode::Own);
            assert_eq!(sums, once, "{repeats} repeats, type first: {type_first}");
        }
    }
}

#[test]
fn cost_reader_bills_only_the_requests() {
    let once = money::prefix(&lines(0), false);
    assert_eq!(once.0, 2);
    for repeats in 0..=2 {
        let lines = lines(repeats);
        let (slots, conflicts) = money::resolve(&lines);
        assert_eq!(conflicts, 0);
        // Each reply once, from its own line; never from a repeat.
        let billed: Vec<_> = slots.into_iter().map(|(_, lines)| lines).collect();
        assert_eq!(billed, [vec![0], vec![lines.len() - 1]]);
        assert_eq!(money::prefix(&lines, false), once, "{repeats} repeats");
    }
}

/// Cache read, one hour write, five minute write, input and output.
#[test]
fn item_tokens_equal_the_billed_tokens_with_repeats() {
    for repeats in 0..=2 {
        let lines = lines(repeats);
        let mut billed = [0; 5];
        for item in money::billed_items(&lines, None) {
            for grain in item.claude_money.as_ref().unwrap().entity.grains.values() {
                let t = &grain.tokens;
                let cells = [t.cache_read, t.cache_1h, t.cache_5m, t.input, t.output];
                for (sum, n) in billed.iter_mut().zip(cells) {
                    *sum += n;
                }
            }
        }
        assert_eq!(billed, [100, 0, 120, 0, 8]);
        let mut items = [0; 5];
        for (_, rows) in finish_claude(lines).types {
            for (.., cells) in rows {
                for (sum, n) in items.iter_mut().zip(cells) {
                    *sum += n;
                }
            }
        }
        assert_eq!(items, billed, "{repeats} repeats");
    }
}
