//! The reply a forked agent's file repeats from its parent.
use super::*;

/// The file's creation: 1970-01-11 10:00, in milliseconds.
const BIRTH: i64 = 10 * 86_400_000 + 36_000_000;
/// As Claude Code writes it. `json!` would sort the keys.
const NAMES_PARENT: &str = r#"{"type":"fork-context-ref","agentId":"a1","parentSessionId":"parent","parentLastUuid":"u1","contextLength":3}"#;

fn at(ms: i64) -> String {
    let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(BIRTH + ms) * 1_000_000);
    time.unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn user(ms: i64, text: &str) -> String {
    json!({"type":"user","timestamp":at(ms),"message":{"role":"user","content":text}}).to_string()
}

fn reply(id: &str, ms: i64, read: u64, write: u64, output: u64) -> Value {
    json!({"type":"assistant","timestamp":at(ms),"requestId":id,"message":{
        "id":id,"model":"claude-haiku-4-5","stop_reason":"end_turn",
        "content":[{"type":"text","text":"a short answer"}],
        "usage":{"input_tokens":0,"cache_read_input_tokens":read,
            "cache_creation_input_tokens":write,"output_tokens":output}}})
}

/// The parent's reply that launched the agent, 0.1 s before the file.
fn launching() -> Value {
    reply("parent", -100, 700, 200, 40)
}

/// The agent's own message, dated before its file too, and two replies.
fn own() -> [String; 4] {
    [
        user(-50, "look at the first folder"),
        reply("one", 1000, 0, 1200, 10).to_string(),
        user(2000, "now the second"),
        reply("two", 3000, 1200, 300, 20).to_string(),
    ]
}

fn file(first: &[&str]) -> Vec<String> {
    let lines: Vec<String> = first.iter().map(|line| (*line).into()).collect();
    [lines, own().to_vec()].concat()
}

/// The file's days and its own and copied lines, read with a stop after each
/// line in `cuts`.
fn read(lines: &[String], cuts: &[usize]) -> (Vec<Value>, [u64; 2]) {
    read_on(lines, lines, cuts)
}

/// As `read`, with the file holding `then` from the first stop on.
fn read_on(lines: &[String], then: &[String], cuts: &[usize]) -> (Vec<Value>, [u64; 2]) {
    // The reader compares the file's first bytes with exactly these.
    let names = |lines: &[String]| lines.iter().any(|l| l.contains("fork-context-ref"));
    let first = r#"{"type":"fork-context-ref""#;
    for lines in [lines, then] {
        assert!(!names(lines) || lines.iter().any(|l| l.starts_with(first)));
    }
    let dir = scratch("forked-agent");
    let path = dir.join("agent-a1.jsonl");
    fs::write(&path, lines.join("\n") + "\n").unwrap();
    let (mut index, mut state) = window_upload::tests::enabled();
    let end = |n: usize| lines[..n].iter().map(|l| l.len() as u64 + 1).sum();
    let mut offset = 0;
    for n in cuts.iter().copied().chain([lines.len()]) {
        if offset > 0 {
            fs::write(&path, then.join("\n") + "\n").unwrap();
            state = StoredParse::from_state(&state).into_state().unwrap();
            index
                .begin_counts(
                    &mut state,
                    harvest::Mode::Forward,
                    offset,
                    end(n),
                    None,
                    1,
                    100,
                )
                .unwrap();
        }
        state.own_from = Some(BIRTH);
        let file = File::open(&path).unwrap();
        let mut out = LineSink {
            replay: ReplayWatch::before(&file, offset).0,
            replay_seed: None,
            place: None,
            sink: Sink {
                base: &Aggregate::default(),
                agg: &mut Aggregate::default(),
                contribution: &mut Contribution::default(),
                window: wide(),
                generation: 1,
            },
            names: Names::Raw,
            stats: &mut LineStats::default(),
            copied_before: Some(BIRTH / 1000 - 60),
            fallback_day: 10,
        };
        let until = Instant::now() + Duration::from_secs(60);
        let read = read_lines(
            file,
            offset,
            end(n),
            Source::Claude,
            &mut state,
            &mut out,
            until,
        );
        offset = read.unwrap().offset;
        assert_eq!(offset, end(n));
        window_upload::finish(&mut state.counts, 1, n == lines.len());
        state.counts.last_mut().unwrap().through = offset;
    }
    fs::remove_dir_all(dir).unwrap();
    let record = serde_json::to_value(&state.counts[0]).unwrap();
    let units = record["units"].as_object().unwrap();
    let mut days: Vec<Value> = units.values().map(|unit| unit[1].clone()).collect();
    for day in &mut days {
        // A stop can change the order the rows are listed in.
        for table in ["windows", "types"] {
            for window in day[table].as_array_mut().into_iter().flatten() {
                window[1]
                    .as_array_mut()
                    .unwrap()
                    .sort_by_key(Value::to_string);
            }
        }
    }
    (days, [state.own_lines, state.copied_lines])
}

fn days(lines: &[String], cuts: &[usize]) -> Vec<Value> {
    read(lines, cuts).0
}

/// Requests, and the size the window opens at.
fn counted(first: &[&str]) -> [u64; 2] {
    let days = days(&file(first), &[]);
    [0, 3].map(|slot| {
        days.iter()
            .map(|day| day["head"][slot].as_u64().unwrap())
            .sum()
    })
}

/// A day's tokens by type, over all its rows.
fn by_type(days: &[Value]) -> [u64; 5] {
    let mut total = [0; 5];
    for window in days.iter().flat_map(|day| day["types"].as_array().unwrap()) {
        for row in window[1].as_array().unwrap() {
            for (sum, cell) in total.iter_mut().zip(row[2].as_array().unwrap()) {
                *sum += cell.as_u64().unwrap();
            }
        }
    }
    total
}

#[test]
fn a_forked_agents_file_counts_its_own_requests_only() {
    let lines = file(&[NAMES_PARENT, &launching().to_string()]);
    let whole = read(&lines, &[]);
    // The naming line, the agent's two messages and two replies are its own.
    assert_eq!(whole.1, [5, 1]);
    let [day] = &whole.0[..] else {
        panic!("one day");
    };
    // Two requests, one window, opened at the agent's own first prompt.
    assert_eq!(day["head"], json!([2, 0, 1, 1200, 0, 0, 0, 0, 0]));
    // The opening is read again once, by the second request.
    let key = |part| json!([part, null, null, null]);
    let model = "claude-haiku-4-5";
    assert_eq!(
        day["windows"][0][1],
        json!([
            [key("by_you"), model, [0, 290, 10, 0, 0, 0, 0, 0, 0, 290, 0]],
            [
                key("opening"),
                model,
                [0, 1200, 0, 1200, 0, 0, 0, 0, 0, 1200, 0]
            ],
            [
                key("reply_text"),
                model,
                [0, 10, 8, 0, 0, 0, 0, 0, 0, 10, 0]
            ],
        ])
    );
    for cut in 1..lines.len() {
        assert_eq!(read(&lines, &[cut]), whole, "cut after line {cut}");
    }
    let every: Vec<usize> = (1..lines.len()).collect();
    assert_eq!(read(&lines, &every), whole);
}

#[test]
fn a_forked_agents_tokens_by_type_stay_as_they_were() {
    let copy = launching();
    let mut marked = copy.clone();
    marked["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"u1"});
    let forked = |copy: &Value| days(&file(&[NAMES_PARENT, &copy.to_string()]), &[]);
    // Row by row as a copy that carries the marker.
    assert_eq!(forked(&copy), forked(&marked));
    // The totals the counter gave before it skipped the copy.
    assert_eq!(by_type(&forked(&copy)), [1200, 0, 1500, 0, 30]);
}

#[test]
fn a_parent_named_later_in_the_file_hides_no_reply() {
    let reply = launching().to_string();
    assert_eq!(counted(&["", NAMES_PARENT, &reply]), [3, 900]);
}

#[test]
fn a_line_before_the_copied_reply_leaves_it_counted() {
    let between = user(-200, "another line");
    let reply = launching().to_string();
    assert_eq!(counted(&[NAMES_PARENT, &between, &reply]), [3, 900]);
}

#[test]
fn the_same_reply_counts_in_a_file_that_names_no_parent() {
    let title = r#"{"type":"custom-title","customTitle":"a title"}"#;
    assert_eq!(counted(&[title, &launching().to_string()]), [3, 900]);
}

#[test]
fn a_forked_agents_file_without_own_replies_has_no_day() {
    let lines = [NAMES_PARENT.into(), launching().to_string()];
    assert_eq!(days(&lines, &[]), [] as [Value; 0]);
}

#[test]
fn only_the_first_reply_of_a_forked_agents_file_is_the_parents() {
    let second = reply("early", -20, 0, 800, 5).to_string();
    let first = launching().to_string();
    assert_eq!(counted(&[NAMES_PARENT, &first, &second]), [3, 800]);
}

#[test]
fn a_reply_without_a_time_is_never_the_parents() {
    let mut undated = launching();
    undated.as_object_mut().unwrap().remove("timestamp");
    assert_eq!(counted(&[NAMES_PARENT, &undated.to_string()]), [3, 900]);
}

#[test]
fn a_reply_as_old_as_its_file_is_the_agents_own() {
    let reply = reply("parent", 0, 700, 200, 40).to_string();
    assert_eq!(counted(&[NAMES_PARENT, &reply]), [3, 900]);
}

/// The parent's reply can stand on several lines. Only the first is skipped.
/// The others add no request, charge or opening; their lengths count.
#[test]
fn a_copied_replys_later_lines_add_only_their_lengths() {
    let first = launching().to_string();
    let mut later = launching();
    later["message"]["content"] = json!([{"type":"text","text":"another short answer"}]);
    let count = |lines: &[&str]| days(&file(lines), &[]);
    let one = count(&[NAMES_PARENT, &first]);
    let two = count(&[NAMES_PARENT, &first, &later.to_string()]);
    assert_eq!(two[0]["head"], one[0]["head"]);
    assert_eq!(by_type(&two), by_type(&one));
    let reply = |days: &[Value]| {
        let rows = days[0]["windows"][0][1].as_array().unwrap();
        rows.iter().find(|row| row[0][0] == "reply_text").unwrap()[2].clone()
    };
    assert_eq!(
        [reply(&one), reply(&two)],
        [
            json!([0, 10, 8, 0, 0, 0, 0, 0, 0, 10, 0]),
            json!([0, 10, 13, 0, 0, 0, 0, 0, 0, 10, 0]),
        ]
    );
}

/// A first line that names no parent, as long as the one that does. The copy
/// after it is counted, as builds before the rule counted every copy.
fn names_no_parent() -> String {
    let [open, close] = [r#"{"type":"custom-title","customTitle":""#, r#""}"#];
    let title = "a".repeat(NAMES_PARENT.len() - open.len() - close.len());
    format!("{open}{title}{close}")
}

/// The copy holds the call that launched the agent. The agent's first reply
/// makes such a call too, beside a text of the same length.
fn launches_another(first: &str) -> Vec<String> {
    let call = json!({"type":"tool_use","id":"t","name":"Agent","input":{}});
    let mut copy = launching();
    copy["message"]["content"] = json!([call]);
    let mut launches = reply("one", 1000, 0, 1200, 101);
    launches["message"]["content"] = json!([{"type":"text","text":"all done"}, call]);
    vec![
        first.to_string(),
        copy.to_string(),
        user(-50, "look at the first folder"),
        launches.to_string(),
        user(2000, "now the second"),
        // Its cache boundary stands 51 tokens into the reply above.
        reply("two", 3000, 1251, 149, 10).to_string(),
        user(4000, "and the third"),
        reply("three", 5000, 1400, 110, 20).to_string(),
    ]
}

/// What skipping an ordinary copy moves by type. Items of one reply stand in
/// the order their rows were first made, and the copy no longer makes the row
/// of its call first. So a reply that launches an agent too gives the odd
/// token to its other item, and a cache boundary inside it cuts them the
/// other way round.
#[test]
fn a_reply_that_launches_an_agent_swaps_its_two_items() {
    let rows = |first: &str| {
        let days = days(&launches_another(first), &[]);
        assert_eq!(by_type(&days), [2651, 0, 1459, 0, 131]);
        let rows = days[0]["types"][0][1].as_array().unwrap();
        let row = |part| rows.iter().find(|row| row[0][0] == part).unwrap()[2].clone();
        ["opening", "by_you", "reply_text", "tool_call_text"].map(row)
    };
    let same = [json!([2400, 0, 1200, 0, 0]), json!([99, 0, 199, 0, 0])];
    // As counted before: the call stands first, with 51 tokens.
    let [opening, by_you, text, call] = rows(&names_no_parent());
    assert_eq!([opening, by_you], same);
    assert_eq!(text, json!([50, 0, 60, 0, 80]));
    assert_eq!(call, json!([102, 0, 0, 0, 51]));
    // The text stands first now: the same 51 and 50 tokens, swapped.
    let [opening, by_you, text, call] = rows(NAMES_PARENT);
    assert_eq!([opening, by_you], same);
    assert_eq!(text, json!([102, 0, 10, 0, 81]));
    assert_eq!(call, json!([50, 0, 50, 0, 50]));
}

/// The build that reads the copy decides for the whole window, after an
/// update and after a step back to an earlier build.
#[test]
fn a_window_read_on_by_another_build_is_counted_one_way() {
    let before = launches_another(&names_no_parent());
    let now = launches_another(NAMES_PARENT);
    let [as_before, as_now] = [&before, &now].map(|lines| days(lines, &[]));
    assert_ne!(as_before, as_now);
    for cut in 1..now.len() {
        let updated = read_on(&before, &now, &[cut]).0;
        let stepped_back = read_on(&now, &before, &[cut]).0;
        // Only a stop before the copy leaves it to the second build.
        let [first, second] = if cut == 1 {
            [&stepped_back, &updated]
        } else {
            [&updated, &stepped_back]
        };
        assert_eq!(
            [first, second],
            [&as_before, &as_now],
            "cut after line {cut}"
        );
    }
}
