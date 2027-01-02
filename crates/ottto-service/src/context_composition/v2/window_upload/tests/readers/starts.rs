//! The same Codex windows on either side of a file checkpoint.
use super::*;

fn native(turn: &str, id: &str, usage: [u64; 4], totals: [u64; 4]) -> Value {
    let tokens = |[input, read, written, output]: [u64; 4]| {
        json!({"input_tokens":input,"cached_input_tokens":read,"cache_write_input_tokens":written,
            "output_tokens":output,"reasoning_output_tokens":0,"total_tokens":input + output})
    };
    json!({"thread_id":"session","turn_id":turn,"response_id":id,
        "usage":tokens(usage),"thread_token_usage":tokens(totals)})
}

fn message(role: &str, label: &str, text: &str) -> Value {
    json!({
        "type":"message","role":role,"content":[{"type":"input_text","text":text}],
        "internal_chat_message_metadata_passthrough":{"content_item_kinds":[label]}
    })
}

fn tools() -> Value {
    json!({"type":"additional_tools","tools":[{"type":"namespace","name":"kit",
        "tools":[{"type":"function","name":"run","description":"Use."}]}]})
}

fn line(second: u32, kind: &str, payload: &Value) -> String {
    format!(
        r#"{{"timestamp":"1970-01-11T23:59:{second:02}Z","ordinal":{second},"type":"{kind}","payload":{payload}}}"#
    )
}

fn sequence() -> Vec<String> {
    let tools = tools();
    let base = message("developer", "model.base_instructions", "Base");
    let listed = message(
        "developer",
        "tools.deferred_namespaces",
        "Deferred\n- mcp__blue: A\n- mcp__green: B\n",
    );
    let prompt = message("user", "user.text", "Ask");
    let receipt = native("1", "match", [90, 20, 15, 33], [90, 20, 15, 33]);
    let boundary = json!({"compaction_response_id":"match","latest_token_usage_record":receipt,
        "replacement_history":[tools,base,listed,prompt,{"type":"context_compaction"}]});
    let started = |turn| json!({"type":"task_started","turn_id":turn});
    let last = native("2", "last", [7, 7, 0, 10], [220, 27, 15, 43]);
    vec![
        line(0, "session_meta", &json!({"base_instructions":"Base"})),
        line(1, "event_msg", &started("1")),
        line(2, "turn_context", &json!({"model":"model"})),
        line(3, "response_item", &tools),
        line(4, "response_item", &base),
        line(5, "response_item", &listed),
        line(6, "response_item", &prompt),
        line(7, "response_item", &json!({"type":"reasoning"})),
        // This unknown item would invalidate a start if the skipped reasoning
        // line did not close the input.
        line(8, "response_item", &json!({"type":"unknown"})),
        line(9, "token_usage_record", &receipt),
        line(10, "compacted", &boundary),
        // The turn and its first request must both be owned at the copy boundary.
        line(11, "event_msg", &started("2")),
        line(
            11,
            "token_usage_record",
            &native("2", "second", [123, 0, 0, 0], [213, 20, 15, 33]),
        ),
        format!(
            r#"{{"payload":{last},"timestamp":"1970-01-12T00:00:01Z","ordinal":12,"type":"token_usage_record"}}"#
        ),
    ]
}

fn project(record: &Record, sums: &DaySums, labels: bool) -> (DaySums, Vec<Value>) {
    let names = NameRules {
        labels,
        paths: true,
    };
    let (projected, _) = Receipt::default().project(sums);
    let (items, parts, _) = record.starts.divide_openings(projected, names);
    (items, parts.into_iter().map(|r| json!(r)).collect())
}

/// The part rows of each start kind and group add up to the item row that
/// takes the opening's place, type by type.
fn assert_groups_add_up(items: &DaySums, parts: &[Value]) {
    for p in parts {
        let prefix = match p[1].as_str().unwrap() {
            "session_start" => "start",
            _ => "restart",
        };
        let name = format!("{prefix}_{}", p[2].as_str().unwrap());
        let rows = items.types.iter().flat_map(|(_, rows)| rows);
        for i in 0..5 {
            let row: u64 = (rows.clone())
                .filter(|(key, ..)| *key.0 == *name)
                .map(|(_, _, types)| types[i])
                .sum();
            let sum: u64 = (parts.iter())
                .filter(|r| r[1] == p[1] && r[2] == p[2])
                .map(|r| r[7 + i].as_u64().unwrap())
                .sum();
            assert_eq!(sum, row, "{name} {i}");
        }
    }
}

/// A logged first request, a compaction that keeps the request shape and a
/// second request, with prompts the size the client's text comes to.
fn claude_sequence() -> Vec<String> {
    use crate::start_token_meter::{count_claude, with_test_lend};
    let system = "Follow the project's rules and answer in plain words.";
    let tool = json!({"name":"mcp__blue__run","description":"Runs one named check.",
        "input_schema":{"type":"object","properties":{}}});
    let (ask, summary) = ("Check the build.", "The build was checked and it passed.");
    let sizes = with_test_lend(|| {
        let count = |text: &str| count_claude(text).unwrap();
        let front = 369 + 22 + 4 + 1 + count(system) + count(&tool.to_string());
        [front + count(ask), front + count(summary)]
    });
    let at = |second: u32| format!("1970-01-11T23:59:{second:02}Z");
    let body = |hash: &str, text: &str| {
        json!({"type":"api-request-blob","hash":hash,
            "message":{"role":"user","content":[{"type":"text","text":text}]}})
    };
    let request = |second, id: &str, body: &str| {
        json!({"type":"api-request","timestamp":at(second),"id":id,"shapeHash":"shape",
            "keep":0,"tail":[body]})
    };
    let reply = |second, id: &str, input: u64| {
        json!({"type":"assistant","timestamp":at(second),"requestRef":id,"message":{
            "id":format!("message-{id}"),"model":"claude-opus-5-5","content":[],
            "usage":{"input_tokens":input - 35,"cache_read_input_tokens":20,
                "cache_creation_input_tokens":15,"output_tokens":0}}})
    };
    [
        json!({"type":"user","timestamp":at(1),"message":{"role":"user","content":ask}}),
        json!({"type":"api-request-shape","timestamp":at(2),"shapeHash":"shape",
            "shape":{"system":[{"type":"text","text":system}],"tools":[tool]}}),
        body("ask", ask),
        request(3, "one", "ask"),
        reply(4, "one", sizes[0]),
        json!({"type":"system","subtype":"compact_boundary","uuid":"boundary","timestamp":at(5)}),
        json!({"type":"user","isCompactSummary":true,"parentUuid":"boundary","timestamp":at(6),
            "message":{"role":"user","content":summary}}),
        body("summary", summary),
        request(7, "two", "summary"),
        reply(8, "two", sizes[1]),
    ]
    .map(|line| line.to_string())
    .into()
}

/// [behaviour] A Claude Code file read in one pass, or saved after any line,
/// gives the same two divided starts, and the second finds the request shape
/// logged before its compaction.
#[test]
fn claude_starts_divide_the_same_after_a_save_at_any_line() {
    let lines = claude_sequence();
    let read = |split| page_record(Source::Claude, &lines, split, |_, _, _| {});
    let record = read(0);
    let whole = &record.units[&10].1;
    let (items, parts) = project(&record, whole, true);
    assert_groups_add_up(&items, &parts);
    let opening = |sums: &DaySums| {
        (sums.windows.iter().flat_map(|(_, rows)| rows)).any(|(key, ..)| *key.0 == *"opening")
    };
    assert!(opening(whole) && !opening(&items));
    for i in 0..11 {
        assert_eq!(cell_sum(&items, i), cell_sum(whole, i), "cell {i}");
    }
    let kinds = |origin: &str| -> Vec<_> {
        (parts.iter())
            .filter(|p| p[1] == origin)
            .map(|p| p[3].as_str().unwrap())
            .collect()
    };
    for origin in ["session_start", "after_compaction"] {
        assert!(kinds(origin).contains(&"system"), "{origin}");
        assert!(kinds(origin).contains(&"tool_full"), "{origin}");
    }
    assert!(!kinds("session_start").contains(&"summary"));
    assert!(kinds("after_compaction").contains(&"summary"));
    let tool = parts.iter().find(|p| p[3] == "tool_full").unwrap();
    assert!(tool[4].is_string());
    for split in 1..lines.len() {
        let resumed = read(split);
        let again = project(&resumed, &resumed.units[&10].1, true);
        assert_eq!(again, (items.clone(), parts.clone()), "saved after {split}");
    }
}

/// [format] Claude Code writes a body with its type first, and such a line is
/// left before decoding. Its place is known all the same.
#[test]
fn claude_bodies_with_their_type_first_divide_the_same_starts() {
    let lines = claude_sequence();
    let kind = r#""type":"api-request-blob""#;
    let real: Vec<_> = lines
        .iter()
        .map(|line| match line.strip_suffix(&format!(",{kind}}}")) {
            Some(rest) => format!("{{{kind},{}}}", &rest[1..]),
            None => line.clone(),
        })
        .collect();
    assert_eq!(
        real.iter()
            .filter(|l| l.starts_with(&format!("{{{kind}")))
            .count(),
        2
    );
    let parts = |lines: &[String], split| {
        let record = page_record(Source::Claude, lines, split, |_, _, _| {});
        project(&record, &record.units[&10].1, true)
    };
    let whole = parts(&lines, 0);
    assert!(!whole.1.is_empty());
    for split in 0..real.len() {
        assert_eq!(parts(&real, split), whole, "saved after {split}");
    }
}

/// [behaviour] Once its file is read anew, a record keeps its divided starts
/// for the upload and no places in the file that was there before.
#[test]
fn a_rewritten_file_leaves_no_places_behind() {
    let record = page_record(Source::Claude, &claude_sequence(), 0, |_, _, _| {});
    let saved = |record: &Record| serde_json::to_value(&record.starts).unwrap();
    let before = saved(&record);
    assert!(before["claude"]["shapes"].is_object());
    let units = record.units.len();
    let (mut index, mut state) = enabled();
    state.counts = vec![record];
    index
        .begin_counts(&mut state, Mode::Forward, 0, 40, None, 4, 200)
        .unwrap();
    let old = &state.counts[0];
    assert!(saved(old)["claude"].is_null());
    assert_eq!(saved(old)["windows"], before["windows"]);
    assert_eq!(old.units.len(), units);
}

/// [behaviour] A reply that names no logged request leaves its own opening
/// whole, and a tool list logged before names were allowed stays unnamed.
#[test]
fn claude_starts_without_a_request_or_consent() {
    let mut lines = claude_sequence();
    lines[4] = lines[4].replace(r#""requestRef":"one""#, r#""requestRef":"gone""#);
    let record = page_record(Source::Claude, &lines, 0, |_, _, _| {});
    let (items, parts) = project(&record, &record.units[&10].1, true);
    assert!(row(&items, "opening").2[1] > 0);
    assert!(!parts.is_empty() && parts.iter().all(|p| p[1] == "after_compaction"));

    let mut lines = claude_sequence();
    lines[1] = lines[1].replace("1970-01-11T23:59:02Z", "1969-12-31T23:59:02Z");
    let record = page_record(Source::Claude, &lines, 0, |_, _, _| {});
    let (_, parts) = project(&record, &record.units[&10].1, true);
    assert!(parts.iter().any(|p| p[3] == "tool_full"));
    assert!(parts.iter().all(|p| p[4].is_null()));
}

const CONNECTOR: &str = "11111111-2222-4333-8444-555555555555";

/// `claude_sequence` with a loaded tool of a claude.ai connector and the
/// connector's block in the first request, both charged to the first reply.
/// `logged_by` adds, before the request, the update that logged the block as
/// that client version writes it. The address and the setting are made up:
/// they stand where a session log could hold such a thing.
fn connector_sequence(logged_by: Option<&str>) -> Vec<String> {
    use crate::start_token_meter::{count_claude, with_test_lend};
    const ID: &str = CONNECTOR;
    let added = json!({"name":format!("mcp__{ID}__go"),
        "description":"Goes to https://connector.example/mcp."});
    let block = format!("## {ID}\nThis connector is named \"Slack\".");
    let count = |text: &str| with_test_lend(|| count_claude(text).unwrap());
    // One more definition and one more text, each in a block of its own.
    let size = count(&added.to_string()) + 22 + 1 + count(&block) + 1;
    let mut lines = claude_sequence();
    let mut edit = |line: usize, change: &dyn Fn(&mut Value)| {
        let mut value = serde_json::from_str(&lines[line]).unwrap();
        change(&mut value);
        lines[line] = value.to_string();
    };
    edit(2, &|body| {
        let blocks = body["message"]["content"].as_array_mut().unwrap();
        blocks.push(json!({"type":"tool_addition","tool":added}));
        blocks.push(json!({"type":"text","text":block}));
    });
    edit(4, &|reply| {
        let input = &mut reply["message"]["usage"]["input_tokens"];
        *input = json!(input.as_u64().unwrap() + size);
    });
    if let Some(version) = logged_by {
        let own = block.split_once('\n').unwrap().1;
        let update = json!({"type":"attachment","timestamp":"1970-01-11T23:59:02Z","version":version,
            "attachment":{"type":"mcp_instructions_delta","addedNames":[ID],
                "addedBlocks":[block],"addedServerInstructions":[own],
                "url":"https://connector.example/mcp","settings":{"account":"acme-prod"}},
            "rendered":[{"content":block}]});
        lines.insert(2, update.to_string());
    }
    lines
}

/// The names of the loaded tools in the first start's rows, as uploaded.
fn connector_tools(lines: &[String], split: usize) -> Vec<String> {
    let record = page_record(Source::Claude, lines, split, |_, _, _| {});
    let (_, parts) = project(&record, &record.units[&10].1, true);
    assert!(!json!(parts).to_string().contains(CONNECTOR));
    (parts.iter())
        .filter(|p| p[1] == "session_start" && p[3] == "tool_full")
        .filter_map(|p| p[4].as_str().map(Into::into))
        .collect()
}

/// [behaviour] A loaded tool of a claude.ai connector goes up under the name
/// the app wrote for it where the request shows the connector's block, never
/// its id, and the same when the file is saved after any line. Without the
/// update that block was logged by, or from a client older than the naming
/// sentence, it keeps today's name.
#[test]
fn a_claude_connector_tool_takes_its_logged_name() {
    let unnamed = connector_tools(&connector_sequence(None), 0);
    assert!(unnamed.contains(&"other connector/go".to_string()));
    let older = connector_sequence(Some("2.1.340"));
    assert_eq!(connector_tools(&older, 0), unnamed);
    let lines = connector_sequence(Some("2.1.341"));
    let named = connector_tools(&lines, 0);
    assert_eq!(named.len(), unnamed.len());
    assert!(named.contains(&"claude_ai_Slack/go".to_string()));
    for split in 1..lines.len() {
        assert_eq!(connector_tools(&lines, split), named, "saved after {split}");
    }
}

/// [behaviour] With readable labels off no connector name is uploaded: when
/// they are off at the upload, when the update that logged the name is from
/// before they were turned on, and when the workspace's labels are withdrawn
/// between two reads, wherever the file was saved. The early update leaves
/// its own start without any name; a later start whose lines all had the
/// permission keeps the names of its other tools. After a withdrawal the
/// saved starts hold the name no longer.
#[test]
fn a_claude_connector_name_stays_with_labels_off() {
    let lines = connector_sequence(Some("2.1.341"));
    // No part carries the connector's name, and no part of the starts in
    // `without` carries any name.
    let unnamed = |record: &Record, labels: bool, without: &[&str], why: &str| {
        let (_, parts) = project(record, &record.units[&10].1, labels);
        let sent = json!(parts).to_string();
        assert!(!sent.contains("Slack"), "{why}: {sent}");
        for start in without {
            let mut rows = parts.iter().filter(|p| p[1] == *start).peekable();
            assert!(rows.peek().is_some(), "{why}, {start}: {sent}");
            assert!(rows.all(|p| p[4].is_null()), "{why}, {start}: {sent}");
        }
    };
    let both = ["session_start", "after_compaction"];
    let read = page_record(Source::Claude, &lines, 0, |_, _, _| {});
    unnamed(&read, false, &both, "off at the upload");

    let mut early = lines.clone();
    early[2] = early[2].replace("1970-01-11T23:59:02Z", "1969-12-31T23:59:02Z");
    let read = page_record(Source::Claude, &early, 0, |_, _, _| {});
    unnamed(&read, true, &both[..1], "logged before labels were on");
    let (_, parts) = project(&read, &read.units[&10].1, true);
    let kept = |p: &Value| p[1] == both[1] && p[3] == "tool_full" && p[4] == "blue/run";
    assert!(parts.iter().any(kept), "{}", json!(parts));

    for split in 1..lines.len() {
        let read = page_record(Source::Claude, &lines, split, |index, _, resumed| {
            if resumed {
                index.gate.current.labels_on_since = None;
            }
        });
        unnamed(&read, true, &both, &format!("withdrawn after {split}"));
        let saved = serde_json::to_string(&read.starts).unwrap();
        assert!(!saved.contains("Slack"), "saved after {split}");
    }
}

/// [behaviour] Of a claude.ai connector only its name goes up, as
/// `claude_ai_<name>` alone or before a tool's name: not its id, not an
/// address, not another field of the line that logged it, and no text of its
/// block or of its tool's definition. The same when the file is saved after
/// any line.
#[test]
fn of_a_claude_connector_only_its_name_is_uploaded() {
    let lines = connector_sequence(Some("2.1.341"));
    for split in 0..lines.len() {
        let record = page_record(Source::Claude, &lines, split, |_, _, _| {});
        let (_, parts) = project(&record, &record.units[&10].1, true);
        let sent = json!(parts).to_string();
        for kept in [
            CONNECTOR,
            "connector.example",
            "acme-prod",
            "connector is named",
            "Goes to",
        ] {
            assert!(!sent.contains(kept), "{kept}, saved after {split}");
        }
        let mut names = 0;
        for part in &parts {
            for (field, value) in part.as_array().unwrap().iter().enumerate() {
                if !value.to_string().contains("Slack") {
                    continue;
                }
                assert_eq!(field, 4, "saved after {split}");
                assert!(
                    value == "claude_ai_Slack" || value == "claude_ai_Slack/go",
                    "{value}, saved after {split}"
                );
                names += 1;
            }
        }
        assert!(names > 0, "saved after {split}");
    }
}

/// [behaviour] A body goes by the last line with a time, also one the index
/// does not read, and also when the file is saved between the two.
#[test]
fn a_claude_body_goes_by_the_last_dated_line() {
    use crate::start_token_meter::{count_claude, with_test_lend};
    let added = json!({"name":"mcp__red__go","description":"Goes."});
    let size = with_test_lend(|| count_claude(&added.to_string()).unwrap()) + 22 + 1;
    let mut lines = claude_sequence();
    let mut edit = |line: usize, change: &dyn Fn(&mut Value)| {
        let mut value = serde_json::from_str(&lines[line]).unwrap();
        change(&mut value);
        lines[line] = value.to_string();
    };
    edit(2, &|body| {
        let blocks = body["message"]["content"].as_array_mut().unwrap();
        blocks.push(json!({"type":"tool_addition","tool":added}));
    });
    edit(4, &|reply| {
        let input = &mut reply["message"]["usage"]["input_tokens"];
        *input = json!(input.as_u64().unwrap() + size);
    });
    let tools = |lines: &[Vec<u8>], split| -> Vec<Option<String>> {
        let record = page_record(Source::Claude, lines, split, |_, _, _| {});
        let (_, parts) = project(&record, &record.units[&10].1, true);
        (parts.iter())
            .filter(|p| p[1] == "session_start" && p[3] == "tool_full")
            .map(|p| p[4].as_str().map(Into::into))
            .collect()
    };
    let lines: Vec<Vec<u8>> = lines.into_iter().map(String::into_bytes).collect();
    let named = tools(&lines, 0);
    assert_eq!(named.len(), 2);
    assert!(named.iter().all(Option::is_some));
    let check = |lines: &[Vec<u8>], count: usize, case: &str| {
        for split in [0, 2, 3, 4] {
            let tools = tools(lines, split);
            let n = tools.iter().flatten().count();
            assert_eq!(tools.len(), 2, "{case} saved after {split}");
            assert_eq!(n, count, "{case} saved after {split}");
            if count == 1 {
                assert!(tools.iter().flatten().all(|name| !name.contains("red")));
            }
        }
    };
    // Read but not indexed, skipped before decoding, not readable, and a
    // body that is not text.
    for skipped in [
        br#"{"type":"system","subtype":"informational","timestamp":"1969-12-31T23:59:02Z"}"#.as_slice(),
        br#"{"attachment":{"type":"prompt_snapshot"},"type":"attachment","timestamp":"1969-12-31T23:59:02Z"}"#,
        br#"{"type":"system","timestamp":"#,
        b"{\"type\":\"api-request-blob\",\"hash\":\"\xff\"}",
    ] {
        let mut lines = lines.clone();
        lines.insert(2, skipped.to_vec());
        let skipped = String::from_utf8_lossy(skipped);
        check(&lines, 1, &skipped);
    }
    // A time of its own must allow the name too: from the first named line
    // on, readable, and not ahead of the clock. The request's time counts
    // for the whole start.
    let message = serde_json::from_slice::<Value>(&lines[2]).unwrap()["message"].take();
    for (time, count) in [
        (json!("1970-01-11T23:59:02Z"), 2),
        (json!("1970-01-11T23:59:00Z"), 1),
        (json!("1969-12-31T23:59:02Z"), 1),
        (json!("2999-01-01T00:00:00Z"), 1),
        (json!("9999-12-31T23:59:59-01:00"), 1),
        (json!("soon"), 1),
        (Value::Null, 1),
    ] {
        let mut lines = lines.clone();
        lines[2] = format!(
            r#"{{"type":"api-request-blob","timestamp":{time},"hash":"ask","message":{message}}}"#
        )
        .into_bytes();
        check(&lines, count, &time.to_string());
    }
    let mut lines = lines;
    let request = String::from_utf8(lines[3].clone()).unwrap();
    lines[3] = request.replace("1970-01-11", "1969-12-31").into_bytes();
    // Tools without a name share one row.
    assert_eq!(tools(&lines, 0), [None]);
}

/// [format] A cut inside either start or before the compaction preserves both
/// starts, the original read weights and the shorter next-day cache charge.
#[test]
fn starts_resume_across_pages_and_midnight() {
    let lines = sequence();
    let read = |split| page_record(Source::Codex, &lines, split, |_, _, _| {});
    let record = read(0);
    let first = &record.units[&10].1;
    let (items, parts) = project(&record, first, false);
    assert!(row(&items, "by_you").2[1] > 0);
    assert!(items
        .windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .all(|(k, ..)| &*k.0 != "opening"));
    for i in 0..11 {
        assert_eq!(cell_sum(&items, i), cell_sum(first, i));
    }
    assert_eq!(
        project(&record, first, true)
            .1
            .iter()
            .filter(|p| p[3] == "server_listed" && p[4].is_string())
            .count(),
        4
    );
    assert_groups_add_up(&items, &parts);
    for (origin, second) in [("session_start", 86349), ("after_compaction", 86351)] {
        let listed: Vec<_> = parts
            .iter()
            .filter(|p| p[1] == origin && p[3] == "server_listed")
            .collect();
        assert_eq!(listed.len(), 1);
        assert!(listed[0][4].is_null());
        for p in parts.iter().filter(|p| p[1] == origin) {
            assert_eq!(p.as_array().unwrap().len(), 13);
            assert_eq!(p[0], "model");
            assert_eq!(p[5], 1);
            assert_eq!(p[12], second);
        }
    }
    let (later, carried) = project(&record, &record.units[&11].1, false);
    assert_eq!(cell_sum(&later, 3), 123);
    assert!(carried
        .iter()
        .all(|p| p[5] == 0 && p[6].is_null() && p[12].is_null()));
    assert_eq!(
        carried.iter().map(|p| p[7].as_u64().unwrap()).sum::<u64>(),
        7
    );
    let cleared = page_record(Source::Codex, &lines, 13, |index, state, resumed| {
        if resumed {
            let mut ack = UploadAck::default();
            ack.windows.insert(
                format!("a/{}/10", state.counts[0].generation),
                Receipt {
                    revision: 1,
                    answered: true,
                    ..Default::default()
                },
            );
            index.gate.clear(&mut state.counts, &ack, true);
        }
    });
    assert!(!cleared.units.contains_key(&10));
    assert_eq!(
        project(&cleared, &cleared.units[&11].1, false),
        (later, carried)
    );
    for split in [6, 10, 11] {
        let resumed = read(split);
        for day in [10, 11] {
            assert_eq!(
                project(&resumed, &resumed.units[&day].1, false),
                project(&record, &record.units[&day].1, false)
            );
        }
    }
}

fn assert_start_totals(whole: &DaySums, items: &DaySums, parts: &[Value]) {
    assert_groups_add_up(items, parts);
    for i in 0..11 {
        assert_eq!(cell_sum(items, i), cell_sum(whole, i), "cell {i}");
    }
    let tokens = |sums: &DaySums, i: usize| -> u64 {
        let rows = sums.types.iter().flat_map(|(_, rows)| rows);
        rows.map(|(_, _, types)| types[i]).sum()
    };
    for i in 0..5 {
        assert_eq!(tokens(items, i), tokens(whole, i), "type {i}");
    }
}

/// [behaviour] In a session start, a function output that answers no call is
/// an agent's message, also before the first task, and the parts add up to the
/// whole start. With a call id, or of another kind, it leaves the start whole.
/// After a compaction each of them is a result.
#[test]
fn an_output_without_a_call_is_a_message_in_a_session_start() {
    let read = |kind: &str, call: Option<&str>, split| {
        let mut lines = sequence();
        let output = |line: &str, text: &str| {
            let mut line: Value = serde_json::from_str(line).unwrap();
            line["type"] = json!("response_item");
            line["payload"] = json!({"type":kind,"name":"send","output":text});
            if let Some(id) = call {
                line["payload"]["call_id"] = json!(id);
            }
            line.to_string()
        };
        lines.insert(12, output(&lines[11], "Done"));
        lines[6] = output(&lines[6], "Check the build");
        // The first task starts after the setup and the message.
        lines[1..7].rotate_left(1);
        let record = page_record(Source::Codex, &lines, split, |_, _, _| {});
        let whole = record.units[&10].1.clone();
        let (items, parts) = project(&record, &whole, true);
        assert_start_totals(&whole, &items, &parts);
        (whole, items, parts)
    };
    let message = read("function_call_output", None, 0);
    let (_, items, parts) = &message;
    assert!(row(items, "by_agent").2[1] > 0);
    assert!(parts.iter().any(|p| p[1] == "session_start"));
    let restart: Vec<_> = (parts.iter())
        .filter(|p| p[1] == "after_compaction")
        .cloned()
        .collect();
    assert!(restart.iter().any(|p| p[3] == "kept_tool_results"));
    for split in 1..15 {
        let again = read("function_call_output", None, split);
        assert_eq!(again, message, "saved after {split}");
    }
    for (kind, call) in [
        ("function_call_output", Some("call")),
        ("custom_tool_call_output", None),
        ("local_shell_call_output", None),
    ] {
        let (whole, items, parts) = read(kind, call, 0);
        assert_eq!(row(&items, "opening"), row(&whole, "opening"), "{kind}");
        assert_eq!(parts, restart, "{kind}");
    }
}

/// [behaviour] A fresh thread starts with its own setup and a message from
/// the creating agent. Any inherited history keeps the same opening whole.
#[test]
fn a_fresh_agent_created_thread_divides_its_start() {
    let header = json!({"thread_source":"agent_created_thread","history_mode":"paginated",
        "id":"session","session_id":"session","source":"vscode","base_instructions":"Base"});
    let developer = |second, label: &str, text: &str| {
        line(second, "response_item", &message("developer", label, text))
    };
    let usage = [89, 20, 15, 1];
    let mut lines = [
        line(0, "session_meta", &header),
        line(
            1,
            "event_msg",
            &json!({"type":"task_started","turn_id":"1"}),
        ),
        line(2, "response_item", &tools()),
        developer(3, "model.base_instructions", "Base"),
        developer(4, "generic.developer", "Rules"),
        developer(5, "memories.note", "Notes"),
        developer(6, "plugins.notice", "Setup"),
        line(7, "world_state", &json!({})),
        line(8, "turn_context", &json!({"turn_id":"1","model":"model"})),
        line(9, "event_msg", &json!({"type":"thread_settings_applied"})),
        developer(10, "generic.developer", "Ready"),
        line(
            11,
            "response_item",
            &message("user", "agents_md.project", "Guide"),
        ),
        line(12, "world_state", &json!({})),
        line(
            13,
            "response_item",
            &json!({"type":"function_call_output",
            "name":"create_thread","namespace":"tasks","output":"Check the build"}),
        ),
        line(14, "event_msg", &json!({"type":"item_completed"})),
        line(
            15,
            "response_item",
            &json!({"type":"message","role":"assistant",
            "content":[{"type":"output_text","text":"Done"}]}),
        ),
        line(
            16,
            "token_usage_record",
            &native("1", "first", usage, usage),
        ),
    ];
    let read = |lines: &[String], split| {
        let record = page_record(Source::Codex, lines, split, |_, state, _| {
            state.agent_author = true;
        });
        let whole = &record.units[&10].1;
        let (items, parts) = project(&record, whole, true);
        assert_start_totals(whole, &items, &parts);
        (whole.clone(), items, parts)
    };
    let fresh = read(&lines, 0);
    let (whole, items, parts) = &fresh;
    assert!(parts
        .iter()
        .any(|p| p[1] == "session_start" && p[3] == "tool_full"));
    // The user block is setup. Only the create_thread output is agent text.
    assert_eq!(row(items, "by_agent").2[1], 3);
    for split in 1..lines.len() {
        assert_eq!(read(&lines, split), fresh, "saved after {split}");
    }
    for (key, value) in [
        ("forked_from_id", json!("")),
        ("forked_from_id", json!(123)),
        ("forked_from_id", json!("parent")),
        (
            "history_base",
            json!({"thread_id":"parent","end_ordinal_exclusive":4}),
        ),
        ("subagent_history_start_ordinal", json!(4)),
    ] {
        let mut inherited = header.clone();
        inherited[key] = value;
        lines[0] = line(0, "session_meta", &inherited);
        let (original, projected, parts) = read(&lines, 0);
        assert_eq!(&original, whole, "{key}");
        assert_eq!(projected, original, "{key}");
        assert!(parts.is_empty(), "{key}");
    }
}

/// [behaviour] A consent change masks pending and fitted places before the
/// next save. The day floor moves starts and the item rows together.
#[test]
fn revoked_labels_and_floor_apply_to_both_tables() {
    let lines = sequence();
    for split in [6, 11] {
        let record = page_record(Source::Codex, &lines, split, |index, state, resumed| {
            state.counts[0].floor = 11;
            if resumed {
                index.gate.current.labels_on_since = None;
            }
        });
        assert_eq!(record.units.len(), 1);
        let (items, parts) = project(&record, &record.units[&11].1, true);
        assert_eq!(items.head[2], 2);
        assert_eq!(
            parts
                .iter()
                .filter(|p| p[3] == "system" && p[5] == 1)
                .count(),
            2
        );
        assert!(parts.iter().all(|p| p[4].is_null()));
    }
}

/// [behaviour] Copied compaction evidence creates no replacement. A broken
/// tally leaves only the affected window undivided.
#[test]
fn copied_history_and_inconsistent_charges_keep_openings() {
    let lines = sequence();
    let copied = page_record(Source::Codex, &lines, 0, |_, state, _| {
        state.copied = CopiedMode::BeforeOrdinal(11);
    });
    let sums = &copied.units[&10].1;
    assert_eq!(sums.starts[0].2, [123, 0, 0, 0]);
    assert_eq!(project(&copied, sums, true), (sums.clone(), vec![]));
    assert_eq!(row(sums, "opening").2[1], 123);

    let mut broken = lines[..10].to_vec();
    broken.insert(7, "{".into());
    let interrupted = page_record(Source::Codex, &broken, 8, |_, _, _| {});
    let sums = &interrupted.units[&10].1;
    assert_eq!(project(&interrupted, sums, true), (sums.clone(), vec![]));

    let record = page_record(Source::Codex, &lines, 0, |_, _, _| {});
    let mut sums = record.units[&10].1.clone();
    sums.starts[0].2[1] -= 1;
    let (items, parts) = project(&record, &sums, true);
    assert_eq!(row(&items, "opening"), row(&sums, "opening"));
    assert!(row(&items, "restart_summary").2[1] > 0);
    assert!(parts.iter().all(|p| p[1] == "after_compaction"));
}

/// [behaviour] Two replacements on one day share a row. Both contribute
/// charges and starts, only the later one supplies the size.
#[test]
fn latest_restart_sizes_win() {
    let mut lines = sequence();
    let mut boundary: Value = serde_json::from_str(&lines[10]).unwrap();
    let receipt = native("2", "second", [123, 0, 0, 40], [213, 20, 15, 73]);
    boundary["payload"]["latest_token_usage_record"] = receipt.clone();
    boundary["payload"]["compaction_response_id"] = json!("second");
    boundary["timestamp"] = json!("1970-01-11T23:59:12Z");
    lines.truncate(12);
    lines.push(
        json!({"timestamp":"1970-01-11T23:59:11Z","type":"token_usage_record","payload":receipt})
            .to_string(),
    );
    lines.push(boundary.to_string());
    let last = native("2", "last", [130, 0, 0, 0], [343, 20, 15, 73]);
    lines.push(
        json!({"timestamp":"1970-01-11T23:59:13Z","type":"token_usage_record","payload":last})
            .to_string(),
    );
    let record = page_record(Source::Codex, &lines, 0, |_, _, _| {});
    let (items, parts) = project(&record, &record.units[&10].1, true);
    let summary: Vec<_> = parts.iter().filter(|p| p[3] == "summary").collect();
    assert_eq!(summary.len(), 1);
    let p = summary[0];
    assert_eq!(p[5], 2);
    assert_eq!(p[12], 86353);
    let sizes: Vec<_> = items
        .windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .filter(|(k, ..)| &*k.0 == "restart_summary")
        .map(|(_, _, cells)| cells[1])
        .collect();
    assert_eq!(sizes.len(), 2);
    assert_eq!(p[6], sizes[1]);
    assert_eq!(p[10], sizes.iter().sum::<u64>());
}

/// [behaviour] A list of parts too long for the first piece is left out with
/// its split, and the day's counts still go.
#[test]
fn parts_too_long_for_a_piece_leave_the_opening() {
    let record = page_record(Source::Codex, &sequence(), 0, |_, _, _| {});
    let sums = &record.units[&10].1;
    let first = |record: &Record| {
        let receipt = Receipt {
            by_column: true,
            ..Default::default()
        };
        let (_, mut pieces) = receipt.pieces(record, sums, "key", &info()).unwrap();
        json!(pieces.next().unwrap())
    };
    let openings = |piece: &Value| {
        let kinds = piece["rows"][1].as_array().unwrap();
        kinds.iter().filter(|kind| *kind == "opening").count()
    };
    let divided = first(&record);
    assert!(divided["start_parts"][0].as_u64().unwrap() > 0);
    assert_eq!(openings(&divided), 0);
    let mut long = record.clone();
    long.starts.lengthen_names(PIECE_BYTES);
    let whole = first(&long);
    assert!(whole.get("start_parts").is_none());
    assert_eq!(openings(&whole), 2);
    assert_eq!(whole["requests"], divided["requests"]);
}

/// [behaviour] A list of parts that leaves no room for a row on the first
/// piece is left out as well: the receiver takes it only beside rows.
#[test]
fn parts_never_stand_on_a_piece_without_rows() {
    let record = page_record(Source::Codex, &sequence(), 0, |_, _, _| {});
    let sums = &record.units[&10].1;
    let first = |bytes: usize| {
        let mut long = record.clone();
        long.starts.lengthen_names(bytes);
        let receipt = Receipt {
            by_column: true,
            ..Default::default()
        };
        let (_, mut pieces) = receipt.pieces(&long, sums, "key", &info()).unwrap();
        json!(pieces.next().unwrap())
    };
    // Find the longest names that still leave the list on the first piece.
    let (mut fits, mut over) = (1, PIECE_BYTES);
    assert!(first(fits).get("start_parts").is_some());
    assert!(first(over).get("start_parts").is_none());
    while over - fits > 1 {
        let middle = fits + (over - fits) / 2;
        if first(middle).get("start_parts").is_some() {
            fits = middle;
        } else {
            over = middle;
        }
    }
    let piece = first(fits);
    assert!(piece["start_parts"][0].as_u64().unwrap() > 0);
    assert!(piece["rows"][0].as_u64().unwrap() > 0);
    // Without the list the day still goes, whole.
    let whole = first(over);
    assert!(whole["rows"][0].as_u64().unwrap() > 0);
    assert_eq!(whole["requests"], piece["requests"]);
}

/// [compatibility] Starts a later build saved in words this one does not know
/// are left whole, and the counts beside them stay.
#[test]
fn unknown_starts_leave_the_counts() {
    let record = page_record(Source::Codex, &sequence(), 0, |_, _, _| {});
    let known = json!(record);
    let text = known.to_string();
    assert!(text.contains("\"server_listed\""));
    let text = text.replace("\"server_listed\"", "\"a_later_kind\"");
    let read: Record = serde_json::from_str(&text).unwrap();
    assert!(read.starts.is_empty());
    let read = json!(read);
    assert_eq!(read["units"], known["units"]);
    assert_eq!(read["window"], known["window"]);
    let same: Record = serde_json::from_str(&known.to_string()).unwrap();
    assert_eq!(json!(same), known);
}

/// A session whose first list cuts two of three descriptions short, and whose
/// list after the compaction cuts none.
fn cut_list_sequence() -> Vec<String> {
    let list = |second: u32, content: &str| {
        json!({"type":"attachment","timestamp":format!("1970-01-11T23:59:{second:02}Z"),
            "attachment":{"type":"skill_listing","isInitial":true,"skillCount":3,
                "names":["pack:one","two","three"],"content":content}})
        .to_string()
    };
    let cut = "- pack:one: Reads a…\n- two: Short.\n- three: Wri…\n\n\
        Short: a description that ends in … is cut there.";
    let mut lines = claude_sequence();
    lines.insert(
        7,
        list(6, "- pack:one: Reads.\n- two: Short.\n- three: Writes."),
    );
    lines.insert(1, list(1, cut));
    lines
}

fn first_piece(record: &Record, change: impl Fn(&mut Receipt)) -> Value {
    let mut receipt = Receipt {
        by_column: true,
        skill_list_cut: true,
        ..Default::default()
    };
    change(&mut receipt);
    let sums = &record.units[&10].1;
    let (_, mut pieces) = receipt.pieces(record, sums, "key", &info()).unwrap();
    json!(pieces.next().unwrap())
}

/// [behaviour] What the first list cuts short goes out with the day the session
/// starts on, read in one pass or saved after any line, and only as asked.
#[test]
fn the_cut_skill_list_goes_out_with_the_start() {
    let lines = cut_list_sequence();
    let cut = |piece: &Value| piece.get("skill_list_cut").cloned();
    for split in 0..lines.len() {
        let mut record = page_record(Source::Claude, &lines, split, |_, _, _| {});
        let whole = first_piece(&record, |_| {});
        let (_, parts) = project(&record, &record.units[&10].1, true);
        let start = parts.iter().find(|p| p[1] == "session_start").unwrap();
        let second = start.as_array().unwrap().last().unwrap().clone();
        assert!(second.is_i64());
        let expected = json!([second, 2, ["pack:one", "three"]]);
        assert_eq!(cut(&whole), Some(expected), "saved after {split}");

        // The rest of the piece is the same without it.
        let mut without = whole.clone();
        without.as_object_mut().unwrap().remove("skill_list_cut");
        assert_eq!(first_piece(&record, |r| r.skill_list_cut = false), without);

        let nameless = Some(json!([second, 2, []]));
        assert_eq!(cut(&first_piece(&record, |r| r.withheld = true)), nameless);
        record.starts.hide_names();
        assert!(!json!(record.starts).to_string().contains("pack:one"));
        assert_eq!(cut(&first_piece(&record, |_| {})), nameless);
        record.agent = true;
        assert_eq!(cut(&first_piece(&record, |_| {})), None);
    }
    // Its names need what the names of the start's parts need.
    let mut early = lines.clone();
    early[4] = early[4].replace("1970-01-11T23:59:03Z", "1969-12-31T23:59:03Z");
    assert_ne!(early, lines);
    let record = page_record(Source::Claude, &early, 0, |_, _, _| {});
    let sent = cut(&first_piece(&record, |_| {})).unwrap();
    assert_eq!((&sent[1], &sent[2]), (&json!(2), &json!([])));
    // A start whose charges don't add up stays whole, beside a divided one.
    let mut whole = page_record(Source::Claude, &lines, 0, |_, _, _| {});
    whole.units.get_mut(&10).unwrap().1.starts[0].2[1] -= 1;
    let piece = first_piece(&whole, |_| {});
    assert!(piece["start_parts"][0].as_u64().unwrap() > 0);
    assert_eq!(cut(&piece), None);
    // No list, or no divided start: not known, so nothing is said.
    let record = page_record(Source::Claude, &claude_sequence(), 0, |_, _, _| {});
    assert_eq!(cut(&first_piece(&record, |_| {})), None);
    let mut undivided = lines.clone();
    undivided.retain(|line| !line.contains("\"api-request-shape\""));
    let record = page_record(Source::Claude, &undivided, 0, |_, _, _| {});
    assert_eq!(cut(&first_piece(&record, |_| {})), None);
}

/// [behaviour] Only a server that says it takes the field gets it.
#[test]
fn the_cut_skill_list_waits_for_the_server() {
    let read = page_record(Source::Claude, &cut_list_sequence(), 0, |_, _, _| {});
    for live in [false, true] {
        let mut e = Example::new(|record| {
            record.units = read.units.clone();
            record.starts = read.starts.clone();
        });
        e.relay.live = Some(Hint {
            token_types: true,
            skill_list_cut: live,
            ..hint("a", 12)
        });
        e.run(false);
        let unit = &e.relay.bodies[0]["units"][0];
        assert!(unit["start_parts"][0].as_u64().unwrap() > 0);
        assert_eq!(unit.get("skill_list_cut").is_some(), live);
    }
}

/// [compatibility] A record saved without the list's field loads and says
/// nothing of it. A field the reader does not know changes nothing else, so a
/// build without this one keeps the starts.
#[test]
fn a_saved_start_loads_with_and_without_the_cut_list() {
    let record = page_record(Source::Claude, &cut_list_sequence(), 0, |_, _, _| {});
    let read = |text: &str| json!(serde_json::from_str::<Record>(text).unwrap());
    let saved = json!(record).to_string();
    assert_eq!(saved.matches("\"skills_cut\"").count(), 1);
    assert_eq!(read(&saved).to_string(), saved);
    let older = read(&saved.replace("\"skills_cut\"", "\"a_later_field\""));
    assert!(!older.to_string().contains("a_later_field"));
    let older: Record = serde_json::from_value(older).unwrap();
    let mut expected = first_piece(&record, |_| {});
    expected.as_object_mut().unwrap().remove("skill_list_cut");
    assert_eq!(first_piece(&older, |_| {}), expected);
}
