//! One synthetic Claude file through the session-day and folder senders.
use super::*;
use crate::context_composition::v2::connectors::Connectors;
use crate::start_token_meter::{count_claude, with_test_lend};
use window_upload::tests::{change_account, decode_columns, logout, typed_settings};

const ID: &str = "11111111-2222-4333-8444-555555555555";
const SECOND: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
// The whole server name is as long as an id, so a call weighs the same.
const NAME: &str = "CopperQuillOfTheNorthShore";
const SERVER: &str = "claude_ai_CopperQuillOfTheNorthShore";
const TOOL: &str = "claude_ai_CopperQuillOfTheNorthShore/send";
const OTHER: &str = "other connector/send";
const SOURCE: Source = Source::Claude;

struct Receiver {
    account: &'static str,
    first: Option<Day>,
    labels: bool,
    posts: Vec<Value>,
    daily: Vec<Value>,
}

impl Uploader for Receiver {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        let hint = json!({
            "destination":self.account, "at":base_now().unix_timestamp_nanos() as i64,
            "labels_on_since":self.labels.then_some(1),
            "names_first_day":self.first.unwrap_or(upload::ALL_DAYS), "folders":false
        });
        Ok(typed_settings(serde_json::from_value(hint)?))
    }

    fn daily_names(&self) -> upload::DailyNames {
        if self.labels {
            upload::DailyNames::From(self.first.unwrap_or(upload::ALL_DAYS))
        } else {
            upload::DailyNames::Off
        }
    }

    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        self.daily.push(request.clone());
        Ok(UploadReceipt::default())
    }

    fn post_windows(&mut self, bytes: &[u8]) -> anyhow::Result<window_upload::Reply> {
        let body: Value = serde_json::from_slice(bytes)?;
        let n = body["units"].as_array().unwrap().len();
        self.posts.push(body);
        Ok(window_upload::Reply::Answers(vec!["stored".into(); n]))
    }
}

struct Session {
    env: Env,
    path: PathBuf,
    receiver: Receiver,
}

impl Session {
    fn new() -> Self {
        let env = Env::new("connector-names");
        let mut s = Self {
            path: env.root.join("p/session.jsonl"),
            env,
            receiver: Receiver {
                account: "a",
                first: None,
                labels: true,
                posts: vec![],
                daily: vec![],
            },
        };
        s.confirm();
        s
    }

    // Place the synthetic day after the first confirmation.
    fn confirm(&mut self) {
        self.env.run(SOURCE, base_now(), Some(&mut self.receiver));
        let file = install_path(&self.env.state, SOURCE.label());
        let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
        install["gate"]["since_nanos"] = json!(1);
        install["gate"]["labels_confirmed_at"] = json!(1);
        checkpoint::write_json(&file, &install).unwrap();
    }

    fn append(&mut self, mut lines: Vec<Value>) {
        for line in &mut lines {
            line["cwd"] = json!(self.env.cwd());
            line["sessionId"] = json!("session");
            if line.get("timestamp").is_none() {
                line["timestamp"] = json!(ts(base_now().date(), 1));
            }
        }
        if self.path.exists() {
            append_records(&self.path, &lines);
        } else {
            write_records(&self.path, &lines);
        }
        self.receiver.posts.clear();
        self.receiver.daily.clear();
        self.env.run(SOURCE, base_now(), Some(&mut self.receiver));
        let all = json!([self.receiver.posts, self.receiver.daily]).to_string();
        for forbidden in [ID, SECOND, "This connector is named"] {
            assert!(!all.contains(forbidden));
        }
        if !self.receiver.labels {
            assert!(!all.contains(NAME));
        }
    }

    fn unit(&self) -> Value {
        decode_columns(self.receiver.posts.last().unwrap())["units"][0].clone()
    }

    fn saved(&self) -> StoredParse {
        self.env.scope(SOURCE).files["session.jsonl"].parse.clone()
    }

    fn calls(&self, tool: &str) -> u64 {
        self.receiver.daily.last().unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["window"] == "30d" && r["label"] == tool)
            .map(|r| r["calls"].as_u64().unwrap())
            .sum()
    }
}

fn note(id: &str, name: &str) -> Value {
    let block = format!("## {id}\nThis connector is named \"{name}\".");
    json!({"type":"attachment","version":"2.1.341",
        "attachment":{"type":"mcp_instructions_delta","addedNames":[id],"addedBlocks":[block]}})
}

fn reply(n: u32, calls: &[(&str, &str)]) -> Value {
    let mut blocks: Vec<_> = calls
        .iter()
        .enumerate()
        .map(|(i, (id, tool))| {
            let name = format!("mcp__{id}__{tool}");
            json!({"type":"tool_use","id":format!("t{n}-{i}"),"name":name,"input":{}})
        })
        .collect();
    blocks.push(json!({"type":"text","text":"ok"}));
    json!({"type":"assistant","timestamp":ts(base_now().date(),n),"requestId":format!("r{n}"),
        "message":{"model":"claude-haiku-4-5","id":format!("m{n}"),"stop_reason":"end_turn",
            "content":blocks,"usage":{"input_tokens":1000+n,"output_tokens":50}}})
}

fn result(n: u32, count: usize) -> Value {
    let blocks: Vec<_> = (0..count)
        .map(|i| {
            let id = format!("t{n}-{i}");
            json!({"type":"tool_result","tool_use_id":id,"content":"a useful result"})
        })
        .collect();
    json!({"type":"user","timestamp":ts(base_now().date(),n),"message":{"role":"user","content":blocks}})
}

fn opening(own: bool) -> Vec<Value> {
    let tool = format!("mcp__{ID}__send");
    let skill = format!("{ID}:post");
    let mut system = format!("The following deferred tools are now available:\n{tool}\nThe following skills are available:\n- {skill}: Post.\n");
    let mut lines = vec![
        note(ID, NAME),
        json!({"type":"attachment","attachment":{"type":"deferred_tools_delta","addedNames":[tool]}}),
        json!({"type":"attachment","attachment":{"type":"skill_listing","names":[skill]}}),
    ];
    if own {
        let update = note(ID, "InStart");
        system.push_str("# MCP Server Instructions\n");
        system.push_str(update["attachment"]["addedBlocks"][0].as_str().unwrap());
        lines.push(update);
    }
    let definition = json!({"name":tool});
    let size = with_test_lend(|| {
        let count = |s: &str| count_claude(s).unwrap();
        369 + 22
            + count(&definition.to_string())
            + 1
            + system.split_inclusive('\n').map(count).sum::<u64>()
    });
    let mut response = reply(2, &[(ID, "send")]);
    response["requestRef"] = json!("r2");
    response["message"]["usage"]["input_tokens"] = json!(size);
    lines.extend([
        json!({"type":"api-request-shape","shapeHash":"s","shape":{"tools":[definition],"system":[{"type":"text","text":system}]}}),
        json!({"type":"api-request","id":"r2","shapeHash":"s","keep":0,"tail":[]}),
        response, result(2,1), reply(3,&[])]);
    lines
}

/// [behaviour] A connector known by two ids is one connector: its calls, their
/// results and its definitions go by the one name in the session day and in
/// the folder totals, and so do the servers and tools of the session's start.
/// Labels off take the name out of both uploads and out of the open count.
#[test]
fn two_ids_with_one_name_are_one_connector() {
    let mut s = Session::new();
    s.append(opening(false));
    let parts = s.unit()["start_parts"].as_array().unwrap().clone();
    for (kind, name) in [("tool_full", TOOL), ("server_listed", SERVER)] {
        assert!(parts.iter().any(|r| r[3] == kind && r[4] == name));
    }
    // A skill that a connector serves has no name.
    assert!(parts.iter().any(|r| r[3] == "skill" && r[4].is_null()));
    let tools = [ID, SECOND].map(|id| json!({"name":format!("mcp__{id}__send")}));
    s.append(vec![
        note(SECOND, NAME),
        json!({"type":"api-request-shape","shape":{"tools":tools}}),
        reply(4, &[(ID, "send"), (SECOND, "send")]),
        result(4, 2),
        reply(5, &[]),
    ]);
    let unit = s.unit();
    for part in ["tool_call_text", "addon"] {
        let rows = unit["rows"].as_array().unwrap().iter();
        let rows: Vec<_> = rows.filter(|r| r[0] == part).collect();
        assert_eq!(rows.len(), 1, "{part}");
        assert_eq!(rows[0][1], TOOL);
    }
    let tools = unit["tools"].as_array().unwrap();
    assert!(tools.iter().all(|tool| tool[0] == TOOL));
    // One definition for each id: the second id's is not taken for the first's.
    assert_eq!(tools.iter().map(|r| r[2].as_u64().unwrap()).sum::<u64>(), 2);
    assert_eq!((s.calls(TOOL), s.calls(OTHER)), (3, 0));
    assert!(s.receiver.daily.last().unwrap()["parts"]
        .to_string()
        .contains(SERVER));

    s.append(vec![reply(6, &[(ID, "send")])]);
    s.receiver.labels = false;
    s.append(vec![result(6, 1), reply(7, &[])]);
    assert!(!s.receiver.posts.is_empty() && !s.receiver.daily.is_empty());
    assert!(!json!(s.saved().counts).to_string().contains(NAME));
    s.receiver.labels = true;
    s.append(vec![
        note(ID, NAME),
        reply(8, &[(ID, "send")]),
        result(8, 1),
        reply(9, &[]),
    ]);
    assert!(!s.unit().to_string().contains(NAME));
    s.env.cleanup();
}

/// [behaviour] A session that logs connectors by id counts exactly like the
/// same session of a terminal, which logs them by name: every row, share and
/// definition, beside other text of the same replies. What a call weighs does
/// not depend on the name: short names change nothing but the names.
#[test]
fn ids_count_like_a_terminal_session() {
    const LAST: &str = "claude_ai_SilverHarborOfTheEastBay";
    assert_eq!((SERVER.len(), LAST.len()), (ID.len(), 34));
    let last = format!("{LAST}ss");
    let day = |servers: [&str; 2], named: [&str; 2]| {
        let mut s = Session::new();
        let [a, b] = servers;
        let tools =
            [a, b].map(|id| json!({"name":format!("mcp__{id}__send"),"description":"Sends."}));
        let mut mixed = reply(3, &[(a, "send"), (b, "send"), (a, "read")]);
        mixed["message"]["usage"]["output_tokens"] = json!(101);
        let text = json!({"type":"text","text":"x".repeat(49)});
        mixed["message"]["content"]
            .as_array_mut()
            .unwrap()
            .insert(1, text);
        s.append(vec![
            note(ID, &named[0]["claude_ai_".len()..]),
            note(SECOND, &named[1]["claude_ai_".len()..]),
            json!({"type":"api-request-shape","shape":{"tools":tools}}),
            reply(2, &[(b, "send")]),
            result(2, 1),
            mixed,
            result(3, 3),
            reply(4, &[]),
        ]);
        let unit = s.unit();
        let daily = s.receiver.daily.last().unwrap();
        let seen = [
            &unit["rows"],
            &unit["tools"],
            &daily["tools"],
            &daily["parts"],
        ];
        let seen = seen.map(Value::clone);
        assert!(seen.iter().all(|list| !list.as_array().unwrap().is_empty()));
        s.env.cleanup();
        seen
    };
    let named = day([ID, SECOND], [SERVER, &last]);
    assert_eq!(named, day([SERVER, &last], [SERVER, &last]));
    // The notes are text themselves, so a short name makes their row smaller.
    let but_notes = |lists: [Value; 4]| {
        let rows = lists.iter().flat_map(|list| list.as_array().unwrap());
        let rows = rows.map(Value::to_string);
        let rows: Vec<_> = rows.filter(|r| !r.contains("start_not_measured")).collect();
        rows.join("\n")
    };
    let long = but_notes(named).replace(SERVER, "claude_ai_C");
    let short = but_notes(day([ID, SECOND], ["claude_ai_C", "claude_ai_S"]));
    assert_eq!(long.replace(&last, "claude_ai_S"), short);
}

/// [behaviour] The start's own text goes before the file's earlier notes. Two
/// names for one id in the file name no call.
#[test]
fn own_text_wins() {
    let mut s = Session::new();
    s.append(opening(true));
    let unit = s.unit();
    let parts = unit["start_parts"].as_array().unwrap();
    for kind in ["server_instructions", "server_listed", "tool_full"] {
        assert!(parts.iter().any(|r| r[3] == kind
            && r[4]
                .as_str()
                .is_some_and(|name| name.starts_with("claude_ai_InStart"))));
    }
    assert_eq!(s.calls(OTHER), 1);
    s.env.cleanup();
}

/// [behaviour] A name is fixed at the call, also when the reading stops before
/// the result. A second name for the id, one that can be sent or not, ends the
/// first for later calls.
#[test]
fn a_call_keeps_its_name_and_a_rename_ends_it() {
    let refused = "x".repeat(55);
    for renamed in ["Renamed", &refused] {
        let mut s = Session::new();
        s.append(vec![reply(2, &[(ID, "send")]), note(ID, NAME)]);
        s.append(vec![result(2, 1), reply(3, &[(ID, "send")])]);
        s.append(vec![
            note(ID, renamed),
            note(ID, NAME),
            result(3, 1),
            reply(4, &[(ID, "send")]),
            result(4, 1),
            reply(5, &[]),
        ]);
        assert_eq!((s.calls(OTHER), s.calls(TOOL)), (2, 1));
        let unit = s.unit();
        for (part, name, calls) in [("connector", OTHER, 2), ("addon", TOOL, 1)] {
            let rows = unit["rows"].as_array().unwrap().iter();
            let rows = rows.filter(|r| r[0] == part && r[1] == name);
            assert_eq!(rows.map(|r| r[5].as_u64().unwrap()).sum::<u64>(), calls);
        }
        s.env.cleanup();
    }
}

/// [behaviour] An older client's note, a copied one and one headed by another
/// id give no name. A definition keeps its first name until a compaction and
/// is loaded once, also one a saved count holds by its name alone.
#[test]
fn only_the_files_own_notes_name_and_a_definition_loads_once() {
    let mut s = Session::new();
    let mut old = note(ID, NAME);
    old["version"] = json!("2.1.340");
    let mut copied = note(ID, NAME);
    copied["forkedFrom"] = json!({"sessionId":"parent","messageUuid":"copy"});
    let shape =
        json!({"type":"api-request-shape","shape":{"tools":[{"name":format!("mcp__{ID}__send")}]}});
    s.append(vec![old, copied, shape.clone(), reply(2, &[(ID, "send")])]);
    assert!(json!(s.saved())["counts"][0].get("connectors").is_none());

    let mut unhashed = json!(s.saved());
    unhashed["counts"][0]["window"]
        .as_object_mut()
        .unwrap()
        .remove("tool_hashes");
    let mut unhashed: StoredParse = serde_json::from_value(unhashed).unwrap();
    let window = unhashed.counts[0].window.as_mut().unwrap();
    let tools = shape["shape"].to_string();
    let tools = Raw(Some(serde_json::from_str(&tools).unwrap()));
    let mut known = Connectors::default();
    known.learn(&note(ID, NAME)["attachment"]);
    assert!(!format!("{known:?}").contains(NAME));
    file::tool_list(window, [tools], true, SOURCE, &known);
    let loaded = json!(window)["tools"].clone();
    assert_eq!(
        (loaded.as_array().unwrap().len(), &loaded[0][0]),
        (1, &json!(OTHER))
    );

    s.append(vec![
        note(ID, NAME),
        shape.clone(),
        result(2, 1),
        reply(3, &[]),
    ]);
    let tools = s.unit()["tools"].clone();
    assert_eq!(tools.as_array().unwrap().len(), 1);
    assert_eq!((&tools[0][0], &tools[0][2]), (&json!(OTHER), &json!(1)));
    s.append(vec![
        json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"}),
        shape,
        reply(4, &[]),
    ]);
    let unit = s.unit();
    let mut tools = unit["tools"].as_array().unwrap().iter();
    assert!(tools.any(|r| r[0] == TOOL && r[2] == 1));
    s.env.cleanup();
}

/// [privacy] A note before the first day that may be named gives no name.
#[test]
fn an_early_note_gives_no_name() {
    let mut s = Session::new();
    s.receiver.first = Some(day_of(base_now().date()));
    let mut early = note(ID, NAME);
    let before = base_now() - time::Duration::seconds(1);
    early["timestamp"] = json!(before
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap());
    s.append(vec![
        early,
        reply(2, &[(ID, "send")]),
        result(2, 1),
        note(ID, NAME),
        reply(3, &[(ID, "send")]),
        result(3, 1),
        reply(4, &[]),
    ]);
    assert_eq!((s.calls(OTHER), s.calls(TOOL)), (1, 1));
    s.env.cleanup();
}

/// [privacy] Labels off erase the names of a session that has no reply yet,
/// without a new line in its file, also when the pass that read them stopped
/// before it saved its index.
#[test]
fn labels_off_reach_a_session_without_a_day() {
    for stopped in [false, true] {
        let mut s = Session::new();
        harvest::tests::set_crash_after(stopped.then_some(1));
        s.append(vec![note(ID, NAME)]);
        harvest::tests::set_crash_after(None);
        assert!(json!(s.saved().counts).to_string().contains(NAME));
        s.receiver.labels = false;
        s.env.run(SOURCE, base_now(), Some(&mut s.receiver));
        assert!(!json!(s.saved().counts).to_string().contains(NAME));
        let erased = json!(s.saved());
        s.env.run(SOURCE, base_now(), Some(&mut s.receiver));
        assert_eq!(json!(s.saved()), erased);
        assert!(s.receiver.posts.is_empty());
        s.env.cleanup();
    }
}

/// [privacy] After a sign-out, or a switch to another account, calls need a
/// new note in the same file.
#[test]
fn another_count_needs_its_own_note() {
    for switched in [false, true] {
        let mut s = Session::new();
        s.append(vec![note(ID, NAME), reply(2, &[])]);
        assert!(!s.saved().counts.last().unwrap().connectors.is_empty());
        if switched {
            change_account(&s.env.state);
            s.receiver.account = "b";
        } else {
            logout(&s.env.state);
        }
        s.confirm();
        s.append(vec![reply(3, &[])]);
        s.append(vec![
            json!({"type":"system","subtype":"compact_boundary","uuid":"next"}),
            reply(4, &[(ID, "send")]),
            result(4, 1),
            note(ID, NAME),
            reply(5, &[(ID, "send")]),
            result(5, 1),
            reply(6, &[]),
        ]);
        assert_eq!((s.calls(OTHER), s.calls(TOOL)), (1, 1));
        s.env.cleanup();
    }
}

/// [privacy] A call without a name that can be sent keeps the words it has
/// without one: the whole name is too long, an id stands in the tool, or the
/// name reads as a public product's, which labels off would show.
#[test]
fn a_name_that_cannot_be_sent_changes_nothing() {
    const THIRD: &str = "99999999-8888-4777-8666-555555555555";
    let mut s = Session::new();
    let nested = format!("read__{SECOND}");
    let calls = [
        (SECOND, "slack_send"),
        (ID, &nested),
        (THIRD, "send"),
        (ID, "slack_send"),
    ];
    s.append(vec![
        note(ID, NAME),
        note(SECOND, &"x".repeat(52)),
        note(THIRD, "Playwright"),
        reply(2, &calls),
        result(2, 4),
        reply(3, &[]),
    ]);
    let unit = s.unit();
    let rows = unit["rows"].as_array().unwrap();
    for (part, tool) in [
        ("connector", "Slack/slack_send"),
        ("connector", "other connector"),
        ("connector", OTHER),
        ("addon", &format!("{SERVER}/slack_send")),
    ] {
        assert!(rows.iter().any(|r| r[0] == part && r[1] == tool), "{tool}");
    }
    s.receiver.labels = false;
    s.append(vec![reply(4, &[])]);
    assert!(!s.unit().to_string().to_lowercase().contains("playwright"));
    s.env.cleanup();
}
