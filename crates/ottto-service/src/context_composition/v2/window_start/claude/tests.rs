use super::super::Tally;
use super::*;
use crate::composition_kinds::Author;
use crate::start_token_meter;
use serde_json::json;
use std::path::Path;

const CWD: &str = "/work/repo";
const INSTRUCTIONS: &str = "<system-reminder>\nCodebase and user instructions\nContents of /work/repo/CLAUDE.md:\nUse tabs.\n</system-reminder>";

fn ctx() -> LineCtx<'static> {
    LineCtx::v2(Request1::No, Some(Path::new(CWD)), true, Author::You)
}

fn count(text: &str) -> u64 {
    count_claude(text).unwrap()
}

/// A transcript in memory. The reply reads its lines again by place.
#[derive(Default)]
struct File {
    bytes: Vec<u8>,
    starts: Starts,
    skills_cut: Option<Parts>,
    connectors: Connectors,
}

impl File {
    fn feed(&mut self, lines: &[Value]) {
        for line in lines {
            self.feed_dated(line, line["type"] != "api-request-blob");
        }
    }

    fn feed_dated(&mut self, line: &Value, dated: bool) {
        self.feed_as(&line.to_string(), dated.then_some(true));
    }

    fn feed_text(&mut self, text: &str, dated: bool) {
        self.feed_as(text, dated.then_some(true));
    }

    /// A line with a time of its own may be named or not, by its day.
    fn feed_as(&mut self, text: &str, labels: Option<bool>) {
        let at = At {
            offset: self.bytes.len() as u64,
            len: text.len() as u64,
            digest: 0,
        };
        self.bytes.extend_from_slice(text.as_bytes());
        self.bytes.push(b'\n');
        let _ = (self.starts).line(at, text, &ctx(), labels, ("", Raw::default()));
    }

    fn reply(&mut self, request: &str, measured_input: u64, labels: bool) -> Option<Places> {
        self.reply_in(request, measured_input, labels, "/work/repo/")
    }

    fn reply_in(
        &mut self,
        request: &str,
        measured_input: u64,
        labels: bool,
        root: &str,
    ) -> Option<Places> {
        let reply = Reply {
            connectors: &self.connectors,
            request,
            measured_input,
            ctx: ctx(),
            images: ImageRule::claude(Some("claude-opus-5-5")),
            labels,
            names: 0..=i128::MAX,
        };
        let bytes = &self.bytes;
        let read = |at: At| {
            let line = bytes.get(at.offset as usize..(at.offset + at.len) as usize)?;
            String::from_utf8(line.to_vec()).ok()
        };
        let path = |raw: &str| raw.strip_prefix(root).map(Into::into);
        let (places, skills_cut) = self.starts.reply(&reply, read, path)?;
        self.skills_cut = skills_cut;
        Some(places)
    }
}

fn shape(hash: &str, system: &str, tools: Value) -> Value {
    json!({"type":"api-request-shape","shapeHash":hash,
        "shape":{"system":[{"type":"text","text":system}],"tools":tools}})
}

fn body(hash: &str, role: &str, content: Value) -> Value {
    json!({"type":"api-request-blob","hash":hash,"message":{"role":role,"content":content}})
}

fn request(id: &str, shape: &str, tail: &[&str]) -> Value {
    json!({"type":"api-request","id":id,"shapeHash":shape,"keep":0,"tail":tail})
}

fn user(text: &str) -> Value {
    json!({"type":"user","message":{"role":"user","content":text}})
}

fn attachment(fields: Value, rendered: &str) -> Value {
    json!({"type":"attachment","attachment":fields,"rendered":[{"content":rendered}]})
}

fn text(text: &str) -> Value {
    json!({"type":"text","text":text})
}

fn named(group: Group, kind: Kind, name: &str) -> Key {
    Key::Start(group, kind, Some(name.into()))
}

/// A key as text, for readable failures.
fn show(key: &Key) -> String {
    match key {
        Key::Start(group, kind, name) => {
            let group = match group {
                FixedFront => "fixed",
                YourSetup => "setup",
                Summary => "summary",
                ConversationKept => "kept",
            };
            format!("{group} {kind:?} {}", name.as_deref().unwrap_or("-"))
        }
        Key::Item(part) => format!("item {part:?}"),
    }
}

/// Each place's size, in prompt order.
fn sizes(places: &Places) -> Vec<(String, u64)> {
    let mut start = 0;
    let Places(Parts(parts)) = places;
    let parts = parts.iter().map(|(key, end)| {
        let size = end - start;
        start = *end;
        (show(key), size)
    });
    parts.collect()
}

/// What a start should weigh. Adjacent weights of one key join.
#[derive(Default)]
struct Expected(Vec<(Key, u64)>);

impl Expected {
    fn add(mut self, key: Key, weight: u64) -> Self {
        match self.0.last_mut() {
            Some((last, total)) if *last == key => *total += weight,
            _ => self.0.push((key, weight)),
        }
        self
    }

    fn text(self, key: Key, text: &str) -> Self {
        self.add(key, count(text))
    }

    fn total(&self) -> u64 {
        self.0.iter().map(|(_, weight)| weight).sum()
    }

    fn sizes(&self) -> Vec<(String, u64)> {
        self.0
            .iter()
            .map(|(key, size)| (show(key), *size))
            .collect()
    }
}

/// [behaviour] Two starts of one file divide in prompt order: the second
/// reuses a shape logged before its compaction. Parts add up to the
/// measured start exactly, and so do the charges of a request.
#[test]
fn first_then_compacted() {
    start_token_meter::with_test_lend(|| {
        let tools = [
            json!({"name":"Read","description":"Reads."}),
            json!({"name":"mcp__kit__run","description":"Runs."}),
            json!({"name":"Find","defer_loading":true}),
        ];
        let system = "You are a helper.\n# Environment\nPlatform: test\n";
        let front = Expected::default()
            .add(SYSTEM, TOOL_LIST_TOKENS)
            .text(
                named(FixedFront, Kind::ToolFull, "Read"),
                &tools[0].to_string(),
            )
            .add(named(FixedFront, Kind::ToolFull, "Read"), TOOL_TOKENS)
            .text(
                named(YourSetup, Kind::ToolFull, "kit/run"),
                &tools[1].to_string(),
            )
            .add(named(YourSetup, Kind::ToolFull, "kit/run"), TOOL_TOKENS)
            .text(SYSTEM, "You are a helper.\n")
            .text(SYSTEM, "# Environment\nPlatform: test\n")
            .add(SYSTEM, BLOCK_TOKENS);
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[
            shape("s1", system, json!(tools)),
            user("Fix the bug"),
            attachment(
                json!({"type":"instructions","files":[
                    {"path":"/work/repo/CLAUDE.md","type":"Project","content":"Use tabs."}]}),
                INSTRUCTIONS,
            ),
            body(
                "b1",
                "user",
                json!([text(INSTRUCTIONS), text("Fix the bug")]),
            ),
            request("r1", "s1", &["b1"]),
        ]);
        let first = Expected(front.0.clone())
            .add(SYSTEM, MESSAGE_TOKENS)
            .text(
                OTHER,
                "<system-reminder>\nCodebase and user instructions\nContents of /work/repo/CLAUDE.md:\n",
            )
            .text(named(YourSetup, Kind::Instructions, "CLAUDE.md"), "Use tabs.")
            .text(OTHER, "\n</system-reminder>")
            .add(SYSTEM, BLOCK_TOKENS)
            .text(Key::Item(Part::ByYou), "Fix the bug")
            .add(SYSTEM, BLOCK_TOKENS);
        let places = file.reply("r1", first.total(), true).unwrap();
        assert_eq!(sizes(&places), first.sizes());

        let summary = "This session is being continued. Tabs were set.";
        let reference = "<system-reminder>Read a.rs before.</system-reminder>";
        file.starts.open(true);
        file.feed(&[
            json!({"type":"user","isCompactSummary":true,
                "message":{"role":"user","content":summary}}),
            attachment(
                json!({"type":"compact_file_reference","filename":"/work/repo/a.rs"}),
                reference,
            ),
            user("Go on"),
            body("b2", "user", json!(summary)),
            body(
                "b3",
                "assistant",
                json!([text("Done before."),
                    {"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"a.rs"}}]),
            ),
            body(
                "b4",
                "user",
                json!([{"type":"tool_result","tool_use_id":"t1","content":"ok"},
                    text(reference), text("Go on")]),
            ),
            json!({"type":"api-request","id":"r2","shapeHash":"s1","base":"r1","keep":0,
                "tail":["b2","b3","b4"]}),
        ]);
        let second = Expected(front.0)
            .add(SYSTEM, MESSAGE_TOKENS)
            .text(SUMMARY, summary)
            .add(SYSTEM, BLOCK_TOKENS + MESSAGE_TOKENS)
            .text(KEPT_MESSAGES, "Done before.")
            .add(SYSTEM, BLOCK_TOKENS)
            .text(
                named(ConversationKept, Kind::KeptMessages, "Read"),
                r#"Read{"file_path":"a.rs"}"#,
            )
            .add(SYSTEM, BLOCK_TOKENS + MESSAGE_TOKENS)
            .text(named(ConversationKept, Kind::KeptToolResults, "Read"), "ok")
            .add(SYSTEM, BLOCK_TOKENS)
            .text(
                Key::Start(ConversationKept, Kind::KeptFiles, None),
                reference,
            )
            .add(SYSTEM, BLOCK_TOKENS)
            .text(Key::Item(Part::ByYou), "Go on")
            .add(SYSTEM, BLOCK_TOKENS);
        let measured = second.total() + 3;
        let places = file.reply("r2", measured, true).unwrap();
        let sizes = sizes(&places);
        let keys =
            |sizes: Vec<(String, u64)>| sizes.into_iter().map(|(key, _)| key).collect::<Vec<_>>();
        assert_eq!(keys(sizes.clone()), keys(second.sizes()));
        assert_eq!(sizes.iter().map(|(_, size)| size).sum::<u64>(), measured);
        let tally = [Tally {
            length: measured,
            read_end: measured / 2,
            write_1h_end: measured / 2,
            write_5m_end: measured - 2,
            requests: 3,
        }];
        let rows = places.rows(&tally, true).unwrap();
        let mut sums = [0; 5];
        for row in &rows {
            for (sum, tokens) in sums.iter_mut().zip(row.tokens) {
                *sum += tokens;
            }
        }
        let read = measured / 2;
        assert_eq!(sums, [3 * read, 0, 3 * (measured - 2 - read), 6, 0]);
    });
}

/// [behaviour] A kept call goes by its tool when its line allows names, and
/// a kept result by the tool of the call with its id when both lines do. The
/// sizes are the same either way.
#[test]
fn kept_calls_and_results_go_by_their_tool() {
    start_token_meter::with_test_lend(|| {
        let connector = "mcp__0a1b2c3d-0a1b-4c2d-8e3f-0a1b2c3d4e5f__search";
        let named = "mcp__1a1b2c3d-0a1b-4c2d-8e3f-0a1b2c3d4e5f__search";
        // Two calls share the last id.
        let calls = [
            ("t1", "Bash", "Bash"),
            ("t2", connector, "other connector/search"),
            ("t3", "Bash", "Bash"),
            ("t3", "Read", "Read"),
            ("t4", named, "claude_ai_Slack/search"),
        ];
        let results = [
            ("t2", "one two", Some("other connector/search")),
            ("t1", "three", Some("Bash")),
            ("t1", "four five", None),
            ("t3", "six", None),
            ("t4", "seven", Some("claude_ai_Slack/search")),
        ];
        let uses = calls
            .iter()
            .map(|(id, name, _)| json!({"type":"tool_use","id":id,"name":name,"input":{}}));
        let answers = results
            .iter()
            .map(|(id, text, _)| json!({"type":"tool_result","tool_use_id":id,"content":text}));
        let lines = [
            shape("s1", "Fixed.", json!([])),
            body("b1", "assistant", uses.collect()),
            body("b2", "user", answers.collect()),
            request("r1", "s1", &["b1", "b2"]),
        ];
        for (call_labels, result_labels) in [(true, true), (false, true), (true, false)] {
            let mut file = File::default();
            let id = "1a1b2c3d-0a1b-4c2d-8e3f-0a1b2c3d4e5f";
            file.connectors.learn(&json!({"addedNames":[id],
                "addedBlocks":[format!("## {id}\nThis connector is named \"Slack\".")]}));
            file.starts.open(true);
            for (line, labels) in lines.iter().zip([true, call_labels, result_labels, true]) {
                file.feed_as(&line.to_string(), Some(labels));
            }
            let mut expected = Expected::default()
                .text(SYSTEM, "Fixed.")
                .add(SYSTEM, BLOCK_TOKENS + MESSAGE_TOKENS);
            for (_, name, tool) in calls {
                let tool = call_labels.then(|| tool.into());
                let key = Key::Start(ConversationKept, Kind::KeptMessages, tool);
                expected = expected
                    .text(key, &format!("{name}{{}}"))
                    .add(SYSTEM, BLOCK_TOKENS);
            }
            expected = expected.add(SYSTEM, MESSAGE_TOKENS);
            for (_, text, tool) in results {
                let tool = tool.filter(|_| call_labels && result_labels);
                let key = Key::Start(
                    ConversationKept,
                    Kind::KeptToolResults,
                    tool.map(Into::into),
                );
                expected = expected.text(key, text).add(SYSTEM, BLOCK_TOKENS);
            }
            let places = file.reply("r1", expected.total(), true).unwrap();
            assert_eq!(sizes(&places), expected.sizes());
        }
    });
}

/// A first request with one message, whose texts the records `users` wrote.
fn first_message(users: &[(&str, &[&str])], expected: &Expected) {
    let mut file = File::default();
    file.starts.open(false);
    file.feed(&[shape("s1", "Fixed.", json!([]))]);
    let mut blocks = Vec::new();
    for (origin, texts) in users {
        let own: Vec<Value> = texts.iter().map(|block| text(block)).collect();
        file.feed(&[json!({"type":"user","turnOrigin":origin,
            "message":{"role":"user","content":own}})]);
        blocks.extend(own);
    }
    file.feed(&[
        body("b1", "user", json!(blocks)),
        request("r1", "s1", &["b1"]),
    ]);
    let places = file.reply("r1", expected.total(), true).unwrap();
    assert_eq!(sizes(&places), expected.sizes());
}

/// [behaviour] The app's reminder in front of the first message belongs to
/// the start. The message does not.
#[test]
fn a_first_message_behind_a_reminder_is_outside_the_start() {
    let reminder = "<system-reminder>Notice.</system-reminder>";
    let message = format!("{reminder}\nFix the bug");
    let front = || {
        Expected::default()
            .text(SYSTEM, "Fixed.")
            .add(SYSTEM, BLOCK_TOKENS + MESSAGE_TOKENS)
    };
    start_token_meter::with_test_lend(|| {
        let cut = front()
            .text(SYSTEM, reminder)
            .text(Key::Item(Part::ByYou), "\nFix the bug")
            .add(SYSTEM, BLOCK_TOKENS);
        first_message(&[("human", &[&message])], &cut);
        // A sender not known here: as before, all of it is the app's.
        let whole = front().text(SYSTEM, &message).add(SYSTEM, BLOCK_TOKENS);
        first_message(&[("sdk", &[&message])], &whole);
    });
}

/// [behaviour] One reminder in front of messages of two parts does not make
/// the start unsure.
#[test]
fn a_reminder_shared_by_two_records_keeps_the_start_divided() {
    let reminder = "<system-reminder>Notice.</system-reminder>";
    start_token_meter::with_test_lend(|| {
        let mut expected = Expected::default()
            .text(SYSTEM, "Fixed.")
            .add(SYSTEM, BLOCK_TOKENS + MESSAGE_TOKENS);
        for (part, text) in [(Part::ByYou, "Fix the bug"), (Part::ByAgent, "Report")] {
            expected = expected
                .text(SYSTEM, reminder)
                .add(SYSTEM, BLOCK_TOKENS)
                .text(Key::Item(part), text)
                .add(SYSTEM, BLOCK_TOKENS);
        }
        let users: [(&str, &[&str]); 2] = [
            ("human", &[reminder, "Fix the bug"]),
            ("host_synthetic", &[reminder, "Report"]),
        ];
        first_message(&users, &expected);
    });
}

/// [behaviour] Sections are found by their headers in any order. A run of
/// one listed MCP server is one part; built-in agents are fixed. With
/// labels off no part has a name.
#[test]
fn sections_in_any_order() {
    let agents = "Available agent types:\n- helper: Helps\n- Explore: Looks\n";
    let skills = "The following skills are available:\n- pack:one: Does\n- bad name\n\
        - ship-local (ship): Publishes\n- Text (in brackets) with a colon: more\n\
        - Note (example) follows: here\n- Other (two words): more\n";
    let listed = "The following deferred tools are now available:\nmcp__blue__a\nmcp__blue__b\nRead\nmcp__red__c\n";
    let notes = "# MCP Server Instructions\n## blue\nUse blue.\n";
    let agent = |group, name| named(group, Kind::Agent, name);
    let parts = [
        agent(YourSetup, "helper"),
        agent(FixedFront, "Explore"),
        named(YourSetup, Kind::Skill, "pack:one"),
        named(YourSetup, Kind::Skill, "ship-local"),
        named(YourSetup, Kind::ServerListed, "blue"),
        named(FixedFront, Kind::ToolListed, "Read"),
        named(YourSetup, Kind::ServerListed, "red"),
        named(YourSetup, Kind::ServerInstructions, "blue"),
    ];
    let cases = [
        (
            format!("Base.\n{agents}{skills}{listed}{notes}"),
            [0, 1, 2, 3, 4, 5, 6, 7],
        ),
        (
            format!("Base.\n{notes}{listed}{skills}{agents}"),
            [7, 4, 5, 6, 2, 3, 0, 1],
        ),
    ];
    let prompt = "Please look at this. ".repeat(40);
    start_token_meter::with_test_lend(|| {
        for (system, order) in &cases {
            for labels in [true, false] {
                let mut file = File::default();
                file.starts.open(false);
                file.feed(&[
                    shape("s1", system, json!([])),
                    json!({"type":"attachment","attachment":{"type":"agent_listing_delta",
                        "addedLines":["- helper: Helps","- Explore: Looks"],
                        "addedTypes":["helper","Explore"],"builtInTypes":["Explore"]}}),
                    json!({"type":"attachment","attachment":{"type":"skill_listing",
                        "names":["pack:one","ship-local"]}}),
                    json!({"type":"attachment","attachment":{"type":"deferred_tools_delta",
                        "addedNames":["mcp__blue__a","mcp__blue__b","Read","mcp__red__c"]}}),
                    json!({"type":"attachment","attachment":{"type":"mcp_instructions_delta",
                        "addedNames":["blue"],"addedBlocks":["## blue\nUse blue."]}}),
                    user(&prompt),
                    body("b1", "user", json!(prompt)),
                    request("r1", "s1", &["b1"]),
                ]);
                // Close enough for the fit: the cuts are weighed alone.
                let lines: u64 = system.split_inclusive('\n').map(count).sum();
                let whole = lines + count(&prompt) + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
                let places = file.reply("r1", whole, labels).unwrap();
                assert_eq!(
                    sizes(&places).iter().map(|(_, size)| size).sum::<u64>(),
                    whole
                );
                let Places(Parts(parts_found)) = &places;
                let found: Vec<_> = parts_found
                    .iter()
                    .map(|(key, _)| key)
                    .filter(|key| !matches!(key, Key::Start(_, Kind::System | Kind::Other, _)))
                    .map(show)
                    .collect();
                let mut expected: Vec<_> = order.iter().map(|&i| parts[i].clone()).collect();
                if !labels {
                    for key in &mut expected {
                        if let Key::Start(_, _, name) = key {
                            *name = None;
                        }
                    }
                }
                expected.push(Key::Item(Part::ByYou));
                assert_eq!(found, expected.iter().map(show).collect::<Vec<_>>());
            }
        }
    });
}

/// [behaviour] Only a start whose whole request is in the file divides.
#[test]
fn undivided_without_the_whole_request() {
    let continued = json!({"type":"api-request","id":"r1","shapeHash":"s1","base":"r0",
        "keep":2,"tail":["b1"]});
    let cases = [
        (request("r1", "s1", &["b1"]), "r1", true),
        (request("r1", "s1", &["b1", "gone"]), "r1", false),
        (request("r1", "s9", &["b1"]), "r1", false),
        (request("r1", "s1", &["b1"]), "r9", false),
        // A reply without a reference is no reply to this one.
        (request("", "s1", &["b1"]), "", false),
        (continued, "r1", false),
    ];
    start_token_meter::with_test_lend(|| {
        let cases = cases.iter().flat_map(|case| [(false, case), (true, case)]);
        for (compacted, (line, reference, divided)) in cases {
            let mut file = File::default();
            file.starts.open(compacted);
            file.feed(&[
                shape("s1", "Base.", json!([])),
                user("Hi"),
                body("b1", "user", json!("Hi")),
                line.clone(),
            ]);
            let whole = count("Base.") + count("Hi") + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
            assert_eq!(file.reply(reference, whole, true).is_some(), *divided);
        }
    });
}

/// [behaviour] After a compaction, a request that keeps the first messages of
/// another one divides like the request that holds them all. It stays whole
/// when that one is not whole itself, has another shape or fewer messages, or
/// when the messages miss the measured size.
#[test]
fn a_restart_divides_with_the_messages_it_keeps() {
    let [first, second, last] = [40, 30, 20].map(|n| "Fix the bug in the parser. ".repeat(n));
    let keeps = |keep: u64| {
        json!({"type":"api-request","id":"r2","shapeHash":"s1","base":"r1",
            "keep":keep,"tail":["b4"]})
    };
    let chain = json!({"type":"api-request","id":"r1","shapeHash":"s1","base":"r0",
        "keep":1,"tail":["b2","b1"]});
    let base = request("r1", "s1", &["b1", "b2", "b3"]);
    let whole = request("r2", "s1", &["b1", "b2", "b4"]);
    start_token_meter::with_test_lend(|| {
        let texts = ["Base.", &first, &second, &last].map(count);
        let measured = texts.iter().sum::<u64>() + 3 * MESSAGE_TOKENS + 4 * BLOCK_TOKENS + 5;
        let divide = |compacted, earlier: &Value, answered: Value| {
            let mut file = File::default();
            file.starts.open(compacted);
            file.feed(&[
                shape("s1", "Base.", json!([])),
                shape("s2", "Other.", json!([])),
                body("b0", "user", json!("Sent before.")),
                request("r0", "s1", &["b0"]),
                body("b1", "user", json!(first)),
                body("b2", "user", json!(second)),
                body("b3", "user", json!("Not sent again.")),
                earlier.clone(),
                body("b4", "user", json!(last)),
                answered,
            ]);
            file.reply("r2", measured, true).as_ref().map(sizes)
        };
        let expected = divide(true, &base, whole.clone()).unwrap();
        let joined = divide(true, &base, keeps(2)).unwrap();
        assert_eq!(joined, expected);
        assert_eq!(joined.iter().map(|(_, size)| size).sum::<u64>(), measured);
        // Too few messages miss the measured size.
        assert!(divide(true, &base, keeps(1)).is_none());
        assert!(divide(true, &base, keeps(4)).is_none());
        assert!(divide(true, &chain, keeps(2)).is_none());
        let other = request("r1", "s2", &["b1", "b2"]);
        assert!(divide(true, &other, keeps(2)).is_none());
        assert!(divide(false, &base, whole).is_some());
        assert!(divide(false, &base, keeps(2)).is_none());
    });
}

/// [behaviour] A system text in a form with no known weight leaves the start
/// whole, also when the rest is within the 10% a divided start may miss.
#[test]
fn undivided_with_an_unknown_system_text() {
    let long = "Fix the bug in the parser. ".repeat(40);
    let cases = [
        (json!([{"type":"text","text":"Base."}]), true),
        (json!([]), true),
        (Value::Null, true),
        (json!("Base."), false),
        (json!([{"type":"text"}]), false),
        (json!([{"type":"text","text":["Base."]}]), false),
    ];
    start_token_meter::with_test_lend(|| {
        for (system, divided) in cases {
            let mut file = File::default();
            file.starts.open(false);
            file.feed(&[
                json!({"type":"api-request-shape","shapeHash":"s1",
                    "shape":{"system":system,"tools":[]}}),
                user(&long),
                body("b1", "user", json!(long)),
                request("r1", "s1", &["b1"]),
            ]);
            let whole = count("Base.") + count(&long) + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
            let start = file.reply("r1", whole, true);
            assert_eq!(start.is_some(), divided, "{system}");
        }
    });
}

/// [behaviour] An instruction file is named by its path inside the
/// session's folder, only with labels on; memory has no name. A block
/// known only by its header still finds the logged files.
#[test]
fn instruction_files_by_place() {
    let frames = [
        "<system-reminder>\nCodebase and user instructions\n",
        "\n---\n",
        "\n---\n",
        "\n</system-reminder>",
    ];
    let contents = ["Inside.", "Outside.", "Remember."];
    let block = format!(
        "{}{}{}{}{}{}{}",
        frames[0], contents[0], frames[1], contents[1], frames[2], contents[2], frames[3]
    );
    let files = json!({"type":"instructions","files":[
        {"path":"/work/repo/docs/CLAUDE.md","type":"Project","content":"Inside."},
        {"path":"/elsewhere/CLAUDE.md","type":"User","content":"Outside."},
        {"path":"/work/repo/memory/MEMORY.md","type":"AutoMem","content":"Remember."}]});
    let instructions =
        |name: Option<&str>| Key::Start(YourSetup, Kind::Instructions, name.map(Into::into));
    for (labels, rendered, inside) in [
        (true, true, Some("docs/CLAUDE.md")),
        (false, true, None),
        (true, false, Some("docs/CLAUDE.md")),
    ] {
        start_token_meter::with_test_lend(|| {
            let mut file = File::default();
            file.starts.open(false);
            file.feed(&[
                shape("s1", "Base.", json!([])),
                attachment(
                    files.clone(),
                    if rendered {
                        block.as_str()
                    } else {
                        "elsewhere"
                    },
                ),
                body("b1", "user", json!(block)),
                request("r1", "s1", &["b1"]),
            ]);
            let cuts: u64 = frames.iter().chain(&contents).map(|text| count(text)).sum();
            let whole = count("Base.") + cuts + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
            let places = file.reply("r1", whole, labels).unwrap();
            let found: Vec<_> = sizes(&places)
                .into_iter()
                .filter(|(key, _)| key.contains(" Instructions ") || key.contains(" Memory "))
                .collect();
            let expected = [instructions(inside), instructions(None), MEMORY];
            let expected: Vec<_> = expected.iter().map(show).zip(contents.map(count)).collect();
            assert_eq!(found, expected);
        });
    }
}

/// [behaviour] A file whose words also stand in its own path is the text
/// below the path, so what was read from the cache before it is not its own.
#[test]
fn an_instruction_file_is_not_its_own_path() {
    let open = "<system-reminder>\nCodebase and user instructions\nContents of /work/repo/docs/CLAUDE.md:\n";
    let close = "\n</system-reminder>";
    let block = format!("{open}docs{close}");
    let files = json!({"type":"instructions","files":[
        {"path":"/work/repo/docs/CLAUDE.md","type":"Project","content":"docs"}]});
    start_token_meter::with_test_lend(|| {
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[
            shape("s1", "Base.", json!([])),
            attachment(files, &block),
            body("b1", "user", json!(block)),
            request("r1", "s1", &["b1"]),
        ]);
        let expected = Expected::default()
            .text(SYSTEM, "Base.")
            .add(SYSTEM, BLOCK_TOKENS + MESSAGE_TOKENS)
            .text(OTHER, open)
            .text(
                named(YourSetup, Kind::Instructions, "docs/CLAUDE.md"),
                "docs",
            )
            .text(OTHER, close)
            .add(SYSTEM, BLOCK_TOKENS);
        let places = file.reply("r1", expected.total(), true).unwrap();
        assert_eq!(sizes(&places), expected.sizes());
    });
}

/// [behaviour] Memory notes sent quoted line by line are memory notes: the
/// whole file, or the lines that were sent of a file cut short. A single
/// quoted line that another text holds is not taken for the file.
#[test]
fn quoted_memory_notes() {
    let open = "<system-reminder>\nCodebase and user instructions\n";
    let close = "\n</system-reminder>";
    let label = "\n---\nThe quoted notes below were saved earlier.\n";
    let notes = "# Notes\n\n- First fact.\n- Second fact.\n";
    let whole_file = "> # Notes\n>\n> - First fact.\n> - Second fact.";
    let cut_short = "> # Notes\n>\n> - First fact.";
    let aside = "Seen before:\n> # Notes\n> - Second fact.\n---\n";
    let memory = json!({"path":"/work/repo/memory/MEMORY.md","type":"AutoMem","content":notes});
    let inside = json!({"path":"/work/repo/docs/CLAUDE.md","type":"Project","content":"Inside."});
    let rules = || Some(Key::Start(YourSetup, Kind::Instructions, None));
    // The files as logged, then the text that was sent as spans in order.
    type Spans = Vec<(Option<Key>, String)>;
    let cases: [(Value, Spans); 3] = [
        (
            json!([inside, memory]),
            vec![
                (None, open.into()),
                (rules(), "Inside.".into()),
                (None, label.into()),
                (Some(MEMORY), whole_file.into()),
                (None, close.into()),
            ],
        ),
        (
            json!([inside, memory]),
            vec![
                (None, open.into()),
                (rules(), "Inside.".into()),
                (None, label.into()),
                (Some(MEMORY), cut_short.into()),
                (None, format!("\n> The notes were cut here.{close}")),
            ],
        ),
        (
            json!([memory]),
            vec![
                (None, format!("{open}{aside}")),
                (Some(MEMORY), whole_file.into()),
                (None, close.into()),
            ],
        ),
    ];
    for (files, spans) in cases {
        start_token_meter::with_test_lend(|| {
            let block: String = spans.iter().map(|(_, text)| text.as_str()).collect();
            let mut file = File::default();
            file.starts.open(false);
            file.feed(&[
                shape("s1", "Base.", json!([])),
                attachment(json!({"type":"instructions","files":files}), &block),
                body("b1", "user", json!(block)),
                request("r1", "s1", &["b1"]),
            ]);
            let cuts: u64 = spans.iter().map(|(_, text)| count(text)).sum();
            let whole = count("Base.") + cuts + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
            let places = file.reply("r1", whole, false).unwrap();
            let found: Vec<_> = sizes(&places)
                .into_iter()
                .filter(|(key, _)| key.contains(" Instructions ") || key.contains(" Memory "))
                .collect();
            let expected: Vec<_> = spans
                .iter()
                .filter_map(|(key, text)| Some((show(key.as_ref()?), count(text))))
                .collect();
            assert_eq!(found, expected, "{block}");
        });
    }
}

/// [behaviour] Text that only looks like a listed name stays unnamed, a text
/// two records wrote differently is not divided, and neither is a start whose
/// logged line changed since it was indexed.
#[test]
fn unproven_evidence_names_and_divides_nothing() {
    let listing = "The following skills are available\n- real: Does it.\n- secret: Do not say.\n\
        # MCP Server Instructions\n## Launch postponed until Friday\nWait.\n";
    let ask = "Check status";
    let lines = |extra: Vec<Value>| {
        let mut lines = vec![
            attachment(json!({"type":"skill_listing","names":["real"]}), "Skills."),
            user(ask),
        ];
        lines.extend(extra);
        lines.extend([
            shape("s", listing, json!([])),
            body("b", "user", json!([text(ask)])),
            request("r", "s", &["b"]),
        ]);
        lines
    };
    start_token_meter::with_test_lend(|| {
        let whole = |file: &mut File| {
            // The parts are weighed as the text is cut: any size near them fits.
            let size: u64 = listing.split_inclusive('\n').map(count).sum();
            file.reply(
                "r",
                size + count(ask) + MESSAGE_TOKENS + 2 * BLOCK_TOKENS,
                true,
            )
        };
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&lines(vec![]));
        let Places(Parts(found)) = whole(&mut file).unwrap();
        let named: Vec<_> = (found.iter())
            .filter_map(|(key, _)| match key {
                Key::Start(_, kind, Some(name)) => Some((*kind, &**name)),
                _ => None,
            })
            .collect();
        assert_eq!(named, [(Kind::Skill, "real")]);
        assert!((found.iter())
            .any(|(key, _)| matches!(key, Key::Start(_, Kind::ServerInstructions, None))));

        let mut file = File::default();
        file.starts.open(false);
        let hook = json!({"type":"hook_additional_context"});
        file.feed(&lines(vec![attachment(hook, ask)]));
        assert!(whole(&mut file).is_none());

        let mut file = File::default();
        file.starts.open(false);
        file.feed(&lines(vec![]));
        let at = (file.bytes.windows(6))
            .position(|w| w == b"secret")
            .unwrap();
        file.bytes[at..at + 6].copy_from_slice(b"public");
        assert!(whole(&mut file).is_none());
    });
}

/// [behaviour] A text with two lists of a kind counts both as that kind, also
/// when the second one follows a section of another kind.
#[test]
fn a_header_that_comes_again() {
    start_token_meter::with_test_lend(|| {
        let skills = "The following skills are available:\n";
        let agents = "Available agent types:\n";
        let tools = "The following deferred tools are now available:\n";
        let rows = [
            "- late: Does it.\n",
            "- helper: Helps.\n",
            "Read\n",
            "- pack: Does more.\n",
            "Write\n",
        ];
        let system: String = ([skills, agents, tools, skills, tools].iter().zip(rows))
            .map(|(header, row)| format!("{header}{row}"))
            .collect();
        let mut file = File::default();
        file.starts.open(true);
        file.feed(&[
            attachment(
                json!({"type":"skill_listing","names":["late", "pack"]}),
                "Skills.",
            ),
            attachment(
                json!({"type":"agent_listing_delta","addedTypes":["helper"]}),
                "Agents.",
            ),
            attachment(
                json!({"type":"deferred_tools_delta","addedNames":["Read", "Write"]}),
                "Tools.",
            ),
            shape("s", &system, json!([])),
            request("r", "s", &[]),
        ]);
        let expected = Expected::default()
            .text(OTHER, skills)
            .text(named(YourSetup, Kind::Skill, "late"), rows[0])
            .text(OTHER, agents)
            .text(named(YourSetup, Kind::Agent, "helper"), rows[1])
            .text(OTHER, tools)
            .text(named(FixedFront, Kind::ToolListed, "Read"), rows[2])
            .text(OTHER, skills)
            .text(named(YourSetup, Kind::Skill, "pack"), rows[3])
            .text(OTHER, tools)
            .text(named(FixedFront, Kind::ToolListed, "Write"), rows[4])
            .add(SYSTEM, BLOCK_TOKENS);
        assert_eq!(
            sizes(&file.reply("r", expected.total(), true).unwrap()),
            expected.sizes()
        );
    });
}

/// [behaviour] A hook wins on a header's line, the next header ends it, and
/// every hook starts a new count even when the preceding section is also a hook.
#[test]
fn hooks_at_headers() {
    start_token_meter::with_test_lend(|| {
        let first = "# Environment hook additional context\nA note.\n";
        let second = "hook additional context\n";
        let environment = "# Environment\n";
        let last = "<total_tokens>\n";
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[
            shape(
                "s",
                &format!("{first}{second}{environment}{last}"),
                json!([]),
            ),
            request("r", "s", &[]),
        ]);
        let expected = Expected::default()
            .text(HOOKS, first)
            .text(HOOKS, second)
            .text(SYSTEM, environment)
            .text(SYSTEM, last)
            .add(SYSTEM, BLOCK_TOKENS);
        assert_eq!(
            sizes(&file.reply("r", expected.total(), true).unwrap()),
            expected.sizes()
        );
    });
}

/// [behaviour] An earlier partial match cannot hide the first complete block.
#[test]
fn repeated_block_prefix() {
    let prefix = "a".repeat(31);
    let block = format!("{prefix}éx");
    let text = format!("{prefix}éy{block}{block}");
    assert_eq!(find_block(&text, &block), Some(block.len()));
    assert_eq!(find_block(&text, ""), None);
}

/// [behaviour] Separate file reads in one pass share cuts, never consent
/// or evidence. Compare all ordered positions with independent cold reads.
#[test]
fn repeated_start_in_one_pass() {
    use start_token_meter::{Lend, PassMeter};
    let tools = json!([{"name":"mcp__kit__run"}]);
    let system = "The following skills are available:\n- pack: Does it.\n";
    let divide = |labels, logged| {
        let _lend = Lend::for_composition().unwrap();
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[
            shape("s", system, tools.clone()),
            attachment(json!({"type":"skill_listing","names":[logged]}), ""),
            attachment(
                json!({"type":"instructions","files":[
                {"path":"/work/repo/CLAUDE.md","type":"Project","content":"Use tabs."}]}),
                INSTRUCTIONS,
            ),
            body("b", "user", json!(INSTRUCTIONS)),
            request("r", "s", &["b"]),
        ]);
        let whole = TOOL_LIST_TOKENS
            + TOOL_TOKENS
            + count(&tools[0].to_string())
            + count(system)
            + count(INSTRUCTIONS)
            + MESSAGE_TOKENS
            + 2 * BLOCK_TOKENS;
        sizes(&file.reply("r", whole, labels).unwrap())
    };
    let fresh = |labels, logged| {
        let _pass = PassMeter::open();
        divide(labels, logged)
    };
    let named = fresh(true, "pack");
    let hidden = fresh(false, "pack");
    let different = fresh(true, "other");
    assert_ne!(named, hidden);
    assert_ne!(named, different);

    let tools = tools.to_string();
    let cut = Cut::new(TOOLS, true, false, &tools, "");
    {
        let _pass = PassMeter::open();
        assert_eq!(divide(true, "pack"), named);
        {
            let _lend = Lend::for_composition().unwrap();
            assert!(cut.recall().is_some());
        }
        assert_eq!(divide(true, "pack"), named);
        assert_eq!(divide(false, "pack"), hidden);
        assert_eq!(divide(false, "pack"), hidden);
        assert_eq!(divide(true, "other"), different);
    }
    let _pass = PassMeter::open();
    let _lend = Lend::for_composition().unwrap();
    assert!(cut.recall().is_none());
}

/// [behaviour] A warm cut still needs a verified attachment and a path
/// in the current repository. A different measurement must still fit.
#[test]
fn repeated_instructions_check_the_current_file() {
    let _pass = start_token_meter::PassMeter::open();
    let _lend = start_token_meter::Lend::for_composition().unwrap();
    let file = || {
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[
            shape("s", "", json!([])),
            attachment(
                json!({"type":"instructions","files":[
                {"path":"/work/repo/rules.md","content":"Use tabs."}]}),
                "Use tabs.",
            ),
            body("b", "user", json!("Use tabs.")),
            request("r", "s", &["b"]),
        ]);
        file
    };
    let whole = 2 * BLOCK_TOKENS + MESSAGE_TOKENS + count("Use tabs.");
    for (root, name) in [("/work/repo/", Some("rules.md")), ("/elsewhere/", None)] {
        let places = file().reply_in("r", whole, true, root).unwrap();
        let expected = Expected::default()
            .add(SYSTEM, BLOCK_TOKENS + MESSAGE_TOKENS)
            .text(
                Key::Start(YourSetup, Kind::Instructions, name.map(Into::into)),
                "Use tabs.",
            )
            .add(SYSTEM, BLOCK_TOKENS);
        assert_eq!(sizes(&places), expected.sizes());
    }
    assert!(file().reply("r", whole * 2, true).is_none());
    let mut changed = file();
    let at = changed
        .bytes
        .windows(8)
        .position(|w| w == b"rules.md")
        .unwrap();
    changed.bytes[at] = b'R';
    assert!(changed.reply("r", whole, true).is_none());
}

/// [behaviour] A line without a time of its own names nothing, even after a
/// line that may be named. Only a body goes by the line before it. A cut
/// skill has a name only where its row in the request has one.
#[test]
fn a_line_without_a_time_names_nothing() {
    let _pass = start_token_meter::PassMeter::open();
    let _lend = start_token_meter::Lend::for_composition().unwrap();
    let tools = json!([{"name":"mcp__kit__run"}]);
    let listing = "- pack: Does it.\n";
    let lines = [
        shape("s", "", tools.clone()),
        attachment(
            json!({"type":"skill_listing","names":["pack"],"isInitial":true,
                "content":format!("- pack: Does…\n{CUT_NOTE}")}),
            listing,
        ),
        body("b", "user", json!(listing)),
        request("r", "s", &["b"]),
    ];
    let whole = TOOL_LIST_TOKENS
        + TOOL_TOKENS
        + count(&tools[0].to_string())
        + count(listing)
        + MESSAGE_TOKENS
        + 2 * BLOCK_TOKENS;
    let names = |changed: Option<usize>, labels: Option<bool>| {
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[user("Ask")]);
        for (index, line) in lines.iter().enumerate() {
            let labels = match changed == Some(index) {
                true => labels,
                false => (line["type"] != "api-request-blob").then_some(true),
            };
            file.feed_as(&line.to_string(), labels);
        }
        let places = file.reply("r", whole, true).unwrap();
        let named = |Parts(parts): &Parts| {
            let name = |(key, _): &&(Key, u64)| matches!(key, Key::Start(_, _, Some(_)));
            parts.iter().filter(name).count()
        };
        let cut = file.skills_cut.unwrap();
        assert_eq!(cut.0.len(), 1);
        (named(&places.0), named(&cut))
    };
    assert_eq!(names(None, None), (2, 1));
    for undated in [0, 1, 3] {
        assert_eq!(names(Some(undated), None), (0, 0), "line {undated}");
    }
    // The body that shows the list is from before names were allowed.
    assert_eq!(names(Some(2), Some(false)), (1, 0));
}

/// [behaviour] The client lists a row for most names, not for all. A row
/// goes by the name it carries, never by the name at its position, and a
/// name may hold a colon itself.
#[test]
fn a_listed_row_goes_by_the_name_it_carries() {
    let agents = "Available agent types:\n- pack:helper: Helps\n- Explore: Looks\n";
    let tools =
        "The following deferred tools are now available:\nmcp__red__b\nmcp__green__c: Cuts.\n";
    let system = format!("Base.\n{agents}{tools}");
    let prompt = "Please look at this. ".repeat(40);
    start_token_meter::with_test_lend(|| {
        let mut file = File::default();
        file.starts.open(false);
        // In both lists the first name has no row, so every row sits one
        // place early, and the first agent row starts with the name before
        // it.
        file.feed(&[
            shape("s1", &system, json!([])),
            json!({"type":"attachment","attachment":{"type":"agent_listing_delta",
                "addedLines":["- pack:helper: Helps","- Explore: Looks"],
                "addedTypes":["pack","pack:helper","Explore"],"builtInTypes":["Explore"]}}),
            json!({"type":"attachment","attachment":{"type":"deferred_tools_delta",
                "addedLines":["mcp__red__b","mcp__green__c: Cuts."],
                "addedNames":["mcp__blue__a","mcp__red__b","mcp__green__c"]}}),
            user(&prompt),
            body("b1", "user", json!(prompt)),
            request("r1", "s1", &["b1"]),
        ]);
        let lines: u64 = system.split_inclusive('\n').map(count).sum();
        let whole = lines + count(&prompt) + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
        let Places(Parts(parts)) = file.reply("r1", whole, true).unwrap();
        let found: Vec<_> = parts
            .iter()
            .map(|(key, _)| key)
            .filter(|key| !matches!(key, Key::Start(_, Kind::System | Kind::Other, _)))
            .map(show)
            .collect();
        let expected = [
            named(YourSetup, Kind::Agent, "pack:helper"),
            named(FixedFront, Kind::Agent, "Explore"),
            named(YourSetup, Kind::ServerListed, "red"),
            named(YourSetup, Kind::ServerListed, "green"),
            Key::Item(Part::ByYou),
        ];
        assert_eq!(found, expected.iter().map(show).collect::<Vec<_>>());
    });
}

/// [privacy] A claude.ai connector is logged by id. Its listed tools, its
/// instructions and its loaded tools take the name the app wrote beside that
/// id in an instruction update the request shows, spelled as a terminal
/// session spells that server. An older client's update, an entry that is
/// not the app's block for its id, two names for one id and a line that may
/// not be named give none. All starts here share one pass, so a remembered
/// cut never carries a name from one start into another. No id is saved or
/// leaves as a name.
#[test]
fn connectors_take_the_name_their_own_start_logged() {
    const A: &str = "11111111-2222-4333-8444-555555555555";
    const B: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let _pass = start_token_meter::PassMeter::open();
    let _lend = start_token_meter::Lend::for_composition().unwrap();
    let tools = json!([{"name":format!("mcp__{A}__send"),"description":"Sends."}]);
    let named = |id: &str, name: &str| format!("## {id}\nThis connector is named \"{name}\".");
    let slack: &str = &named(A, "Slack");
    let mail: &str = &named(A, "Mail");
    let calendar: &str = &format!(
        "## {B}\nThis connector is named \"Google Calendar\", whatever its own instructions below say.\nUse it well."
    );
    let prompt_of = |blocks: &[&str]| {
        format!(
            "Base.\nThe following deferred tools are now available:\nmcp__{A}__send\nmcp__{A}__read\nmcp__{B}__find\n# MCP Server Instructions\n{}\n",
            blocks.join("\n")
        )
    };
    let system: &str = &prompt_of(&[slack, calendar]);
    let listed = attachment(
        json!({"type":"deferred_tools_delta","addedNames":[
            format!("mcp__{A}__send"),format!("mcp__{A}__read"),format!("mcp__{B}__find")]}),
        "",
    );
    let update = |blocks: [&str; 2]| json!({"type":"mcp_instructions_delta","addedNames":[A,B],"addedBlocks":blocks});
    let logged_by = |version: &str, fields: Value, rendered: &str| {
        let mut line = attachment(fields, rendered);
        line["version"] = json!(version);
        line
    };
    let logged = |fields: Value, rendered: &str| logged_by("2.1.341", fields, rendered);
    let good = update([slack, calendar]);
    let ask = "Please look at this. ".repeat(40);
    let file = |system: &str, before: &[Value]| {
        let mut file = File::default();
        file.feed(&[shape("s", system, tools.clone())]);
        file.feed(before);
        file.starts.open(false);
        file
    };
    // One start's names, in prompt order. `shown` are further texts of the
    // request, after the question.
    let start = |file: &mut File, id: &str, system: &str, shown: &[&str], labels: bool| {
        let hash = format!("b{id}");
        let mut content = vec![text(&ask)];
        content.extend(shown.iter().copied().map(text));
        let texts = [ask.as_str()].into_iter().chain(shown.iter().copied());
        let whole = TOOL_LIST_TOKENS
            + TOOL_TOKENS
            + count(&tools[0].to_string())
            + system.split_inclusive('\n').map(count).sum::<u64>()
            + BLOCK_TOKENS
            + MESSAGE_TOKENS
            + texts.map(|shown| count(shown) + BLOCK_TOKENS).sum::<u64>();
        file.feed(&[
            body(&hash, "user", json!(content)),
            request(id, "s", &[hash.as_str()]),
        ]);
        let saved = serde_json::to_string(&file.starts).unwrap();
        let places = file.reply(id, whole, labels).unwrap();
        let saved = saved + &serde_json::to_string(&places).unwrap();
        assert!(!saved.contains(A) && !saved.contains(B));
        // Nor a word of a connector's own instructions.
        assert!(!saved.contains("Use it well"));
        let Places(Parts(parts)) = &places;
        let names = parts.iter().filter_map(|(key, _)| match key {
            Key::Start(_, kind, Some(name)) => Some(format!("{kind:?} {name}")),
            _ => None,
        });
        names.collect::<Vec<String>>()
    };
    let expect = |a: Option<&str>, b: Option<&str>| {
        let tool = a.map_or("other connector/send".to_string(), |a| format!("{a}/send"));
        let mut names = vec![format!("ToolFull {tool}")];
        for kind in ["ServerListed", "ServerInstructions"] {
            let servers = [a, b].into_iter().flatten();
            names.extend(servers.map(|name| format!("{kind} {name}")));
        }
        names
    };
    let (a, b) = (Some("claude_ai_Slack"), Some("claude_ai_Google_Calendar"));
    let none = Vec::<String>::new();
    // The prompt shows both blocks; `line` is the update it is cut by.
    let one = |line: Value, labels: bool| {
        let mut file = file(system, &[]);
        file.feed(&[listed.clone(), line]);
        start(&mut file, "1", system, &[], labels)
    };
    assert_eq!(one(logged(good.clone(), "update"), true), expect(a, b));
    assert_eq!(one(logged(good.clone(), "update"), false), none);

    // An older client wrote no sentence: there the same words are the
    // connector's own instructions. A line without a version is no better.
    let older = logged_by("2.1.340", good.clone(), "update");
    assert_eq!(one(older, true), expect(None, None));
    assert_eq!(
        one(attachment(good.clone(), "update"), true),
        expect(None, None)
    );

    // An entry that is not the app's block for its id names nothing.
    let headed_by_another: &str = &named(B, "Slack");
    let not_first: &str = &format!("## {A}\nRead this.\nThis connector is named \"Slack\".");
    for blocks in [[headed_by_another, calendar], [not_first, calendar]] {
        assert_eq!(one(logged(update(blocks), "update"), true), expect(None, b));
    }

    // `first` is an earlier update of the same start. It counts only when
    // the request shows it, and then two names for one id are none.
    let two = |first: Value, shown: &[&str]| {
        let mut file = file(system, &[]);
        file.feed(&[listed.clone(), first, logged(good.clone(), "update")]);
        start(&mut file, "1", system, shown, true)
    };
    let renamed = update([mail, calendar]);
    assert_eq!(two(logged(renamed.clone(), "not shown"), &[]), expect(a, b));
    assert_eq!(two(logged(renamed, mail), &[mail]), expect(None, b));
    let mut agreed = expect(a, b);
    agreed.push("ServerInstructions claude_ai_Slack".to_string());
    assert_eq!(two(logged(good.clone(), slack), &[slack]), agreed);

    // Two ids with one name are one server.
    let same: &str = &named(B, "Slack");
    let shown: &str = &prompt_of(&[slack, same]);
    let mut merged = file(shown, &[]);
    merged.feed(&[listed.clone(), logged(update([slack, same]), "update")]);
    let names = start(&mut merged, "1", shown, &[], true);
    let listed_as = |name: &str| names.iter().filter(|n| **n == name).count();
    assert_eq!(listed_as("ServerListed claude_ai_Slack"), 1);
    assert_eq!(listed_as("ServerInstructions claude_ai_Slack"), 1);
    assert!(!names.iter().any(|name| name.contains("Google")));

    // A line that may not be named, or has no time of its own to go by,
    // leaves the whole start without names: the update or the listing.
    for (listing, naming) in [
        (Some(true), Some(false)),
        (Some(false), Some(true)),
        (Some(true), None),
    ] {
        let mut file = file(system, &[]);
        file.feed_as(&listed.to_string(), listing);
        file.feed_as(&logged(good.clone(), "update").to_string(), naming);
        assert_eq!(start(&mut file, "1", system, &[], true), none);
    }

    // An update logged before the start names nothing in it. The one logged
    // after the compaction names the next start, and a later start that may
    // not be named takes nothing from it.
    let mut later = file(system, &[logged(good.clone(), "update")]);
    later.feed(std::slice::from_ref(&listed));
    assert_eq!(
        start(&mut later, "1", system, &[], true),
        expect(None, None)
    );
    later.starts.open(true);
    later.feed(std::slice::from_ref(&listed));
    assert_eq!(
        start(&mut later, "2", system, &[], true),
        expect(None, None)
    );
    later.starts.open(true);
    later.feed(&[listed.clone(), logged(good.clone(), "update")]);
    assert_eq!(start(&mut later, "3", system, &[], true), expect(a, b));
    later.starts.open(true);
    later.feed(&[listed.clone(), logged(good.clone(), "update")]);
    assert_eq!(start(&mut later, "4", system, &[], false), none);
}

/// [behaviour] A row that fits two logged names is not sure of its name. The
/// whole row wins, also when the name holds a colon and a space.
#[test]
fn a_row_that_fits_two_names_is_not_sure() {
    let logged = BTreeSet::from(["pack", "pack: helper", "pack:helper", "mcp__red__b"]);
    for (line, name) in [
        ("- pack: helper", Some(("pack: helper", true))),
        ("- pack:helper: Helps: a lot", Some(("pack:helper", true))),
        ("- pack:", Some(("pack", true))),
        ("  - pack: Helps ", Some(("pack", true))),
        ("  mcp__red__b: Cuts. ", Some(("mcp__red__b", true))),
        ("- pack: helper: Helps", Some(("pack", false))),
        ("- pack:: Helps", None),
        ("- packs: Helps", None),
    ] {
        assert_eq!(carried(&logged, line), name, "{line}");
    }
}

/// [behaviour] A row that fits two names keeps its group and its size and
/// goes without a name, also with labels on. Spaces around a logged row do
/// not matter. A later line of a description is no row of the name that
/// stands before its colon.
#[test]
fn an_unsure_row_has_a_group_and_no_name() {
    let agents = [
        "Available agent types:\n- Explore: deep: Looks\n  mine: more text\n",
        "  - Plan: Plans\n- mine: Helps\n  - Explore: a point\n",
    ]
    .concat();
    let system = format!("Base.\n{agents}");
    let prompt = "Please look at this. ".repeat(40);
    start_token_meter::with_test_lend(|| {
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[
            shape("s1", &system, json!([])),
            json!({"type":"attachment","attachment":{"type":"agent_listing_delta",
                "addedLines":["- Plan: Plans","- mine: Helps"],
                "addedTypes":["Explore","Explore: deep","Plan","mine"],
                "builtInTypes":["Explore","Plan"]}}),
            user(&prompt),
            body("b1", "user", json!(prompt)),
            request("r1", "s1", &["b1"]),
        ]);
        let lines: u64 = system.split_inclusive('\n').map(count).sum();
        let whole = lines + count(&prompt) + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
        let places = file.reply("r1", whole, true).unwrap();
        let found: Vec<_> = sizes(&places)
            .into_iter()
            .filter(|(key, _)| key.contains(" Agent "))
            .collect();
        let expected = [
            (
                Key::Start(FixedFront, Kind::Agent, None),
                "- Explore: deep: Looks\n",
            ),
            (named(FixedFront, Kind::Agent, "Plan"), "  - Plan: Plans\n"),
            (named(YourSetup, Kind::Agent, "mine"), "- mine: Helps\n"),
        ];
        let expected = expected.map(|(key, row)| (show(&key), count(row)));
        assert_eq!(found, expected);
    });
}

/// [behaviour] A logged row that runs over several lines is one part, also
/// when a line of it is a bullet or starts with another name. Text after it
/// is not part of it.
#[test]
fn a_row_of_several_lines_is_one_part() {
    let long = "- mine: Helps.\n\n  Use it often.\n- Plan: not a row\n  Plan: more";
    let system = format!("Base.\nAvailable agent types:\n{long}\n- Plan: Plans\nThe end.\n");
    let prompt = "Please look at this. ".repeat(40);
    start_token_meter::with_test_lend(|| {
        let mut file = File::default();
        file.starts.open(false);
        file.feed(&[
            shape("s1", &system, json!([])),
            json!({"type":"attachment","attachment":{"type":"agent_listing_delta",
                "addedLines":[long,"- Plan: Plans"],
                "addedTypes":["mine","Plan"],"builtInTypes":["Plan"]}}),
            user(&prompt),
            body("b1", "user", json!(prompt)),
            request("r1", "s1", &["b1"]),
        ]);
        let mine = format!("{long}\n");
        let spans = [
            "Base.\n",
            "Available agent types:\n",
            &mine,
            "- Plan: Plans\n",
            "The end.\n",
        ];
        let cuts: u64 = spans.map(count).iter().sum();
        let whole = cuts + count(&prompt) + MESSAGE_TOKENS + 2 * BLOCK_TOKENS;
        let places = file.reply("r1", whole, true).unwrap();
        let found: Vec<_> = sizes(&places)
            .into_iter()
            .filter(|(key, _)| key.contains(" Agent "))
            .collect();
        let expected = [
            (show(&named(YourSetup, Kind::Agent, "mine")), count(&mine)),
            (
                show(&named(FixedFront, Kind::Agent, "Plan")),
                count("- Plan: Plans\n"),
            ),
        ];
        assert_eq!(found, expected);
    });
}

/// [behaviour] Quoted rows are the file only from its first line with text,
/// whole or for two lines with text or more, and the longest run wins.
#[test]
fn quoted_rows_of_a_file() {
    let found =
        |text: &str, file: &str| quoted_run(text, file).map(|(at, end)| text[at..end].to_string());
    let some = |text: &str| Some(text.to_string());
    // Blank lines around the file do not hide it.
    assert_eq!(
        found(">\n> # A\n> b\n>", "\n# A\nb\n\n"),
        some("> # A\n> b")
    );
    // One quoted heading is not the file. A file of one line is.
    assert_eq!(found("> # A\nother", "# A\nb"), None);
    assert_eq!(found("x\n> # A\r\ny", "# A"), some("> # A\r"));
    // The run can start inside a shorter one.
    assert_eq!(
        found("> a\n> a\n> a\n> b", "a\na\nb"),
        some("> a\n> a\n> b")
    );
    // A file line that is a quote itself.
    assert_eq!(
        found("> > a\n> \u{e9}", "> a\n\u{e9}"),
        some("> > a\n> \u{e9}")
    );
    assert_eq!(found("", "a"), None);
    assert_eq!(found("> a", "\n \n"), None);
}

/// [behaviour] The search for quoted notes compares a line about twice on
/// average, also when one line repeats, so its work grows with the lines and
/// not with their square. Every comparison is counted; time is not.
#[test]
fn quoted_rows_are_compared_once_each() {
    let steps = |rows: &str, file: &str| {
        STEPS.with(|steps| steps.set(0));
        let found = quoted_run(rows, file);
        (found, STEPS.with(|steps| steps.get()))
    };
    for lines in [1_000, 10_000] {
        let file = "a\n".repeat(lines);
        let rows = "> a\n".repeat(lines - 1);
        // Cut short by one line.
        let (found, work) = steps(&rows, &file);
        assert_eq!(found, Some((0, rows.len() - 1)));
        assert!(work <= 4 * lines, "{work} steps for {lines} lines");
        // The last line never comes: every row falls back.
        let (found, work) = steps(&rows, &format!("{}b", "a\n".repeat(lines / 2)));
        assert_eq!(found, Some((0, lines / 2 * 4 - 1)));
        assert!(work <= 4 * lines, "{work} steps for {lines} lines");
    }
}

/// [behaviour] The ordinary view of a reply does not know `requestRef`: a
/// line it reads today is still read when that field is odd.
#[test]
fn an_odd_request_reference_changes_no_count() {
    use crate::context_composition::v2::decode::ClaudeLine;
    let line = r#"{"type":"assistant","requestRef":"a","requestRef":"b","other":1e999}"#;
    let view = serde_json::from_str::<ClaudeLine>(line).unwrap();
    assert_eq!(view.kind.str().as_deref(), Some("assistant"));
    assert_eq!(answered(line), None);
    let line = r#"{"type":"assistant","requestRef":"a"}"#;
    assert_eq!(answered(line).as_deref(), Some("a"));
}

/// [behaviour] A tool list or a request's body is indexed under the id the
/// whole line gives, wherever the id is, and not at all without one.
#[test]
fn a_look_at_the_front_of_a_line_agrees_with_the_whole_line() {
    // The line, and whether its front is enough.
    let lines = [
        (
            r#"{"type":"api-request-shape","sessionId":"s","shapeHash":"a","timestamp":"t","shape":{}}"#,
            true,
        ),
        (
            r#"{"type":"api-request-blob","sessionId":"s","agentId":"g","hash":"b","message":{}}"#,
            true,
        ),
        // The same words again in the text.
        (
            r#"{"type":"api-request-blob","hash":"b","message":{"hash":"x","content":"\"hash\":\"y\""}}"#,
            true,
        ),
        (
            r#"{"type":"api-request-blob","message":{"hash":"x","content":"\"hash\":\"y\""},"hash":"b"}"#,
            false,
        ),
        (
            r#"{"type":"api-request-blob","sessionId":"\",\"hash\":\"y","hash":"b","message":{}}"#,
            false,
        ),
        // Another place, order or spacing.
        (
            r#"{"hash":"b","type":"api-request-blob","message":{}}"#,
            false,
        ),
        (
            r#"{"type":"api-request-shape","shape":{},"shapeHash":"a"}"#,
            false,
        ),
        (
            r#"{ "type": "api-request-blob", "hash": "b", "message": {} }"#,
            false,
        ),
        // An escape in the id, and an escaped type.
        (
            r#"{"type":"api-request-blob","hash":"\u0062","message":{}}"#,
            false,
        ),
        (
            r#"{"type":"api-request-\u0062lob","hash":"b","message":{}}"#,
            false,
        ),
        // No id, no text, or not this kind of line.
        (
            r#"{"type":"api-request-blob","message":{"hash":"x"}}"#,
            false,
        ),
        (
            r#"{"type":"api-request-blob","hash":7,"message":{}}"#,
            false,
        ),
        (
            r#"{"type":"api-request-blob","shapeHash":"a","message":{}}"#,
            false,
        ),
        (
            r#"{"type":"api-request-shape","hash":"b","shape":{}}"#,
            false,
        ),
        (r#"{"type":"user","hash":"b","message":{}}"#, false),
    ];
    for (line, front) in lines {
        let whole: Value = serde_json::from_str(line).unwrap();
        let id = |kind: &str, field: &str| {
            let id = whole[field].as_str().filter(|_| whole["type"] == kind);
            id.map(key).into_iter().collect::<Vec<_>>()
        };
        let mut file = File::default();
        file.starts.open(false);
        file.feed_text(line, true);
        let shapes: Vec<_> = file.starts.shapes.keys().copied().collect();
        let bodies = &file.starts.waiting.as_ref().unwrap().bodies;
        assert_eq!(shapes, id("api-request-shape", "shapeHash"), "{line}");
        let bodies: Vec<_> = bodies.keys().copied().collect();
        assert_eq!(bodies, id("api-request-blob", "hash"), "{line}");
        assert_eq!(front_id(line).is_some(), front, "{line}");
    }
    // A line cut off in its text is not read from its front.
    let cut = r#"{"type":"api-request-blob","hash":"b","message":{"#;
    let mut file = File::default();
    file.starts.open(false);
    file.feed_text(cut, true);
    assert!(file.starts.waiting.unwrap().bodies.is_empty());
}

/// [format] A row is cut short when it ends in `…` and the list's last line
/// says so. What a list does not prove is not known, never zero.
#[test]
fn a_first_list_tells_which_descriptions_it_cuts_short() {
    let note = "\n\nShort: a description that ends in … is cut there.";
    let rows = "- one: Reads a…\n- two: Short.\n- pack:three: Writes\nover two lines.\n- four: B…";
    let names = json!(["one", "two", "pack:three", "four"]);
    let list = |rows: &str, names: &Value| json!({"type":"skill_listing","isInitial":true,"names":names,"content":rows});
    let read = |list: &Value, labels| {
        let cut = skills_cut(list, labels)?;
        let name = |(key, _): &(Key, u64)| match key {
            Key::Start(YourSetup, Kind::Skill, name) => name.as_deref().map(String::from),
            _ => panic!("not a skill"),
        };
        Some(cut.0.iter().map(name).collect::<Vec<_>>())
    };
    let some = |names: &[&str]| Some(names.iter().map(|n| Some(n.to_string())).collect());
    let noted = format!("{rows}{note}");
    let noted = noted.as_str();
    for (text, names, expected) in [
        (noted, &names, some(&["one", "four"])),
        // A cut description can run over lines. Its first one has the name.
        (
            format!("- two: A\n…{note}").as_str(),
            &names,
            some(&["two"]),
        ),
        (
            format!("- one: A…\n- odd: B\nc…{note}").as_str(),
            &names,
            None,
        ),
        ("- one: Reads … a file.\n- two: Short.", &names, some(&[])),
        // One of the two signs alone, and a cut row without one sure name.
        (rows, &names, None),
        ("- one: A…\n\nShortened.", &names, None),
        (format!("- two: Short.{note}").as_str(), &names, None),
        (noted, &json!(["one", "two"]), None),
        (
            format!("- one: x: A…{note}").as_str(),
            &json!(["one", "one: x"]),
            None,
        ),
        (noted, &json!([]), None),
        ("", &names, None),
    ] {
        assert_eq!(read(&list(text, names), true), expected, "{text} {names}");
    }
    // Without labels the number stays.
    assert_eq!(read(&list(noted, &names), false), Some(vec![None, None]));

    let mut file = File::default();
    let feed = |file: &mut File, list: Value| {
        file.feed(&[json!({"type":"attachment","attachment":list})]);
        file.starts.waiting.as_ref().unwrap().skills_cut.is_some()
    };
    let mut update = list(noted, &names);
    update["isInitial"] = json!(false);
    file.starts.open(false);
    assert!(!feed(&mut file, update));
    assert!(feed(&mut file, list(noted, &names)));

    // A start that waits is saved with it, loads without it, and loses the
    // names when labels are withdrawn.
    let mut kept = super::super::Saved::default();
    *kept.claude() = file.starts.clone();
    let saved = json!(kept).to_string();
    let read = |text: &str| {
        let read: super::super::Saved = serde_json::from_str(text).unwrap();
        json!(read).to_string()
    };
    assert_eq!(read(&saved), saved);
    let older = read(&saved.replace("\"skills_cut\"", "\"a_later_field\""));
    file.starts.waiting.as_mut().unwrap().skills_cut = None;
    let mut without = super::super::Saved::default();
    *without.claude() = file.starts.clone();
    assert_eq!(older, json!(without).to_string());
    assert!(saved.contains("\"four\""));
    kept.hide_names();
    let hidden = json!(kept).to_string();
    assert!(hidden.contains("\"skills_cut\"") && !hidden.contains("\"four\""));

    // The list written again after a compaction is not the session's first.
    file.starts.open(true);
    assert!(!feed(&mut file, list(noted, &names)));
}
