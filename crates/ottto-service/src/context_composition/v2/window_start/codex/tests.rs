use super::super::Tally;
use super::*;
use crate::composition_kinds::Author;
use serde_json::{json, value::to_raw_value};

fn input(labels: bool) -> Input<'static> {
    Input {
        ctx: LineCtx::v2(Request1::StartMeasured, None, false, Author::You),
        agent_path: None,
        images: ImageRule::codex(Some("gpt-6")),
        labels,
    }
}

fn message(role: &str, label: &str, text: &str) -> Value {
    json!({
        "type":"message", "role":role,
        "content":[{"type":"input_text", "text":text}],
        "internal_chat_message_metadata_passthrough":{"content_item_kinds":[label]}
    })
}

fn tools() -> Value {
    json!({"type":"additional_tools","tools":[
        {"type":"namespace","name":"kit","tools":[
            {"type":"function","name":"run","description":"Use."}
        ]}
    ]})
}

fn feed(start: &mut Pending, input: &Input, origin: Origin, items: &[Value]) {
    for item in items {
        let raw = to_raw_value(item).unwrap();
        start.observe(Raw(Some(&raw)), input, origin);
    }
}

fn count(text: &str) -> u64 {
    start_token_meter::count(text).unwrap()
}

/// [behaviour] Each receipt finishes a distinct start in one read. Only
/// installed conversation is kept, and the reply never enters the input.
#[test]
fn first_then_compacted() {
    start_token_meter::with_test_lend(|| {
        let input = input(true);
        let first = message("developer", BASE_INSTRUCTIONS_KIND, "Base");
        let question = message("user", "user.text", "Ask");
        let mut start = Pending::first(&json!({"base_instructions":"Base"})).unwrap();
        feed(
            &mut start,
            &input,
            Origin::SessionStart,
            &[
                tools(),
                first,
                question.clone(),
                json!({"type":"reasoning"}),
                message("user", "user.text", "Too late"),
            ],
        );
        let common = 32
            + 5
            + count(
                "## kit\n\nnamespace kit {\n\n// Use.\ntype run = () => any;\n\n} // namespace kit",
            )
            + 4
            + count("Base")
            + 4
            + count("Ask");
        let mut starts = vec![start.finish(common).unwrap()];

        let previous = json!({"response_id":"match","usage":{"output_tokens":33}});
        let checkpoint = to_raw_value(&json!({
            "compaction_response_id":"match","latest_token_usage_record":previous,
            "replacement_history":[
                tools(), message("developer", BASE_INSTRUCTIONS_KIND, "Next"),
                question, {"type":"context_compaction"},
                {"type":"function_call_output","output":[{"type":"text","text":"Done"},{"type":"input_image","image_url":"unreadable"}]}
            ]
        }))
        .unwrap();
        let checkpoint = Raw(Some(&checkpoint));
        assert!(Pending::replacement(
            checkpoint,
            usage_digest(&json!({"response_id":"wrong","usage":{"output_tokens":33}})).unwrap(),
            &input
        )
        .is_none());
        let mut next =
            Pending::replacement(checkpoint, usage_digest(&previous).unwrap(), &input).unwrap();
        feed(
            &mut next,
            &input,
            Origin::AfterCompaction,
            &[message("developer", "hooks.additional_context", "More")],
        );
        let second =
            common - count("Base") + count("Next") + 33 + count("Done") + 1040 + 4 + count("More");
        starts.push(next.finish(second).unwrap());

        for (start, len) in starts.iter().zip([common, second]) {
            let tally = [Tally {
                length: len,
                read_end: len - 1,
                write_1h_end: len - 1,
                write_5m_end: len - 1,
                requests: 1,
            }];
            let rows = start.rows(&tally, true).unwrap();
            assert_eq!(rows.iter().map(|r| r.tokens[0]).sum::<u64>(), len - 1);
            assert!(
                matches!(&rows[1].key, Key::Start(FixedFront, Kind::ToolFull, Some(n)) if n.as_ref() == "run")
            );
            assert_eq!(rows[2].size_tokens, Some(count("Ask")));
            if len == common {
                assert!(matches!(rows[2].key, Key::Item(Part::ByYou)));
                assert_eq!(rows[2].starts, 0);
                assert_eq!(rows[2].tokens[3], 1);
            } else {
                assert!(matches!(
                    rows[2].key,
                    Key::Start(ConversationKept, Kind::KeptMessages, None)
                ));
                assert!(matches!(
                    rows[3].key,
                    Key::Start(Summary, Kind::Summary, None)
                ));
                assert_eq!(rows[3].size_tokens, Some(33));
                assert!(matches!(
                    rows[4].key,
                    Key::Start(ConversationKept, Kind::KeptToolResults, None)
                ));
                assert!(matches!(
                    rows[5].key,
                    Key::Start(ConversationKept, Kind::KeptImages, None)
                ));
                assert_eq!(rows[5].size_tokens, Some(1040));
                assert!(matches!(
                    rows[6].key,
                    Key::Start(YourSetup, Kind::Hooks, None)
                ));
            }
        }
    });
}

/// [behaviour] No copied or partial start can pass on size alone.
#[test]
fn requires_local_complete_evidence() {
    for meta in [
        json!({"forked_from_id":"copy"}),
        json!({"history_base":{}}),
        json!({"subagent_history_start_ordinal":4}),
    ] {
        assert!(Pending::first(&meta).is_none());
    }
    start_token_meter::with_test_lend(|| {
        let mut start = Pending::first(&json!({})).unwrap();
        feed(
            &mut start,
            &input(false),
            Origin::SessionStart,
            &[
                tools(),
                message("developer", BASE_INSTRUCTIONS_KIND, "Base"),
                json!({"type":"message","role":"user","content":[{"type":"input_text"}],
            "internal_chat_message_metadata_passthrough":{"content_item_kinds":["user.text"]}}),
            ],
        );
        let measured = start.parts.0.iter().map(|(_, w)| w).sum();
        assert!(start.finish(measured).is_none());
    });
}

/// [behaviour] Only checked, consented labels survive. Repeats and unnamed
/// instructions keep their individual places until the cache cuts are applied.
#[test]
fn ordered_setup_preserves_occurrences() {
    start_token_meter::with_test_lend(|| {
        // A cut through one token gives the whole token to its first byte.
        assert_eq!(
            start_token_meter::count_by_start("hello", &[0..2, 2..5]).unwrap(),
            [1, 0]
        );
        let skills = "### Available skills\n- pack:one [loc]: A (file: a/SKILL.md)\n- pack:one: B (file: b/SKILL.md)\n- unsafe/path: C (file: c/SKILL.md)\n- not:listed: D\n### End\n- skip\n";
        let listed =
            "Deferred\n- mcp__blue: A\n- kit: B\nRemoved\n- mcp__old\nAdded\n- mcp__apps__red\n";
        let instructions = format!("Top{PROJECT_DOC_SEPARATOR}Local");
        for labels in [false, true] {
            let mut start = Pending::first(&json!({})).unwrap();
            feed(
                &mut start,
                &input(labels),
                Origin::SessionStart,
                &[
                    json!({"type":"additional_tools","tools":[{"type":"namespace","name":"mcp__box","description":"Guide","tools":[
                        {"type":"function","name":"put","description":"Store"}
                    ]}]}),
                    message("developer", BASE_INSTRUCTIONS_KIND, "Base"),
                    message("developer", HOST_SKILLS_KIND, skills),
                    message("developer", "tools.deferred_namespaces", listed),
                    message("user", "agents_md.instructions", &instructions),
                ],
            );
            let mut names = Vec::new();
            let mut kinds = Vec::new();
            for (key, _) in &start.parts.0 {
                if let Key::Start(YourSetup, kind, name) = key
                    && *kind != Kind::Other
                {
                    kinds.push(*kind);
                    names.push(name.as_deref());
                }
            }
            assert_eq!(
                kinds,
                [
                    Kind::ServerInstructions,
                    Kind::ToolFull,
                    Kind::ServerInstructions,
                    Kind::Skill,
                    Kind::Skill,
                    Kind::Skill,
                    Kind::Skill,
                    Kind::ServerListed,
                    Kind::ServerListed,
                    Kind::InstructionsUser,
                    Kind::Instructions
                ]
            );
            if labels {
                assert_eq!(
                    names,
                    [
                        Some("box"),
                        Some("box/put"),
                        Some("box"),
                        Some("pack:one"),
                        Some("pack:one"),
                        None,
                        None,
                        Some("blue"),
                        Some("apps/red"),
                        None,
                        None
                    ]
                );
            } else {
                assert!(names.iter().all(Option::is_none));
            }
            let measured = start.parts.0.iter().map(|(_, w)| w).sum();
            let rows = start.finish(measured).unwrap().rows(&[], true).unwrap();
            let sizes: Vec<_> = rows
                .iter()
                .filter(|row| {
                    matches!(
                        row.key,
                        Key::Start(_, Kind::Instructions | Kind::InstructionsUser, None)
                    )
                })
                .map(|row| (row.size_tokens.unwrap(), row.starts))
                .collect();
            assert_eq!(sizes.len(), 2);
            assert_eq!(sizes[0].0 + sizes[1].0, count(&instructions));
            assert!(sizes.iter().all(|(_, starts)| *starts == 1));
        }
    });
}
