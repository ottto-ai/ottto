use super::{assert_split_parity, codex_sess, read_whole, scratch, write_records, Reading, Source};
use crate::composition_kinds::Part;
use crate::context_composition::v2::aggregate::Slot;
use serde_json::{json, Value};
use std::fs;

const COMPACTION_INDEX: usize = 6;

/// Compaction payload, expected tokens per part, and whether the companion
/// `context_compacted` event follows the record.
type Case = (Value, &'static [(Part, u64)], bool);

/// [regress] A checkpoint replaces prior residency with the measured summary
/// and classified history, including across a split before the companion event.
#[test]
fn codex_compaction_replacement_enters_context_once() {
    let dir = scratch("composition-codex-compacted");
    let path = dir.join("rollout.jsonl");
    write_records(&path, &codex_sess());
    let reset_only = read_whole(Source::Codex, &[&path]);

    let cases: [Case; 3] = [
        (
            json!({"message":"résumé!!!"}),
            &[(Part::CompactionSummary, 3)],
            true,
        ),
        (
            json!({"message":"", "replacement_history":[
                {"type":"message","role":"developer","content":[{"type":"input_text","text":"rules"}],
                    "internal_chat_message_metadata_passthrough":{"content_item_kinds":["agents_md.instructions"]}},
                {"type":"message","role":"user","content":[
                    {"type":"input_text","text":"<environment_context>xx</environment_context>"},
                    {"type":"input_text","text":"go"}
                ]},
                {"type":"message","role":"assistant","content":[{"type":"output_text","text":"prior answer"}]},
                {"type":"compaction","encrypted_content":"QUJDREVGR0hJSg=="},
                {"type":"function_call_output","call_id":"retained","output":[{"type":"input_text","text":"result!"}]}
            ]}),
            &[
                (Part::InstructionsReloaded, 2),
                (Part::Environment, 11),
                (Part::ByYou, 1),
                (Part::CompactionSummary, 7),
            ],
            false,
        ),
        (
            json!({"message":"résumé!!!", "replacement_history":[
                {"type":"message","role":"user","content":[{"type":"input_text","text":"résumé!!!"}],
                    "internal_chat_message_metadata_passthrough":{"content_item_kinds":["compaction.summary"]}}
            ]}),
            &[(Part::CompactionSummary, 3)],
            false,
        ),
    ];
    for (payload, parts, companion_event) in cases {
        let mut records = codex_sess();
        records[COMPACTION_INDEX] = json!({"type":"compacted","payload":payload});
        if companion_event {
            records.insert(
                COMPACTION_INDEX + 1,
                json!({"type":"event_msg","payload":{"type":"context_compacted"}}),
            );
        }
        write_records(&path, &records);
        let mut complete = read_whole(Source::Codex, &[&path]);
        for &(part, tokens) in parts {
            let slot = Slot::plain(part.kind().unwrap(), part);
            let bucket = complete.agg.all_parts.remove(&slot).unwrap();
            assert_eq!(
                (bucket.events, bucket.tokens, bucket.residency),
                (1, tokens, 2 * tokens),
                "{part:?}"
            );
        }
        assert_eq!(complete.agg.all_parts, reset_only.agg.all_parts);
        assert_split_parity(Reading::default, Source::Codex, &[&path]);
    }
    fs::remove_dir_all(dir).unwrap();
}
