use super::{assert_split_parity, codex_sess, read_whole, scratch, write_records, Reading, Source};
use crate::composition_kinds::{Kind, Part};
use crate::context_composition::v2::aggregate::Slot;
use serde_json::json;
use std::fs;

const COMPACTION_INDEX: usize = 6;

/// [regress] A checkpoint replaces prior residency with the measured summary
/// and retained history, including across a split before the companion event.
#[test]
fn codex_compaction_replacement_enters_context_once() {
    let dir = scratch("composition-codex-compacted");
    let path = dir.join("rollout.jsonl");
    write_records(&path, &codex_sess());
    let reset_only = read_whole(Source::Codex, &[&path]);
    let slot = Slot::plain(Kind::AutomaticAdditions, Part::CompactionSummary);

    let cases = [
        (json!({"message":"résumé!!!"}), 3, true),
        (
            json!({"message":"", "replacement_history":[
                {"type":"message","role":"user","content":[{"type":"input_text","text":"keep this"}]},
                {"type":"compaction","encrypted_content":"QUJDREVGR0hJSg=="},
                {"type":"custom_tool_call","name":"lookup","call_id":"retained","input":"lookup"},
                {"type":"custom_tool_call_output","call_id":"retained","output":[{"type":"input_text","text":"result!"}]}
            ]}),
            9,
            false,
        ),
        (
            json!({"message":"résumé!!!", "replacement_history":[
                {"type":"message","role":"user","content":[{"type":"input_text","text":"résumé!!!"}]}
            ]}),
            3,
            false,
        ),
    ];
    for (payload, tokens, companion_event) in cases {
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
        let summary = complete.agg.all_parts.remove(&slot).unwrap();
        assert_eq!(
            (summary.events, summary.tokens, summary.residency),
            (1, tokens, 2 * tokens)
        );
        assert_eq!(complete.agg.all_parts, reset_only.agg.all_parts);
        assert_split_parity(Reading::default, Source::Codex, &[&path]);
    }
    fs::remove_dir_all(dir).unwrap();
}
