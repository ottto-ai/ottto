use super::{assert_split_parity, codex_sess, read_whole, scratch, write_records, Reading, Source};
use serde_json::{json, Value};
use std::fs;

const COMPACTION_INDEX: usize = 6;

fn compacted_rollout() -> Vec<Value> {
    let mut records = codex_sess();
    records[COMPACTION_INDEX] =
        json!({"type":"compacted","payload":{"message":"summary","replacement_history":[]}});
    records
}

/// [regress] A rollout compaction ends the residency of its earlier context.
#[test]
fn codex_compacted_record_resets_residency() {
    let dir = scratch("composition-codex-compacted");
    let path = dir.join("rollout.jsonl");
    write_records(&path, &codex_sess());
    let legacy = read_whole(Source::Codex, &[&path]);

    write_records(&path, &compacted_rollout());
    let compacted = read_whole(Source::Codex, &[&path]);
    assert_eq!(compacted.agg, legacy.agg);
    fs::remove_dir_all(dir).unwrap();
}

/// [behaviour] The companion event adds no second residency reset, even
/// when a read checkpoints between the compaction record and the event.
#[test]
fn codex_compacted_record_and_event_reset_residency_once() {
    let dir = scratch("composition-codex-compaction-pair");
    let path = dir.join("rollout.jsonl");
    let mut records = compacted_rollout();
    write_records(&path, &records);
    let compacted = read_whole(Source::Codex, &[&path]);

    let after_compaction = COMPACTION_INDEX + 1;
    records.splice(
        after_compaction..after_compaction,
        [
            json!({"type":"event_msg","payload":{"type":"token_count","info":null}}),
            json!({"type":"event_msg","payload":{"type":"context_compacted"}}),
        ],
    );
    write_records(&path, &records);
    let paired = read_whole(Source::Codex, &[&path]);
    assert_eq!(paired.agg, compacted.agg);
    assert_split_parity(Reading::default, Source::Codex, &[&path]);
    fs::remove_dir_all(dir).unwrap();
}
