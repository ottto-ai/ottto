use super::IMPLICIT_USAGE_MODEL;
use crate::snapshots::{parse_codex_jsonl_file, parse_pi_jsonl_file, SnapshotItem};
use serde_json::{json, Value};

type Parse = fn(&std::path::Path, &str, String) -> anyhow::Result<Vec<SnapshotItem>>;

/// [behaviour] Codex and Pi usage rows that name no model get the implicit model;
/// a named model is kept.
#[test]
fn model_less_codex_and_pi_usage_rows_get_the_implicit_model() {
    let dir = std::env::temp_dir().join(format!("ottto-implicit-model-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let parse = |id: &str, parser: Parse, lines: [Value; 2]| -> SnapshotItem {
        let path = dir.join(format!("{id}.jsonl"));
        let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
        std::fs::write(&path, text).unwrap();
        parser(&path, "2026-10-05T00:00:00Z", id.to_string())
            .unwrap()
            .remove(0)
    };
    let codex = |id: &str, model: Option<&str>| {
        let mut info = json!({"total_token_usage": {"input_tokens": 10, "output_tokens": 5},
            "last_token_usage": {"input_tokens": 10, "output_tokens": 5}});
        if let Some(model) = model {
            info["model"] = json!(model);
        }
        parse(
            id,
            parse_codex_jsonl_file,
            [
                json!({"timestamp": "2026-10-04T10:00:00Z", "type": "session_meta", "payload": {"id": id}}),
                json!({"timestamp": "2026-10-04T10:00:01Z", "type": "event_msg",
                "payload": {"type": "token_count", "info": info}}),
            ],
        )
    };
    let missing = codex("codex-missing", None);
    let named = codex("codex-named", Some("gpt-6"));
    let pi = parse(
        "pi-missing",
        parse_pi_jsonl_file,
        [
            json!({"type": "session", "id": "pi-missing", "timestamp": "2026-10-04T10:00:00Z"}),
            json!({"type": "message_end", "message": {"timestamp": 1_791_108_001_000_u64,
            "usage": {"input": 10, "output": 5}}}),
        ],
    );
    let _ = std::fs::remove_dir_all(&dir);
    for body in [&missing, &pi] {
        assert_eq!(body.model_usage[0].model, IMPLICIT_USAGE_MODEL);
    }
    assert_eq!(named.model_usage[0].model, "gpt-6");
}
