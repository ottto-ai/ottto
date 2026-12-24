//! A reported request cost no longer replaces an advisor-bearing request's
//! transcript rows on ordinary money.

use super::*;

/// [money] Older builds could save a family witness and rebuild this request
/// as one row at its reported cost. Saved witnesses are dropped at load, so
/// with complete matching telemetry the transcript rows stay as parsed: the
/// executor keeps its tokens and the request, and the advisor part is priced
/// under its own model with no request of its own. Tokens count once.
#[test]
fn claude_advisor_transcript_rows_stay_when_the_request_has_a_reported_cost() {
    const REQUEST: &str = "req_advisor_transcript";
    const EXECUTOR: &str = "claude-haiku-4-5";
    const ADVISOR: &str = "claude-opus-4-8";
    let dir = temp_dir("claude-advisor-transcript");
    let root = "3558c02c-f36e-4cbc-a5bb-50fc66430ba7".to_string();
    let path = dir.join(format!("{root}.jsonl"));
    let record = json!({
        "timestamp": "2026-08-02T07:00:01Z", "type": "assistant",
        "sessionId": root, "requestId": REQUEST,
        "message": {"id": "msg_advisor_transcript", "model": EXECUTOR,
            "usage": {"input_tokens": 10, "output_tokens": 10, "iterations": [
                {"type": "message", "input_tokens": 10, "output_tokens": 10},
                {"type": "advisor_message", "model": ADVISOR,
                    "input_tokens": 3, "output_tokens": 4}
            ]}}
    });
    fs::write(&path, format!("{record}\n")).unwrap();
    let mut page = crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
        &path,
        "2026-08-02T07:01:00Z",
        "advisor-transcript".into(),
    )
    .unwrap();
    assert_eq!(page.len(), 1);
    assert!(page[0].claude_money.is_none(), "ordinary money");

    let mut row = complete_api_row(&root, REQUEST, 1, 10, 10, 0);
    row.cost_usd_micros = Some(7);
    row.fingerprint.clear();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&row).unwrap())
    );
    let api = crate::claude_local_otel::ClaudeLocalOtelLoadReport {
        evidence: BTreeMap::from([(root.clone(), vec![row])]),
        ..Default::default()
    };
    let trace = crate::claude_local_otel::ClaudeTraceOwnershipLoadReport {
        evidence: BTreeMap::from([(root.clone(), vec![complete_trace_row(&root, REQUEST, "")])]),
        ..Default::default()
    };
    let mut index = ScanIndex::default();
    index
        .files
        .insert(local_index_key(&path), manifest_index_entry(None));
    let money = |item: &SnapshotItem| {
        serde_json::to_value((&item.model_usage, &item.usage_buckets, &item.cost)).unwrap()
    };
    let parsed = money(&page[0]);
    apply_claude_reported_usage_with_index(&mut page, &api, &trace, &mut index);

    let item = &page[0];
    assert_eq!(money(item), parsed, "the transcript rows are kept");
    assert_eq!(item.usage_accounting_contract, None);
    let rows = |model: &str| {
        item.model_usage
            .iter()
            .filter(|row| row.model == model)
            .map(|row| [row.request_count, row.input_tokens, row.output_tokens])
            .collect::<Vec<_>>()
    };
    assert_eq!(rows(EXECUTOR), [[1, 10, 10]]);
    assert_eq!(rows(ADVISOR), [[0, 3, 4]]);
    assert_eq!(item.model_usage.len(), 2);
    assert_eq!(
        [item.request_count, item.input_tokens, item.output_tokens],
        [1, 13, 14]
    );
    fs::remove_dir_all(dir).unwrap();
}
