//! Reported and stored-witness rebuilds of an advisor-bearing request.

use super::*;

/// One request, executor 10 in / 10 out, with or without a 3-input advisor
/// iteration on another model, parsed from disk.
fn advisor_rebuild_fixture(advisor: bool) -> (PathBuf, String, SnapshotItem) {
    let root = temp_dir("claude-advisor-rebuild");
    let parent = "2448b91b-f36e-4cbc-a5bb-50fc66430ba6".to_string();
    let path = root.join(format!("{parent}.jsonl"));
    let mut usage = json!({"input_tokens": 10, "output_tokens": 10});
    if advisor {
        usage["iterations"] = json!([
            {"type": "message", "input_tokens": 10, "output_tokens": 10},
            {"type": "advisor_message", "model": "claude-opus-4-8",
                "input_tokens": 3, "output_tokens": 0}
        ]);
    }
    let record = json!({
        "timestamp": "2026-08-02T07:00:01Z", "type": "assistant",
        "sessionId": parent, "requestId": "req_advisor_rebuild",
        "message": {"id": "msg_advisor_rebuild", "model": "claude-haiku-4-5",
            "usage": usage}
    });
    fs::write(&path, format!("{record}\n")).unwrap();
    let mut items = parse_claude_code_jsonl_file(
        &path,
        "2026-08-02T07:01:00Z",
        "advisor-rebuild-fp".to_string(),
    )
    .unwrap();
    assert_eq!(items.len(), 1);
    (root, parent, items.remove(0))
}

/// [money] The older reported-usage rebuild. A reported cost is the whole
/// request's, so with an advisor iteration the rebuilt row carries 13 input,
/// 1 request and the reported 7 micros. With no reported cost the rebuild
/// refuses and the transcript rows (the advisor part under its own model)
/// stay byte-identical. An executor-only request with no cost still rebuilds.
#[test]
fn claude_advisor_reported_rebuild_takes_the_whole_request() {
    for (advisor, cost) in [(true, Some(7)), (true, None), (false, None)] {
        let (root, parent, mut item) = advisor_rebuild_fixture(advisor);
        let mut row = complete_api_row(&parent, "req_advisor_rebuild", 1, 10, 10, 0);
        row.cost_usd_micros = cost;
        row.fingerprint.clear();
        row.fingerprint = format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(&row).unwrap())
        );
        let before = serde_json::to_vec(&item).unwrap();
        let rebuilt = rebuild_claude_reported_usage(&mut item, &[row], &BTreeSet::new(), None);
        if advisor && cost.is_none() {
            assert!(!rebuilt);
            assert_eq!(serde_json::to_vec(&item).unwrap(), before);
            assert!(item
                .model_usage
                .iter()
                .any(|usage| usage.model == "claude-opus-4-8" && usage.input_tokens == 3));
        } else {
            assert!(rebuilt, "advisor={advisor}");
            let input = 10 + 3 * u64::from(advisor);
            assert_eq!((item.input_tokens, item.request_count), (input, 1));
            assert_eq!(item.model_usage.len(), 1);
            assert_eq!(item.model_usage[0].input_tokens, input);
            if cost.is_some() {
                let usd: f64 = item
                    .cost
                    .as_ref()
                    .and_then(|cost| cost.total_cost_usd.as_deref())
                    .unwrap()
                    .parse()
                    .unwrap();
                assert_eq!((usd * 1_000_000.0).round() as u64, 7);
            }
            validate_snapshot_item(0, &item).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }
}

/// [money] The stored family witness an older build left, seeded from the
/// executor-only prefix of one request; a later cold parse finds the same
/// request with a 3-input advisor iteration. The witness fingerprints the
/// executor counters and the request set, so it still matches. Priced, the
/// v1 rebuild takes the whole request: 13 input, 1 request, 7 micros.
/// Costless, the rebuild refuses and the native money rows stay
/// byte-identical. The prefix reaches v1 in both arms (control).
#[test]
fn claude_advisor_stored_witness_rebuild_takes_the_whole_request_or_refuses() {
    const V1: &str = "session_exclusive_reported_usage:v1";
    const REQUEST: &str = "req_advisor_witness";
    for cost in [Some(7), None] {
        let dir = temp_dir("claude-advisor-witness");
        let root = "3558c02c-f36e-4cbc-a5bb-50fc66430ba7".to_string();
        let path = dir.join(format!("{root}.jsonl"));
        let write = |advisor: bool| {
            let mut usage = json!({"input_tokens": 10, "output_tokens": 10});
            if advisor {
                usage["iterations"] = json!([
                    {"type": "message", "input_tokens": 10, "output_tokens": 10},
                    {"type": "advisor_message", "model": "claude-opus-4-8",
                        "input_tokens": 3, "output_tokens": 0}
                ]);
            }
            let record = json!({
                "timestamp": "2026-08-02T07:00:01Z", "type": "assistant",
                "sessionId": root, "requestId": REQUEST,
                "message": {"id": "msg_advisor_witness", "model": "claude-haiku-4-5",
                    "usage": usage}
            });
            fs::write(&path, format!("{record}\n")).unwrap();
        };
        let parse = || {
            crate::snapshots::e2_pipeline_scan_fixture::parse_ordinary(
                &path,
                "2026-08-02T07:01:00Z",
                "advisor-witness".into(),
            )
            .unwrap()
            .remove(0)
        };
        let mut row = complete_api_row(&root, REQUEST, 1, 10, 10, 0);
        row.cost_usd_micros = cost;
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
            evidence: BTreeMap::from([(
                root.clone(),
                vec![complete_trace_row(&root, REQUEST, "")],
            )]),
            ..Default::default()
        };
        write(false);
        let prefix = parse();
        assert!(prefix.claude_money.is_none(), "ordinary money");
        let mut index = ScanIndex::default();
        index
            .files
            .insert(local_index_key(&path), manifest_index_entry(None));
        assert!(index.install_stored_claude_family_witness_for_test(
            &root,
            [&prefix],
            &api,
            &trace
        ));
        let mut control = vec![prefix];
        apply_claude_reported_usage_with_index(&mut control, &api, &trace, &mut index.clone());
        assert_eq!(
            control[0].usage_accounting_contract.as_deref(),
            Some(V1),
            "cost={cost:?}: the prefix reaches v1"
        );
        assert_eq!((control[0].input_tokens, control[0].request_count), (10, 1));
        write(true);
        let advised = parse();
        assert!(advised
            .model_usage
            .iter()
            .any(|usage| usage.model == "claude-opus-4-8" && usage.input_tokens == 3));
        let native = |item: &SnapshotItem| {
            serde_json::to_value((
                &item.model_usage,
                &item.usage_buckets,
                item.input_tokens,
                item.request_count,
                &item.cost,
            ))
            .unwrap()
        };
        let before = native(&advised);
        let mut page = vec![advised];
        apply_claude_reported_usage_with_index(&mut page, &api, &trace, &mut index);
        if cost.is_some() {
            assert_eq!(page[0].usage_accounting_contract.as_deref(), Some(V1));
            assert_eq!((page[0].input_tokens, page[0].request_count), (13, 1));
            let usd: f64 = page[0]
                .cost
                .as_ref()
                .and_then(|cost| cost.total_cost_usd.as_deref())
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!((usd * 1_000_000.0).round() as u64, 7);
        } else {
            assert_ne!(page[0].usage_accounting_contract.as_deref(), Some(V1));
            assert_eq!(native(&page[0]), before, "native money rows unchanged");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
