// Included into `money_equivalence_tests` by `claude_tail_money_tests.rs`:
// synthetic Codex rollout rows and the GPT-6.2 long-context receipt.

/// Turns on the native path with `tokens` of uncached input and two of output.
fn codex_rows(turn: &str, tokens: u64) -> String {
    let usage = json!({"input_tokens":tokens,"cached_input_tokens":0,"output_tokens":2,"reasoning_output_tokens":0,"total_tokens":tokens+2});
    [
        json!({"type":"event_msg","timestamp":"2026-10-27T07:00:01Z","payload":{"type":"task_started","turn_id":turn}}),
        json!({"type":"token_usage_record","timestamp":"2026-10-27T07:00:02Z","payload":{"thread_id":ROOT,"turn_id":turn,"response_id":turn,"usage":usage,"thread_token_usage":usage}}),
        json!({"type":"event_msg","timestamp":"2026-10-27T07:00:03Z","payload":{"type":"token_count","info":{"model":"gpt-5.2","last_token_usage":usage,"total_token_usage":usage}}}),
        json!({"type":"event_msg","timestamp":"2026-10-27T07:00:04Z","payload":{"type":"task_complete","turn_id":turn}}),
    ].iter().map(|v| v.to_string()+"\n").collect()
}

/// One Codex turn on the native path: a turn context naming `model`, then the
/// usage record with cumulative thread totals.
fn codex_model_turn(
    model: &str,
    turn: &str,
    (input, cached, output): (u64, u64, u64),
    thread: &mut (u64, u64, u64),
) -> String {
    *thread = (thread.0 + input, thread.1 + cached, thread.2 + output);
    let usage = |(i, c, o): (u64, u64, u64)| json!({"input_tokens":i,"cached_input_tokens":c,"output_tokens":o,"reasoning_output_tokens":0,"total_tokens":i+o});
    [
        json!({"type":"turn_context","timestamp":"2026-10-27T07:00:00Z","payload":{"turn_id":turn,"cwd":"/synthetic/codex","model":model}}),
        json!({"type":"event_msg","timestamp":"2026-10-27T07:00:01Z","payload":{"type":"task_started","turn_id":turn}}),
        json!({"type":"token_usage_record","timestamp":"2026-10-27T07:00:02Z","payload":{"thread_id":ROOT,"turn_id":turn,"response_id":turn,"usage":usage((input, cached, output)),"thread_token_usage":usage(*thread)}}),
        json!({"type":"event_msg","timestamp":"2026-10-27T07:00:03Z","payload":{"type":"token_count","info":{"model":model,"last_token_usage":usage((input, cached, output)),"total_token_usage":usage(*thread)}}}),
        json!({"type":"event_msg","timestamp":"2026-10-27T07:00:04Z","payload":{"type":"task_complete","turn_id":turn}}),
    ].iter().map(|v| v.to_string()+"\n").collect()
}

/// [money] Money equivalence receipt: GPT-6.2 Sol and Astra requests on both
/// sides of the 272K price step, in one Codex hour, each reach their own
/// `context_bucket` row (exactly 272,000 is short) on Tail, cold Full and a
/// restarted owner, so the gate's emitted body pins the long-context lines.
#[test]
fn codex_gpt_6_2_long_context() {
    let name = "codex_gpt_6_2_long_context";
    if !supported(name) {
        return;
    }

    let source = SnapshotSource::Codex;
    let header = json!({"type":"session_meta","timestamp":"2026-10-27T07:00:00Z","payload":{"id":ROOT,"timestamp":"2026-10-27T07:00:00Z"}}).to_string()+"\n";
    // (model, turn, bucket, (input incl. cached, cached, output))
    let requests = [
        ("gpt-6.2-sol", "sol-short", "short", (272_000, 200_000, 50)),
        ("gpt-6.2-sol", "sol-long", "long", (272_001, 271_000, 100)),
        ("gpt-6.2-astra", "astra-short", "short", (120_000, 0, 30)),
        (
            "gpt-6.2-astra",
            "astra-long",
            "long",
            (400_000, 300_000, 70),
        ),
    ];
    let mut thread = (0, 0, 0);
    let mut turns = requests
        .iter()
        .map(|&(model, turn, _, usage)| codex_model_turn(model, turn, usage, &mut thread));
    let first = turns.next().unwrap();
    let growth = turns.collect::<String>();
    let c = corpus(name);
    let mut disk = Disk::with_route(&c, source);
    let path = c.root.join("rollout.jsonl");
    std::fs::write(&path, header + &first).unwrap();
    input_clock(&path);
    let scanner = E2ScanFixture::default();
    disk.begin(&scanner, source);
    let prior = {
        let (mut index, scan, _) = other_page(&c, &scanner, source, ScanIndex::default());
        let accepted = scan
            .snapshots
            .iter()
            .map(|s| s.snapshot_fingerprint.clone())
            .collect();
        index.record_accepted_snapshot_fingerprints(&accepted);
        disk.commit(&scanner.cache, source, &mut index)
    };
    append(&path, &growth);
    input_clock(&path);
    let restart = disk.owner(source);
    save_inputs(&c);
    let (_, tail, modes) = other_page(&c, &scanner, source, prior.clone());
    assert_eq!(modes, (0, 1, 0), "must continue from the Codex route head");
    let (_, full, modes) = other_page(&c, &E2ScanFixture::default(), source, prior.clone());
    assert_eq!(modes, (1, 0, 0));
    let (_, restored, modes) = other_page(&c, &restart, source, prior);
    assert_eq!(
        modes,
        (0, 1, 0),
        "a restarted owner continues from the same head"
    );
    for scan in [&tail, &full, &restored] {
        let rows = scan
            .snapshots
            .iter()
            .flat_map(|s| &s.usage_buckets)
            .flat_map(|hour| &hour.model_usage)
            .filter(|row| row.model.starts_with("gpt-6.2"))
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), requests.len(), "one row per model and bucket");
        for &(model, _, bucket, (input, cached, output)) in &requests {
            let row = rows
                .iter()
                .find(|row| {
                    row.model == model
                        && row
                            .selector_context
                            .get("context_bucket")
                            .map(String::as_str)
                            == Some(bucket)
                })
                .unwrap_or_else(|| panic!("{model} {bucket} has its own row"));
            assert_eq!(
                (
                    row.request_count,
                    row.input_tokens,
                    row.cache_read_tokens,
                    row.output_tokens
                ),
                (1, input, cached, output),
                "{model} {bucket}"
            );
            assert_eq!(
                row.selector_sources
                    .get("context_bucket")
                    .map(String::as_str),
                Some("derived_from_native_usage"),
                "{model} {bucket} is stamped on the native path"
            );
        }
    }
    let (a, b) = (other_wire(source, &tail), other_wire(source, &full));
    let d = other_wire(source, &restored);
    assert_eq!(a, b);
    assert_eq!(d, b, "restarted envelope differs from cold Full");
    receipt(
        name,
        &[ReceiptBody {
            raw: a,
            source,
            items: tail.snapshots.clone(),
        }],
    );
}
