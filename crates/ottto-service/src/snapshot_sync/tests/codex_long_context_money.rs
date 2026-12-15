// Included into `money_equivalence_tests` by `claude_tail_money_tests.rs`:
// synthetic Codex rollout builders and emitted-body receipts.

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

/// [money] A fresh counted Codex opening sends the proved MCP token count
/// through scan finalization, upload policy, and canonical wire encoding.
#[test]
fn codex_mcp_full_tokens() {
    let name = "codex_mcp_full_tokens";
    if !supported(name) {
        return;
    }
    let opened = "2026-10-27T07:00:00Z";
    let base = "You are a coding agent.";
    let prompt = "fix the failing test";
    let kind = crate::codex_prelude_footprint::BASE_INSTRUCTIONS_KIND;
    let header = json!({"type":"session_meta","timestamp":opened,"payload":{
        "id":ROOT,"timestamp":opened,"cwd":"/synthetic/codex","cli_version":"0.171.0",
        "originator":"codex_exec","model_provider":"openai","base_instructions":{"text":base}
    }});
    let message = |role, text, content_kind| {
        json!({"type":"response_item","timestamp":opened,"payload":{"type":"message","role":role,
            "content":[{"type":"input_text","text":text}],
            "internal_chat_message_metadata_passthrough":{"content_item_kinds":[content_kind]}}})
    };

    // Keep the fixture's property order, including inside array items.
    let mut builtins =
        include_str!("../../snapshots/session_start/tests/fixtures/codex-built-in-schemas.jsonl")
            .lines();
    let encrypted = builtins.next().unwrap();
    let array = builtins.next().unwrap();
    let multiline = r#"{"type":"namespace","name":"local","tools":[{"type":"custom","name":"tool","description":"Run.\nSecond line.","format":{"type":"grammar","syntax":"lark","definition":"start: WORD"}}]}"#;
    let mcp = r#"{"type":"namespace","name":"mcp__hub","description":"Tools.","tools":[{"type":"function","name":"run","description":"Run."}]}"#;
    let additional = format!(
        r#"{{"type":"response_item","timestamp":"{opened}","payload":{{"type":"additional_tools","role":"developer","tools":[{encrypted},{array},{multiline},{mcp}]}}}}"#
    );

    let text_tokens: u64 = [base, prompt]
        .into_iter()
        .map(|text| crate::start_token_meter::count_for_test(text).unwrap())
        .sum();
    // Independent section counts (with framing) from the pinned renderer
    // vectors, plus two input messages and the request framing.
    let input = text_tokens + 48 + 64 + 30 + 36 + 8 + 32;
    let mut thread = (0, 0, 0);
    let model = "gpt-5.6-sol";
    let world = json!({"type":"world_state","timestamp":opened,
        "payload":{"full":true,"state":{"tools":{}}}});
    let contents = format!(
        "{header}\n{additional}\n{}\n{}\n{world}\n{}",
        message("developer", base, kind),
        message("user", prompt, "user.text"),
        codex_model_turn(model, "turn-1", (input, 0, 2), &mut thread)
    );
    codex_start_receipt(name, &contents, thread, |start| {
        assert_eq!(
            start["start_tokens_method"], "o200k_base_v1",
            "request-1 measurement unavailable: {}",
            start["start_tokens_unavailable"]
        );
        let servers = start["start_mcp_servers"].as_array().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0]["server"], "mcp__hub");
        assert_eq!(servers[0]["full_tokens"], 36);
    });
}

/// Two post-opening Tail routes, one with a fresh owner and empty RAM, must
/// emit the same receipt as a full replay of the same rollout.
fn codex_start_receipt(
    name: &str,
    opening: &str,
    first_usage: (u64, u64, u64),
    check: impl FnOnce(&Value),
) {
    let source = SnapshotSource::Codex;
    let c = corpus(name);
    let mut disk = Disk::with_route(&c, source);
    let path = c.root.join("rollout.jsonl");
    std::fs::write(&path, opening).unwrap();
    input_clock(&path);
    let scanner = E2ScanFixture::default();
    disk.begin(&scanner, source);
    let (mut index, warm, modes) = other_page(&c, &scanner, source, ScanIndex::default());
    assert_eq!(modes, (1, 0, 0), "fresh rollout reads from byte zero");
    assert_eq!(warm.snapshots.len(), 1, "opening is emitted");
    let accepted = BTreeSet::from([warm.snapshots[0].snapshot_fingerprint.clone()]);
    index.record_accepted_snapshot_fingerprints(&accepted);
    let prior = disk.commit(&scanner.cache, source, &mut index);

    let mut thread = first_usage;
    append(
        &path,
        &codex_model_turn("gpt-5.6-sol", "turn-2", (300, 0, 5), &mut thread),
    );
    input_clock(&path);
    let restart = disk.owner(source);
    save_inputs(&c);
    let (_, tail, modes) = other_page(&c, &scanner, source, prior.clone());
    assert_eq!(modes, (0, 1, 0));
    let (_, full, modes) = other_page(&c, &E2ScanFixture::default(), source, prior.clone());
    assert_eq!(modes, (1, 0, 0));
    let (_, restored, modes) = other_page(&c, &restart, source, prior);
    assert_eq!(modes, (0, 1, 0));

    let raw = other_wire(source, &tail);
    let cold = other_wire(source, &full);
    assert!(raw == cold, "cold Full envelope differs");
    assert!(
        other_wire(source, &restored) == cold,
        "restarted envelope differs"
    );
    let wire: Value = serde_json::from_slice(&raw).unwrap();
    let snapshots = wire["snapshots"].as_array().unwrap();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0]["source_session_id"], ROOT);
    let start = &snapshots[0]["session_start"];
    assert_eq!(
        start["first_request_uncached_input_tokens"],
        first_usage.0 - first_usage.1
    );
    check(start);
    receipt(name, &[ReceiptBody::new(raw, source, tail.snapshots)]);
    if matches!(name, "codex_mcp_full_tokens" | "codex_desktop_root_start") {
        assert_codex_preseal_checkpoints(name, opening, first_usage);
    }
}

/// Exercise checkpoint boundaries without changing the compared receipt inputs.
fn assert_codex_preseal_checkpoints(name: &str, opening: &str, first_usage: (u64, u64, u64)) {
    let after_header = opening.find('\n').unwrap() + 1;
    let tools = opening.find("\"type\":\"additional_tools\"").unwrap();
    let tools_start = opening[..tools].rfind('\n').unwrap() + 1;
    let after_tools = tools + opening[tools..].find('\n').unwrap() + 1;
    let after_message = after_tools + opening[after_tools..].find('\n').unwrap() + 1;
    let message: Value = serde_json::from_str(&opening[after_tools..after_message]).unwrap();
    assert_eq!(message["payload"]["type"], "message");
    let usage = opening.find("\"type\":\"token_count\"").unwrap();
    let before_seal = opening[..usage].rfind('\n').unwrap() + 1;
    assert!(after_header <= tools_start && after_message <= before_seal);
    let mut thread = first_usage;
    let growth = codex_model_turn("gpt-5.6-sol", "turn-2", (300, 0, 5), &mut thread);
    let expected = if name == "codex_mcp_full_tokens" {
        36
    } else {
        1374
    };
    let message_first = [
        &opening[..tools_start],
        &opening[after_tools..after_message],
        &opening[tools_start..after_tools],
        &opening[after_message..],
    ]
    .concat();
    let pre_list_message = tools_start + after_message - after_tools;
    for (boundary, split, complete) in [
        ("after_header", after_header, opening),
        ("after_pre_list_message", pre_list_message, &message_first),
        ("after_tools", after_tools, opening),
        ("before_seal", before_seal, opening),
    ] {
        assert_codex_checkpoint(name, boundary, complete, split, &growth, Some(expected));
    }

    let identical: Value = serde_json::from_str(&opening[..after_header]).unwrap();
    let mut other = identical["payload"].clone();
    let mut instructions = identical.clone();
    instructions["payload"]["base_instructions"]["text"] = json!("Use different instructions.");
    let mut fork = identical.clone();
    fork["payload"]["forked_from_id"] = json!("00000000-0000-4000-8000-000000000002");
    for (boundary, header, tokens) in [
        ("identical_header", identical, Some(expected)),
        ("conflicting_instructions", instructions.clone(), None),
        ("conflicting_fork", fork, None),
    ] {
        let wrapped = json!({"session_meta": {"payload": header["payload"]}});
        let complete = format!(
            "{}{wrapped}\n{}",
            &opening[..after_tools],
            &opening[after_tools..]
        );
        assert_codex_checkpoint(
            name,
            &format!("wrapped_{boundary}"),
            &complete,
            after_tools,
            &growth,
            tokens,
        );
        if name == "codex_mcp_full_tokens" {
            let complete = format!(
                "{}{header}\n{}",
                &opening[..after_tools],
                &opening[after_tools..]
            );
            assert_codex_checkpoint(name, boundary, &complete, after_tools, &growth, tokens);
        }
    }
    other["id"] = json!("00000000-0000-4000-8000-000000000002");
    let repeat = json!({"session_meta": {"payload": other}});
    for (boundary, split) in [
        ("wrapped_other_thread_after_tools", after_tools),
        ("wrapped_other_thread_between_usage_halves", before_seal),
    ] {
        let complete = format!("{}{repeat}\n{}", &opening[..split], &opening[split..]);
        assert_codex_checkpoint(name, boundary, &complete, split, &growth, None);
    }

    let no_mcp = r#"{"type":"response_item","payload":{"type":"additional_tools","role":"developer","tools":[]}}"#;
    let complete = format!(
        "{}{no_mcp}\n{}",
        &opening[..tools_start],
        &opening[tools_start..]
    );
    assert_codex_checkpoint(
        name,
        "mcp_free_list_before_mcp_list",
        &complete,
        tools_start + no_mcp.len() + 1,
        &growth,
        None,
    );

    if name == "codex_mcp_full_tokens" {
        instructions["payload"]
            .as_object_mut()
            .unwrap()
            .remove("id");
        let complete = format!(
            "{}{instructions}\n{}",
            &opening[..after_tools],
            &opening[after_tools..]
        );
        assert_codex_checkpoint(
            name,
            "conflicting_header_without_id",
            &complete,
            after_tools,
            &growth,
            None,
        );
    }
}

fn assert_codex_checkpoint(
    name: &str,
    boundary: &str,
    complete: &str,
    split: usize,
    growth: &str,
    full_tokens: Option<u64>,
) {
    let source = SnapshotSource::Codex;
    let c = corpus(&format!("{name}-{boundary}"));
    let mut disk = Disk::with_route(&c, source);
    let path = c.root.join("rollout.jsonl");
    std::fs::write(&path, &complete[..split]).unwrap();
    input_clock(&path);
    let scanner = E2ScanFixture::default();
    disk.begin(&scanner, source);
    let (mut index, warm, modes) = other_page(&c, &scanner, source, ScanIndex::default());
    assert_eq!(modes, (1, 0, 0), "{boundary}");
    let accepted = warm
        .snapshots
        .iter()
        .map(|item| item.snapshot_fingerprint.clone())
        .collect();
    index.record_accepted_snapshot_fingerprints(&accepted);
    let prior = disk.commit(&scanner.cache, source, &mut index);
    if matches!(
        boundary,
        "after_header" | "after_pre_list_message" | "after_tools"
    ) {
        assert!(warm.snapshots.is_empty(), "unsealed opening sends nothing");
        let (_, abandoned, _) = other_page(&c, &disk.owner(source), source, prior.clone());
        assert!(
            abandoned.snapshots.is_empty(),
            "abandoned opening sends nothing"
        );
    }
    append(&path, &complete[split..]);
    append(&path, growth);
    input_clock(&path);
    let restart = disk.owner(source);
    let (_, tail, modes) = other_page(&c, &scanner, source, prior.clone());
    assert_eq!(modes, (0, 1, 0), "{boundary}: retained Tail");
    let (_, full, modes) = other_page(&c, &E2ScanFixture::default(), source, prior.clone());
    assert_eq!(modes, (1, 0, 0), "{boundary}: cold Full");
    let (_, restored, modes) = other_page(&c, &restart, source, prior);
    assert_eq!(modes, (0, 1, 0), "{boundary}: restarted Tail");
    let cold = other_wire(source, &full);
    let wire: Value = serde_json::from_slice(&cold).unwrap();
    let rows = wire["snapshots"][0]["session_start"]["start_mcp_servers"]
        .as_array()
        .unwrap();
    assert_eq!(
        rows.iter()
            .filter_map(|row| row["full_tokens"].as_u64())
            .collect::<Vec<_>>(),
        full_tokens.into_iter().collect::<Vec<_>>(),
        "{boundary}: cold Full count"
    );
    assert!(
        other_wire(source, &tail) == cold,
        "{boundary}: retained Tail differs"
    );
    assert!(
        other_wire(source, &restored) == cold,
        "{boundary}: restarted Tail differs"
    );
}
