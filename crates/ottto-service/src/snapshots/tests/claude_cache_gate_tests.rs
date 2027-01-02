// Claude cache rows on the file birth verdict: an Admitted file ships rows
// for its own requests only, those not more than the copy slack before its
// content birth (its first own response's provider time). Synthetic,
// content-free fixtures; the parent module's helpers stamp own records just
// before the test file's real birth and copied ones days earlier.
use super::*;

/// The parent's [`assistant`] as a 100,000-token prompt with `read` tokens
/// from cache (90,000 is warm, 0 is cold).
fn cached(session: &str, request: &str, timestamp: &str, read: u64) -> String {
    with_cache_read(assistant(session, request, timestamp, 100_000 - read), read)
}

/// The parent's [`subagent_assistant`], read as in [`cached`].
fn subagent_cached(
    session: &str,
    agent: &str,
    request: &str,
    timestamp: &str,
    read: u64,
) -> String {
    let line = subagent_assistant(session, agent, request, timestamp);
    let line = line.replace(
        "\"input_tokens\":40,",
        &format!("\"input_tokens\":{},", 100_000 - read),
    );
    with_cache_read(line, read)
}

fn with_cache_read(line: String, read: u64) -> String {
    line.replace(
        "\"output_tokens\":1",
        &format!("\"cache_read_input_tokens\":{read},\"cache_creation_input_tokens\":0,\"output_tokens\":1"),
    )
}

fn prompt(session: &str, timestamp: &str) -> String {
    format!(
        "{{\"timestamp\":\"{timestamp}\",\"type\":\"user\",\"sessionId\":\"{session}\",\"message\":{{\"role\":\"user\",\"content\":\"next\"}}}}\n"
    )
}

fn rows(item: &SnapshotItem) -> Vec<cache_observations::Observation> {
    item.cache_observations
        .as_ref()
        .expect("cache rows")
        .operations
        .iter()
        .map(|operation| match operation {
            cache_observations::Operation::Upsert { observation } => observation.as_ref().clone(),
            cache_observations::Operation::Retract { event_id } => {
                panic!("a first pass never retracts: {event_id}")
            }
        })
        .collect()
}

/// The affected request of each row, sorted.
fn affected(item: &SnapshotItem) -> Vec<String> {
    let mut refs = rows(item)
        .into_iter()
        .map(|row| row.affected_request_ref)
        .collect::<Vec<_>>();
    refs.sort();
    refs
}

/// Every request a row names: previous, affected and next.
fn named(item: &SnapshotItem) -> BTreeSet<String> {
    rows(item)
        .into_iter()
        .flat_map(|row| [row.previous, Some(row.affected), row.immediate_next])
        .flatten()
        .map(|slot| slot.request_ref)
        .collect()
}

fn write(path: &Path, lines: &[String]) {
    fs::create_dir_all(path.parent().expect("parent")).expect("create fixture dir");
    fs::write(path, lines.concat()).expect("write fixture");
}

#[test]
fn a_session_start_hook_can_precede_file_creation() {
    let dir = temp_dir("claude-start-hook");
    let now = OffsetDateTime::now_utc();
    let hook = json!({"type":"attachment","sessionId":ROOT,"timestamp":stamp(now, -180),
        "attachment":{"type":"hook_additional_context","hookEvent":"SessionStart",
            "hookName":"SessionStart:startup","content":["Ready."]}});
    let read = |prefix: &[String]| {
        let mut lines = prefix.to_vec();
        lines.extend([
            cached(ROOT, "req_a1", &stamp(now, -30), 90_000),
            cached(ROOT, "req_a2", &stamp(now, -29), 0),
            cached(ROOT, "req_a3", &stamp(now, -28), 90_000),
        ]);
        let (path, mut item) = root_session(&dir, ROOT, &lines);
        fold(
            std::slice::from_mut(&mut item),
            &no_reports(),
            &mut indexed(&[&path]),
        );
        item
    };
    let plain = read(&[]);
    let hook = format!("{hook}\n");
    let fresh = read(std::slice::from_ref(&hook));
    assert_eq!(split_total(&fresh), Some(100_000));
    let copied = read(&[hook, prompt(ROOT, &stamp(now, COPIED))]);
    assert_eq!(split_total(&copied), None);
    assert_eq!(affected(&plain), ["req_a2"]);
    assert!(plain.context_size_counts.is_some());
    let usage = |item: &SnapshotItem| {
        snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, item)["usage_accounting"]
            .clone()
    };
    for item in [fresh, copied] {
        assert_eq!(usage(&item), usage(&plain));
        assert_eq!(item.first_own_request_at, plain.first_own_request_at);
        assert_eq!(rows(&item), rows(&plain));
        assert_eq!(item.cache_pause_counts, plain.cache_pause_counts);
        assert_eq!(item.context_size_counts, plain.context_size_counts);
    }
    let _ = fs::remove_dir_all(dir);
}

/// [money] Positive control and body oracle: an Admitted root with a copied
/// prefix ships rows for its own requests only, and the rows leave the
/// semantic hashes, the fingerprint and the witness version unchanged.
#[test]
fn admitted_file_ships_cache_rows_for_its_own_requests_only() {
    let dir = temp_dir("claude-cache-gate-own");
    let now = OffsetDateTime::now_utc();
    let lines = [
        cached(ROOT, "req_c1", &stamp(now, COPIED), 90_000),
        cached(ROOT, "req_c2", &stamp(now, COPIED + 1), 0),
        cached(ROOT, "req_c3", &stamp(now, COPIED + 2), 90_000),
        cached(ROOT, "req_a1", &stamp(now, -30), 90_000),
        cached(ROOT, "req_a2", &stamp(now, -29), 0),
        cached(ROOT, "req_a3", &stamp(now, -28), 90_000),
    ];
    let (path, parsed) = root_session(&dir, ROOT, &lines);
    let fold_with = |rule_on: bool| {
        let mut items = vec![parsed.clone()];
        let mut index = indexed(&[&path]);
        let disposition = if rule_on {
            fold(&mut items, &no_reports(), &mut index)
        } else {
            sources::claude::context_file_birth::with_file_birth_rule_disabled_for_test(|| {
                fold(&mut items, &no_reports(), &mut index)
            })
        };
        (disposition, items.remove(0))
    };
    let (disposition, item) = fold_with(true);
    let (_, control) = fold_with(false);
    assert_eq!(disposition.posture_admission(ROOT), Some("file_birth_rule"));
    assert_eq!(affected(&item), ["req_a2"]);
    assert!(
        named(&item).iter().all(|id| id.starts_with("req_a")),
        "no copied request in any slot: {:?}",
        named(&item)
    );
    assert!(control.cache_observations.is_none());
    let differing = differing_keys(&item, &control);
    assert!(differing.contains("cache_observations"));
    assert!(differing.is_subset(&allowed_difference()), "{differing:?}");
    let claude = SnapshotSource::ClaudeCode;
    let mut bare = item.clone();
    bare.cache_observations = None;
    assert_eq!(
        snapshot_semantic_component_hashes(claude, &item),
        snapshot_semantic_component_hashes(claude, &bare)
    );
    assert_eq!(
        item.snapshot_fingerprint,
        snapshot_fingerprint(claude, &bare)
    );
    assert_eq!(
        snapshot_upload_body_witness_version(&item),
        snapshot_upload_body_witness_version(&bare)
    );
    let _ = fs::remove_dir_all(dir);
}

/// [money] A forkedFrom start is admitted by the file birth rule and takes
/// the same copy filter. The copied prefix the parser keeps (unmarked, days
/// before the file's birth) has a break of its own. Only the own suffix
/// ships rows; without the filter the prefix break would ship too.
#[test]
fn forked_from_start_ships_cache_rows_for_its_own_suffix_only() {
    let dir = temp_dir("claude-cache-gate-strict-owned");
    let now = OffsetDateTime::now_utc();
    let forked = cached(ROOT, "req_f0", &stamp(now, COPIED - 10), 90_000).replacen(
        "\"type\":\"assistant\",",
        &format!(
            "\"type\":\"assistant\",\"forkedFrom\":{{\"sessionId\":\"{OTHER_ROOT}\",\"messageUuid\":\"m-0\"}},"
        ),
        1,
    );
    let lines = [
        forked,
        cached(ROOT, "req_c1", &stamp(now, COPIED), 90_000),
        cached(ROOT, "req_c2", &stamp(now, COPIED + 1), 0),
        cached(ROOT, "req_c3", &stamp(now, COPIED + 2), 90_000),
        cached(ROOT, "req_a1", &stamp(now, -30), 90_000),
        cached(ROOT, "req_a2", &stamp(now, -29), 0),
        cached(ROOT, "req_a3", &stamp(now, -28), 90_000),
    ];
    let (path, parsed) = root_session(&dir, ROOT, &lines);
    assert!(parsed.claude_context_curve_owned_start_proven);
    let mut items = vec![parsed.clone()];
    let mut index = indexed(&[&path]);
    let disposition = fold(&mut items, &no_reports(), &mut index);
    let item = items.remove(0);
    assert_eq!(disposition.posture_admission(ROOT), Some("file_birth_rule"));
    assert_eq!(
        item.claude_file_birth_verdict(),
        Some(ClaudeFileBirthVerdict::Admitted)
    );
    assert_eq!(affected(&item), ["req_a2"]);
    assert!(
        named(&item).iter().all(|id| id.starts_with("req_a")),
        "no copied request in any slot: {:?}",
        named(&item)
    );
    // Control: the same requests without the filter ship the prefix break.
    let mut unfiltered = item.clone();
    unfiltered.cache_observations = Some(cache_wire(
        ROOT,
        parsed.cache_requests.iter(),
        parsed.cache_requests_complete,
    ));
    assert!(affected(&unfiltered).contains(&"req_c2".to_string()));
    let _ = fs::remove_dir_all(dir);
}

/// [money] A resumed root copies its original's requests with their
/// timestamps. Folded on one page, each request ships once: the copy's
/// rows are its own, and the original's rows equal its rows alone.
#[test]
fn copy_family_emits_each_request_once() {
    let dir = temp_dir("claude-cache-gate-copy-family");
    let now = OffsetDateTime::now_utc().unix_timestamp_nanos();
    let original_birth = now - 3 * 24 * 3_600 * 1_000_000_000;
    let copy_birth = now - 3_600 * 1_000_000_000;
    let original_path = dir.join(format!("{OTHER_ROOT}.jsonl"));
    let copy_path = dir.join(format!("{ROOT}.jsonl"));
    let original_turns = [("req_o1", 90_000), ("req_o2", 0), ("req_o3", 90_000)];
    let turns = |session: &str| {
        original_turns
            .iter()
            .enumerate()
            .map(|(at, (request, read))| {
                cached(
                    session,
                    request,
                    &from_birth(original_birth, 10_000 + 1_000 * at as i64),
                    *read,
                )
            })
            .collect::<Vec<_>>()
    };
    write(&original_path, &turns(OTHER_ROOT));
    let mut copy = turns(ROOT);
    for (at, (request, read)) in [("req_g1", 90_000), ("req_g2", 0), ("req_g3", 90_000)]
        .into_iter()
        .enumerate()
    {
        copy.push(cached(
            ROOT,
            request,
            &from_birth(copy_birth, 10_000 + 1_000 * at as i64),
            read,
        ));
    }
    write(&copy_path, &copy);
    let births = BTreeMap::from([
        (local_index_key(&original_path), original_birth as u64),
        (local_index_key(&copy_path), copy_birth as u64),
    ]);
    let now = OffsetDateTime::now_utc();
    let (original, copied) =
        crate::snapshots::claude_history_upgrade::with_staged_births_for_test(births, || {
            (parse(&original_path, now), parse(&copy_path, now))
        });
    let folded = |items: Vec<SnapshotItem>| {
        let mut items = items;
        let paths = [&original_path, &copy_path];
        let mut index = indexed(&paths.map(PathBuf::as_path));
        let disposition = fold(&mut items, &no_reports(), &mut index);
        for item in &items {
            assert_eq!(
                disposition.posture_admission(&item.source_session_id),
                Some("file_birth_rule")
            );
        }
        items
    };
    let page = folded(vec![original.clone(), copied]);
    let alone = folded(vec![original]);
    assert_eq!(affected(&page[0]), ["req_o2"]);
    assert_eq!(affected(&page[1]), ["req_g2"]);
    assert!(named(&page[1]).iter().all(|id| id.starts_with("req_g")));
    assert_eq!(page[0].cache_observations, alone[0].cache_observations);
    let _ = fs::remove_dir_all(dir);
}

/// [money] The rows of a subagent file do not depend on the files read with it:
/// which file of a family a shared request belongs to is the money fold's
/// decision, which is not part of this fold.
#[test]
fn subagent_rows_do_not_depend_on_the_files_read_with_it() {
    let dir = temp_dir("claude-cache-gate-subagent-copy");
    let now = OffsetDateTime::now_utc();
    let agents = [
        "a000000000000000a",
        "b000000000000000b",
        "c000000000000000c",
    ];
    let path = |agent: &str| {
        dir.join(ROOT)
            .join("subagents")
            .join(format!("agent-{agent}.jsonl"))
    };
    let original = [
        ("req_a1", -600, 90_000),
        ("req_a2", -599, 0),
        ("req_a3", -598, 90_000),
        ("req_a4", -50, 0),
    ];
    let own = [
        ("req_b1", -30, 90_000),
        ("req_b2", -29, 0),
        ("req_b3", -28, 90_000),
    ];
    let lines = |agent: &str, turns: &[(&str, i64, u64)]| {
        turns
            .iter()
            .map(|(request, offset, read)| {
                subagent_cached(ROOT, agent, request, &stamp(now, *offset), *read)
            })
            .collect::<Vec<_>>()
    };
    write(&path(agents[0]), &lines(agents[0], &original[..]));
    let mut copy = lines(agents[1], &original[..]);
    copy.extend(lines(agents[1], &own[..]));
    write(&path(agents[1]), &copy);
    write(&path(agents[2]), &lines(agents[2], &original[..3]));
    let mut items = agents
        .into_iter()
        .map(|agent| parse(&path(agent), now))
        .collect::<Vec<_>>();
    let paths = agents.map(path);
    let mut index = indexed(&paths.each_ref().map(PathBuf::as_path));
    fold(&mut items, &no_reports(), &mut index);
    for item in &items {
        assert_eq!(
            item.claude_file_birth_verdict(),
            Some(ClaudeFileBirthVerdict::Admitted)
        );
    }
    assert_eq!(affected(&items[0]), ["req_a2", "req_a4"]);
    assert_eq!(affected(&items[1]), ["req_a2", "req_a4", "req_b2"]);
    assert_eq!(affected(&items[2]), ["req_a2"]);
    for (at, together) in items.iter().enumerate() {
        let mut alone = vec![parse(&paths[at], now)];
        fold(&mut alone, &no_reports(), &mut index);
        assert_eq!(alone[0].cache_observations, together.cache_observations);
    }
    let _ = fs::remove_dir_all(dir);
}

/// [money] Cold, Tail and replayed uploads give the same rows. A Tail read
/// after any append boundary folds to the full read's rows, idle included.
/// A replay after a lost ACK sends the same patch, and the server's state
/// after applying it twice equals the state after once.
#[test]
fn cold_tail_and_ack_replay_give_the_same_cache_rows() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    let dir = temp_dir("claude-cache-gate-tail");
    fs::create_dir_all(&dir).expect("create project dir");
    let now = OffsetDateTime::now_utc();
    let collected_at = stamp(now, 0);
    let lines = [
        prompt(ROOT, &stamp(now, -40)),
        cached(ROOT, "req_1", &stamp(now, -39), 90_000),
        prompt(ROOT, &stamp(now, -34)),
        cached(ROOT, "req_2", &stamp(now, -33), 0),
        prompt(ROOT, &stamp(now, -30)),
        cached(ROOT, "req_3", &stamp(now, -29), 90_000),
    ];
    let path = dir.join(format!("{ROOT}.jsonl"));
    let fold_one = |item: SnapshotItem| {
        let mut items = vec![item];
        let mut index = indexed(&[&path]);
        fold(&mut items, &no_reports(), &mut index);
        items.remove(0)
    };
    for split in 2..lines.len() {
        let _ = fs::remove_file(&path);
        fs::write(&path, lines[..split].concat()).expect("write prefix");
        let (retained, _, _) = native_read(&path, None, 100, &collected_at);
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open for append");
        std::io::Write::write_all(&mut file, lines[split..].concat().as_bytes())
            .expect("append rest");
        drop(file);
        let (_, mode, tailed) = native_read(&path, retained, 101, &collected_at);
        assert_eq!(
            mode,
            crate::transcript_acquisition::ReadMode::Tail,
            "split {split}"
        );
        let (_, _, full) = native_read(&path, None, 102, &collected_at);
        let (tailed, full) = (fold_one(tailed), fold_one(full));
        assert_eq!(full.active_seconds, Some(11));
        assert_eq!(tailed.active_seconds, full.active_seconds, "split {split}");
        assert_eq!(
            tailed.cache_observations, full.cache_observations,
            "split {split}"
        );
        let cold = rows(&full);
        assert_eq!(affected(&full), ["req_2"], "split {split}");
        assert_eq!(cold[0].idle_seconds, Some(5), "split {split}");

        // Crash before the ACK: the replay sends the same patch.
        let mut sent = full.clone();
        prepare_cache_observations(&mut sent, None);
        let mut replay = full.clone();
        prepare_cache_observations(&mut replay, None);
        assert_eq!(sent.cache_observations, replay.cache_observations);
        // Crash after the server stored it, before the ACK was saved: the
        // same patch applied again leaves the server's state unchanged.
        let stored = sent.cache_observations_state.clone().expect("state");
        assert_eq!(
            cache_state_from_patch(Some(&stored), replay.cache_observations.as_ref().unwrap()),
            Some(stored.clone())
        );
        // Once the ACK is saved, the next pass changes nothing.
        let mut next = full.clone();
        prepare_cache_observations(&mut next, Some(&stored));
        assert_eq!(next.cache_observations_state, Some(stored));
    }
    let _ = fs::remove_dir_all(dir);
}

/// [behaviour] Idle time fills only a response that starts a turn: the
/// previous response ended its turn (no tool use) and a newer prompt
/// follows it. After a tool use, or with a prompt older than that end, it
/// stays empty. Two hours idle before a cold request adds
/// `long_task_inactivity`.
#[test]
fn claude_idle_time_fills_turn_starts_only() {
    let mut parser = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    let assistant = |request: &str, at: &str, read: u64, tool: bool| {
        let content = if tool {
            json!([{"type":"tool_use","id":format!("tool_{request}"),"name":"Read","input":{}}])
        } else {
            json!([{"type":"text","text":"done"}])
        };
        json!({"type":"assistant","sessionId":"session","requestId":request,"timestamp":at,
            "message":{"id":format!("msg_{request}"),"role":"assistant","model":"claude","content":content,
            "usage":{"input_tokens":100_000 - read,"cache_read_input_tokens":read,
            "cache_creation_input_tokens":0,"output_tokens":1}}})
    };
    let user = |at: &str| {
        json!({"type":"user","sessionId":"session","timestamp":at,
            "message":{"role":"user","content":"next"}})
    };
    for line in [
        user("2026-09-30T10:00:00Z"),
        assistant("req_1", "2026-09-30T10:00:01Z", 90_000, false),
        user("2026-09-30T12:00:01Z"),
        assistant("req_2", "2026-09-30T12:00:02Z", 0, true),
        user("2026-09-30T12:00:05Z"),
        assistant("req_3", "2026-09-30T12:00:06Z", 90_000, false),
        user("2026-09-30T12:00:03Z"),
        assistant("req_4", "2026-09-30T12:00:10Z", 90_000, false),
    ] {
        apply_claude_code_line(&line, &mut parser);
    }
    parser.finalize_claude_responses();
    let idle = parser
        .cache_requests
        .iter()
        .map(|request| (request.slot.request_ref.as_str(), request.idle_seconds))
        .collect::<Vec<_>>();
    assert_eq!(
        idle,
        [
            ("req_1", None),
            ("req_2", Some(7_200)),
            ("req_3", None),
            ("req_4", None)
        ]
    );
    let wire = cache_wire("session", parser.cache_requests.iter(), true);
    let row = wire
        .operations
        .iter()
        .find_map(|operation| match operation {
            cache_observations::Operation::Upsert { observation }
                if observation.affected_request_ref == "req_2" =>
            {
                Some(observation)
            }
            _ => None,
        })
        .expect("the cold request is a row");
    assert_eq!(row.idle_seconds, Some(7_200));
    assert!(row
        .supporting_conditions
        .contains(&"long_task_inactivity".to_string()));
}

/// [money] A request's effort now comes only from its transcript. A missing
/// effort next to a recorded one is a configuration change: an expected
/// rebuild, never an unexpected loss, so the rebuild money can only fall.
#[test]
fn missing_effort_never_adds_an_unexpected_loss() {
    let request = |id: &str, read: u64, effort: Option<&str>| OwnedRequest {
        slot: RequestSlot {
            request_ref: id.into(),
            occurred_at: "2026-09-30T10:00:00Z".into(),
            model: Some("m".into()),
            effort: effort.map(str::to_string),
            prompt_tokens: Some(100_000),
            cache_read_tokens: Some(read),
            ..Default::default()
        },
        ordering: "sequential".into(),
        compaction_before: false,
        configuration_changed: false,
        configuration_witness: None,
        idle_seconds: None,
    };
    let cold_row = |effort: Option<&str>| {
        let rows = cache_observations::detect(
            "s",
            &[request("A", 90_000, Some("high")), request("B", 0, effort)],
        );
        let row = &rows[&cache_observations::event_id("s", "B")];
        (row.observation_kind.clone(), row.explanation_code.clone())
    };
    assert_eq!(
        cold_row(Some("high")),
        ("unexpected_loss".to_string(), "unclear".to_string())
    );
    assert_eq!(
        cold_row(None),
        (
            "expected_rebuild".to_string(),
            "configuration_change".to_string()
        )
    );
}

/// A response with no tokens. Claude Code writes one as `<synthetic>` after a
/// stopped or failed turn; a provider response can also report none.
fn empty_response(model: &str, id: Option<&str>, timestamp: &str) -> String {
    let mut row = json!({"type":"assistant","version":"2.1.226","sessionId":ROOT,
        "timestamp":timestamp,
        "message":{"id":format!("msg_empty_{timestamp}"),"role":"assistant","model":model,
        "content":[{"type":"text","text":"stopped"}],
        "usage":{"input_tokens":0,"cache_read_input_tokens":0,
        "cache_creation_input_tokens":0,"output_tokens":0}}});
    if let Some(id) = id {
        row["requestId"] = json!(id);
    }
    format!("{row}\n")
}

/// [money] An empty response changes no cache row and no pause count, with or
/// without a request id, after a pause or next to a compaction: the next request keeps its real
/// previous request, pause, idle time and compaction.
#[test]
fn empty_responses_change_no_cache_row_or_pause_count() {
    use crate::snapshots::usage::cache_pause_counts::CachePauseCounts as PauseCounts;
    let now = OffsetDateTime::now_utc();
    let warm = cached(ROOT, "req_a1", &stamp(now, -30), 90_000);
    let compact = boundary(ROOT, &stamp(now, -20), 100_000, 10_000);
    let asked = prompt(ROOT, &stamp(now, -12));
    let cold = cached(ROOT, "req_a2", &stamp(now, -10), 0);
    let folded = |name: &str, lines: &[String]| {
        let dir = temp_dir(&format!("claude-cache-gate-empty-{name}"));
        let (path, parsed) = root_session(&dir, ROOT, lines);
        let mut items = vec![parsed];
        let mut index = indexed(&[&path]);
        fold(&mut items, &no_reports(), &mut index);
        let _ = fs::remove_dir_all(dir);
        let item = items.remove(0);
        let counts = item.cache_pause_counts.clone().expect("pause counts");
        (rows(&item), counts)
    };
    let paused = folded("paused", &[warm.clone(), asked.clone(), cold.clone()]);
    let compacted = folded(
        "compacted",
        &[warm.clone(), compact.clone(), asked.clone(), cold.clone()],
    );
    let only = |(rows, _): &(Vec<cache_observations::Observation>, _)| {
        assert_eq!(rows.len(), 1);
        rows[0].clone()
    };
    let row = only(&paused);
    assert_eq!(row.previous.expect("previous").request_ref, "req_a1");
    assert_eq!(row.explanation_code, "unclear");
    assert_eq!(
        (row.report_gap_seconds, row.idle_seconds),
        (Some(20), Some(18))
    );
    assert_eq!(only(&compacted).explanation_code, "compaction");

    for (index, (model, id)) in [
        ("<synthetic>", Some("req_empty")),
        ("<synthetic>", None),
        ("claude", Some("req_empty")),
    ]
    .into_iter()
    .enumerate()
    {
        let empty = |offset: i64| empty_response(model, id, &stamp(now, offset));
        // An empty response is nothing to count, also without an id: the
        // counts stay complete and the cells stay the same.
        let same = |name: &str, got: (Vec<_>, PauseCounts), want: &(Vec<_>, PauseCounts)| {
            assert_eq!(got.0, want.0, "{name}: {model} {id:?}");
            assert_eq!(got.1.cells, want.1.cells, "{name}: {model} {id:?}");
            assert_eq!(got.1.coverage, "complete", "{name}: {model} {id:?}");
        };
        let name = format!("{index}-pause");
        let got = folded(
            &name,
            &[warm.clone(), empty(-25), asked.clone(), cold.clone()],
        );
        same(&name, got, &paused);
        for (place, lines) in [
            (
                "before",
                [
                    warm.clone(),
                    empty(-21),
                    compact.clone(),
                    asked.clone(),
                    cold.clone(),
                ],
            ),
            (
                "after",
                [
                    warm.clone(),
                    compact.clone(),
                    empty(-19),
                    asked.clone(),
                    cold.clone(),
                ],
            ),
        ] {
            let name = format!("{index}-{place}");
            same(&name, folded(&name, &lines), &compacted);
        }
    }
}

/// [money] A response whose records conflict is no cache request either. A
/// compaction next to it stays recorded on the next request, on either side
/// and with an empty response between them.
#[test]
fn a_compaction_next_to_a_conflicting_response_stays_recorded() {
    let now = OffsetDateTime::now_utc();
    let warm = cached(ROOT, "req_a1", &stamp(now, -30), 90_000);
    let compact = |offset: i64| boundary(ROOT, &stamp(now, offset), 100_000, 10_000);
    // One response reported twice, its input falling: it cannot be resolved.
    let conflict = [
        assistant(ROOT, "req_x", &stamp(now, -19), 10),
        assistant(ROOT, "req_x", &stamp(now, -18), 9),
    ]
    .concat();
    let empty = empty_response("<synthetic>", Some("req_empty"), &stamp(now, -17));
    let cold = cached(ROOT, "req_a2", &stamp(now, -10), 0);
    for (name, lines) in [
        ("before", [compact(-20), conflict.clone(), empty.clone()]),
        ("between", [conflict.clone(), compact(-18), empty.clone()]),
        ("after", [conflict, empty, compact(-16)]),
    ] {
        let dir = temp_dir(&format!("claude-cache-gate-conflict-{name}"));
        let lines = [
            std::slice::from_ref(&warm),
            &lines[..],
            std::slice::from_ref(&cold),
        ]
        .concat();
        let (path, parsed) = root_session(&dir, ROOT, &lines);
        let mut items = vec![parsed];
        let mut index = indexed(&[&path]);
        fold(&mut items, &no_reports(), &mut index);
        let _ = fs::remove_dir_all(dir);
        let [row] = &rows(&items[0])[..] else {
            panic!("{name}: one row");
        };
        assert_eq!(row.affected_request_ref, "req_a2", "{name}");
        assert_eq!(row.explanation_code, "compaction", "{name}");
    }
}

/// [behaviour] An empty response after a tool use starts no idle time.
#[test]
fn an_empty_response_after_a_tool_use_adds_no_idle_time() {
    let now = OffsetDateTime::now_utc();
    let with_tool = cached(ROOT, "req_a1", &stamp(now, -30), 90_000);
    let mut with_tool: serde_json::Value = serde_json::from_str(&with_tool).expect("fixture");
    with_tool["message"]["role"] = json!("assistant");
    with_tool["message"]["content"] =
        json!([{"type":"tool_use","id":"tool_a1","name":"Read","input":{}}]);
    let mut parser = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    for line in [
        with_tool.to_string(),
        empty_response("<synthetic>", Some("req_empty"), &stamp(now, -25)),
        prompt(ROOT, &stamp(now, -12)),
        cached(ROOT, "req_a2", &stamp(now, -10), 0),
    ] {
        let line: serde_json::Value = serde_json::from_str(&line).expect("fixture");
        apply_claude_code_line(&line, &mut parser);
    }
    parser.finalize_claude_responses();
    let idle = parser
        .cache_requests
        .iter()
        .map(|request| (request.slot.request_ref.as_str(), request.idle_seconds))
        .collect::<Vec<_>>();
    assert_eq!(idle, [("req_a1", None), ("req_a2", None)]);
}

/// [money] The optional condition changes only the stored cache witness.
/// Once accepted, even an update without access to the transcript keeps it.
#[test]
fn claude_cache_reasons_follow_the_reply_through_completion() {
    let dir = crate::test_scratch::ScratchDir::new("cache-reasons");
    let root = dir.as_ref().canonicalize().unwrap();
    let path = root.join(format!("{ROOT}.jsonl"));
    // The real scan excludes requests predating the physical file's birth.
    let now = OffsetDateTime::now_utc() + time::Duration::minutes(1);
    let cold = cached(ROOT, "cold", &stamp(now, -20), 0);
    let with_reason = |kind: &str| {
        let mut line: Value = serde_json::from_str(&cold).unwrap();
        line["message"]["diagnostics"] = json!({
            "cache_miss_reason":{"type":kind, "cache_missed_input_tokens":87654321},
            "detail":"diagnostic-canary"
        });
        format!("{line}\n")
    };
    let roots = std::slice::from_ref(&root);
    let rescan = || {
        let mut index = ScanIndex::default();
        let mut scan = scan_source_roots_with_test_limit(
            SnapshotSource::ClaudeCode,
            roots,
            &mut index,
            &stamp(now, 0),
            BACKFILL_WINDOW_DAYS,
            4,
        )
        .unwrap();
        fold(&mut scan.snapshots, &no_reports(), &mut index);
        (scan, index)
    };
    let offer = |prior: Option<&Value>, access: bool, cap| {
        let (mut scan, index) = rescan();
        let accepted = prior
            .map(|p| (crate::snapshot_sync::cache_session_key(ROOT), p.clone()))
            .into_iter()
            .collect();
        scan.prepare_claude_cache_rows(
            &index,
            if access { roots } else { &[] },
            &accepted,
            |item| {
                prepare_cache_observations(item, prior);
                cap
            },
        );
        let mut item = scan.snapshots.remove(0);
        prepare_cache_observations(&mut item, prior);
        let wire = serde_json::to_string(&item).unwrap();
        for private in ["diagnostic-canary", "87654321", "unknown-canary"] {
            assert!(!wire.contains(private));
        }
        item
    };

    let warm = cached(ROOT, "warm", &stamp(now, -30), 90_000);
    let later = cached(ROOT, "later", &stamp(now, -10), 90_000);
    let write_pair = |first, second| {
        write(
            &path,
            &[warm.clone(), with_reason(first), with_reason(second)],
        )
    };
    write_pair("unknown-canary", "unavailable");
    let plain = offer(None, true, usize::MAX);
    assert_eq!(plain.request_count, 2);
    let mut expected = rows(&plain);
    assert_eq!(expected.len(), 1);
    assert!(expected[0].supporting_conditions.is_empty());
    for (first, second, code) in [
        ("unknown-canary", "system_changed", "claude_system_changed"),
        (
            "messages_changed",
            "previous_message_not_found",
            "claude_messages_changed",
        ),
        ("tools_changed", "messages_changed", "claude_tools_changed"),
    ] {
        write_pair(first, second);
        let sent = offer(None, true, usize::MAX);
        assert_eq!(
            snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &sent),
            snapshot_semantic_component_hashes(SnapshotSource::ClaudeCode, &plain)
        );
        expected[0].supporting_conditions = vec![code.into()];
        assert_eq!(rows(&sent), expected);
        assert_eq!(expected[0].status, "awaiting_next");
    }
    // The file now has a reason that the accepted row lacks. No lookup,
    // no change to the completed witness and no upload.
    let (mut scan, mut index) = rescan();
    let accepted = BTreeMap::from([(
        crate::snapshot_sync::cache_session_key(ROOT),
        plain.cache_observations_state.clone().unwrap(),
    )]);
    scan.prepare_claude_cache_rows(&index, roots, &accepted, |_| {
        panic!("accepted row requested a lookup")
    });
    let pending = &mut scan.pending_finalization[0];
    pending.previous_snapshot_fingerprint =
        Some(snapshot_file_entity_set_hex([&plain.snapshot_fingerprint]));
    pending.previous_upload_body_witness = Some(snapshot_file_upload_body_set_hex([
        snapshot_upload_body_witness(&plain),
    ]));
    finalize_scan_after_policy_with_body_witness(
        SnapshotSource::ClaudeCode,
        &mut scan,
        &mut index,
        snapshot_upload_body_witness,
    );
    assert!(scan.snapshots.is_empty());

    let waiting = offer(None, true, usize::MAX);
    let prior = waiting.cache_observations_state.as_ref();
    assert_eq!(
        rows(&offer(
            None,
            true,
            claude_request_identity::item_bytes(&plain)
        )),
        rows(&plain)
    );
    // The rest of the body can grow even if every observation is unchanged.
    let tight = offer(prior, true, claude_request_identity::item_bytes(&plain));
    assert_eq!(rows(&tight), rows(&plain));
    for original in [&plain, &waiting] {
        let unchanged = offer(original.cache_observations_state.as_ref(), true, usize::MAX);
        assert_eq!(rows(&unchanged), rows(original));
        assert_eq!(
            unchanged.cache_observations_state,
            original.cache_observations_state
        );
        assert_eq!(
            snapshot_upload_body_witness(&unchanged),
            snapshot_upload_body_witness(original)
        );
    }
    write(
        &path,
        &[
            warm,
            with_reason("tools_changed"),
            with_reason("messages_changed"),
            later,
        ],
    );
    let uncoded = offer(plain.cache_observations_state.as_ref(), true, usize::MAX);
    assert!(rows(&uncoded)[0].supporting_conditions.is_empty());
    let tight = offer(prior, true, claude_request_identity::item_bytes(&uncoded));
    assert_eq!(rows(&tight), rows(&uncoded));
    let complete = offer(prior, false, usize::MAX);
    let updated = rows(&complete);
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0].status, "complete");
    assert_eq!(updated[0].event_id, expected[0].event_id);
    assert_eq!(
        updated[0].supporting_conditions,
        expected[0].supporting_conditions
    );
    assert_eq!(
        complete.cache_observations_state,
        cache_state_from_patch(prior, complete.cache_observations.as_ref().unwrap())
    );
    assert_eq!(
        snapshot_upload_body_witness(&complete),
        snapshot_upload_body_witness(&offer(None, true, usize::MAX))
    );
}

/// [money] The same transcript with and without the reason step: the whole
/// body differs only by the added condition, for a plain rebuild and for one
/// after a compaction or a model change.
#[test]
fn claude_cache_reason_is_the_only_difference_in_the_body() {
    let now = OffsetDateTime::now_utc() + time::Duration::minutes(1);
    let plain = cached(ROOT, "cold", &stamp(now, -20), 0);
    let other_model = plain.replace("claude-haiku-4-5", "claude-sonnet-4-6");
    let compacted = boundary(ROOT, &stamp(now, -25), 100_000, 20_000);
    for (between, cold, kind, reason, explanation) in [
        (
            "",
            &plain,
            "tools_changed",
            "claude_tools_changed",
            "unclear",
        ),
        (
            "",
            &plain,
            "system_changed",
            "claude_system_changed",
            "unclear",
        ),
        (
            "",
            &plain,
            "messages_changed",
            "claude_messages_changed",
            "unclear",
        ),
        (
            compacted.as_str(),
            &plain,
            "messages_changed",
            "claude_messages_changed",
            "compaction",
        ),
        (
            "",
            &other_model,
            "system_changed",
            "claude_system_changed",
            "model_change",
        ),
    ] {
        let dir = crate::test_scratch::ScratchDir::new("cache-reason-body");
        let root = dir.as_ref().canonicalize().unwrap();
        let mut line: Value = serde_json::from_str(cold).unwrap();
        line["message"]["diagnostics"] = json!({"cache_miss_reason":{"type":kind}});
        write(
            &root.join(format!("{ROOT}.jsonl")),
            &[
                cached(ROOT, "warm", &stamp(now, -30), 90_000),
                between.to_string(),
                format!("{line}\n"),
                cached(ROOT, "later", &stamp(now, -10), 90_000),
            ],
        );
        let roots = std::slice::from_ref(&root);
        let body = |with_reason: bool| {
            let mut index = ScanIndex::default();
            let mut scan = scan_source_roots_with_test_limit(
                SnapshotSource::ClaudeCode,
                roots,
                &mut index,
                &stamp(now, 0),
                BACKFILL_WINDOW_DAYS,
                4,
            )
            .unwrap();
            fold(&mut scan.snapshots, &no_reports(), &mut index);
            if with_reason {
                scan.prepare_claude_cache_rows(&index, roots, &BTreeMap::new(), |item| {
                    prepare_cache_observations(item, None);
                    usize::MAX
                });
            }
            let mut item = scan.snapshots.remove(0);
            prepare_cache_observations(&mut item, None);
            assert_eq!(item.request_count, 3);
            (rows(&item), serde_json::to_string(&item).unwrap())
        };
        let ((before, without), (after, with)) = (body(false), body(true));
        assert_eq!((before.len(), after.len()), (1, 1));
        assert_eq!(before[0].explanation_code, explanation);
        let mut conditions = before[0].supporting_conditions.clone();
        assert!(!without.contains(reason));
        conditions.push(reason.into());
        assert_eq!(after[0].supporting_conditions, conditions);
        let added = if conditions.len() == 1 {
            format!("\"{reason}\"")
        } else {
            format!(",\"{reason}\"")
        };
        assert!(with.contains(&added));
        assert_eq!(with.replace(&added, ""), without, "{kind} {explanation}");
    }
}

/// [behaviour] The first wait counts. Parallel results supply their last time,
/// and a later prompt does not split an idle gap.
#[test]
fn active_seconds_follow_admitted_replies_and_tool_results() {
    let dir = temp_dir("claude-session-duration");
    let now = OffsetDateTime::now_utc();
    let at = |offset| stamp(now, offset);
    let start = prompt(ROOT, &at(-20));
    let reply = assistant(ROOT, "req_a", &at(-10), 10);
    let (path, mut item) = root_session(&dir, ROOT, &[start.clone(), reply.clone()]);
    assert_eq!(item.active_seconds, None);
    let mut index = indexed(&[&path]);
    fold(std::slice::from_mut(&mut item), &no_reports(), &mut index);
    assert_eq!(item.active_seconds, Some(10));
    let key = local_index_key(&path);
    index.files.get_mut(&key).unwrap().source_file_fingerprint = "file-birth-fp".into();
    assert!(index.mark_sealed_prefix(&key, "file-birth-fp"));
    fold(std::slice::from_mut(&mut item), &no_reports(), &mut index);
    assert_cleared(&item);

    let mut tools: Value = serde_json::from_str(&reply).unwrap();
    tools["message"]["role"] = json!("assistant");
    tools["message"]["content"] = json!([
        {"type":"tool_use","id":"a","name":"Read","input":{}},
        {"type":"tool_use","id":"b","name":"Read","input":{}}
    ]);
    let result = |id: &str, t| json!({"type":"user","sessionId":ROOT,"timestamp":at(t),
        "message":{"role":"user","content":[{"type":"tool_result","tool_use_id":id,"content":"ok"}]}}).to_string() + "\n";
    let lines = [
        start,
        tools.to_string() + "\n",
        result("a", 190),
        result("b", 390),
        assistant(ROOT, "req_b", &at(490), 12),
        prompt(ROOT, &at(790)),
        assistant(ROOT, "req_c", &at(990), 15),
    ];
    let (path, parsed) = root_session(&dir, ROOT, &lines);
    let mut items = [parsed];
    fold(&mut items, &no_reports(), &mut indexed(&[&path]));
    assert_eq!(items[0].active_seconds, Some(10 + 300 + 100 + 300));
    let _ = fs::remove_dir_all(dir);
}

/// [behaviour] A partial duration must not substitute for a full session.
#[test]
fn active_seconds_require_the_whole_timed_response_book() {
    let dir = temp_dir("claude-session-duration-coverage");
    let now = OffsetDateTime::now_utc();
    let start = prompt(ROOT, &stamp(now, -30));
    let reply = assistant(ROOT, "req_a", &stamp(now, -20), 10);
    for (case, extra) in [
        ("copy", assistant(ROOT, "req_b", &stamp(now, COPIED), 12)),
        ("untimed", assistant(ROOT, "req_b", "unknown", 12)),
        ("conflict", assistant(ROOT, "req_b", &stamp(now, -15), 10)
            + &assistant(ROOT, "req_b", &stamp(now, -10), 9)),
        ("incomplete", "{\n".into()),
    ] {
        let (path, parsed) = root_session(&dir, ROOT, &[start.clone(), reply.clone(), extra]);
        let mut items = [parsed];
        fold(&mut items, &no_reports(), &mut indexed(&[&path]));
        assert_eq!(items[0].active_seconds, None, "{case}");
        assert!(serde_json::to_value(&items[0]).unwrap().get("active_seconds").is_none());
    }
    let (path, parsed) = root_session(&dir, ROOT, std::slice::from_ref(&reply));
    let mut items = [parsed];
    fold(&mut items, &no_reports(), &mut indexed(&[&path]));
    assert_eq!(items[0].active_seconds, None, "missing first input");

    let mut acc = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    for line in [start, reply] {
        apply_claude_code_line(&serde_json::from_str(&line).unwrap(), &mut acc);
    }
    assert_eq!(acc.clone().finalize_claude_responses_e2(None), Some(10));
    let mut inherited = acc.clone();
    apply_claude_code_line(&json!({"type":"assistant","forkedFrom":{
        "sessionId":OTHER_ROOT,"messageUuid":"m-0"}}), &mut inherited);
    assert_eq!(inherited.finalize_claude_responses_e2(None), None);
    let mut suffix = acc.clone();
    suffix.claude_responses.get_mut(acc.claude_responses.slot_keys()[0]).unwrap().sequence = 1;
    assert_eq!(suffix.finalize_claude_responses_e2(None), None);
    acc.claude_responses.selectors = Default::default();
    assert_eq!(acc.finalize_claude_responses_e2(None), None);
    let _ = fs::remove_dir_all(dir);
}
