//! The same Codex windows on either side of a file checkpoint.
use super::*;

fn native(turn: &str, id: &str, usage: [u64; 4], totals: [u64; 4]) -> Value {
    let tokens = |[input, read, written, output]: [u64; 4]| {
        json!({"input_tokens":input,"cached_input_tokens":read,"cache_write_input_tokens":written,
            "output_tokens":output,"reasoning_output_tokens":0,"total_tokens":input + output})
    };
    json!({"thread_id":"session","turn_id":turn,"response_id":id,
        "usage":tokens(usage),"thread_token_usage":tokens(totals)})
}

pub(in crate::context_composition::v2) fn sequence() -> Vec<String> {
    let message = |role: &str, label: &str, text: &str| {
        json!({
            "type":"message","role":role,"content":[{"type":"input_text","text":text}],
            "internal_chat_message_metadata_passthrough":{"content_item_kinds":[label]}
        })
    };
    let tools = json!({"type":"additional_tools","tools":[{"type":"namespace","name":"kit",
        "tools":[{"type":"function","name":"run","description":"Use."}]}]});
    let base = message("developer", "model.base_instructions", "Base");
    let listed = message(
        "developer",
        "tools.deferred_namespaces",
        "Deferred\n- mcp__blue: A\n- mcp__green: B\n",
    );
    let prompt = message("user", "user.text", "Ask");
    let receipt = native("1", "match", [90, 20, 15, 33], [90, 20, 15, 33]);
    let boundary = json!({"compaction_response_id":"match","latest_token_usage_record":receipt,
        "replacement_history":[tools,base,listed,prompt,{"type":"context_compaction"}]});
    let line = |second, kind: &str, payload: &Value| {
        format!(
            r#"{{"timestamp":"1970-01-11T23:59:{second:02}Z","ordinal":{second},"type":"{kind}","payload":{payload}}}"#
        )
    };
    let started = |turn| json!({"type":"task_started","turn_id":turn});
    let last = native("2", "last", [7, 7, 0, 10], [220, 27, 15, 43]);
    vec![
        line(0, "session_meta", &json!({"base_instructions":"Base"})),
        line(1, "event_msg", &started("1")),
        line(2, "turn_context", &json!({"model":"model"})),
        line(3, "response_item", &tools),
        line(4, "response_item", &base),
        line(5, "response_item", &listed),
        line(6, "response_item", &prompt),
        line(7, "response_item", &json!({"type":"reasoning"})),
        // This unknown item would invalidate a start if the skipped reasoning
        // line did not close the input.
        line(8, "response_item", &json!({"type":"unknown"})),
        line(9, "token_usage_record", &receipt),
        line(10, "compacted", &boundary),
        // The turn and its first request must both be owned at the copy boundary.
        line(11, "event_msg", &started("2")),
        line(
            11,
            "token_usage_record",
            &native("2", "second", [123, 0, 0, 0], [213, 20, 15, 33]),
        ),
        format!(
            r#"{{"payload":{last},"timestamp":"1970-01-12T00:00:01Z","ordinal":12,"type":"token_usage_record"}}"#
        ),
    ]
}

fn project(record: &Record, sums: &DaySums, labels: bool) -> (DaySums, Vec<Value>) {
    let (projected, _) = Receipt::default().project(sums);
    let (items, parts) = record.starts.divide_openings(projected, labels);
    (items, parts.into_iter().map(|r| json!(r)).collect())
}

/// The part rows of each start kind and group add up to the item row that
/// takes the opening's place, type by type.
fn assert_groups_add_up(items: &DaySums, parts: &[Value]) {
    for p in parts {
        let prefix = match p[1].as_str().unwrap() {
            "session_start" => "start",
            _ => "restart",
        };
        let name = format!("{prefix}_{}", p[2].as_str().unwrap());
        let rows = items.types.iter().flat_map(|(_, rows)| rows);
        for i in 0..5 {
            let row: u64 = (rows.clone())
                .filter(|(key, ..)| *key.0 == *name)
                .map(|(_, _, types)| types[i])
                .sum();
            let sum: u64 = (parts.iter())
                .filter(|r| r[1] == p[1] && r[2] == p[2])
                .map(|r| r[7 + i].as_u64().unwrap())
                .sum();
            assert_eq!(sum, row, "{name} {i}");
        }
    }
}

/// [format] A cut inside either start or before the compaction preserves both
/// starts, the original read weights and the shorter next-day cache charge.
#[test]
fn starts_resume_across_pages_and_midnight() {
    let lines = sequence();
    let read = |split| page_record(Source::Codex, &lines, split, |_, _, _| {});
    let record = read(0);
    let first = &record.units[&10].1;
    let (items, parts) = project(&record, first, false);
    assert!(row(&items, "by_you").2[1] > 0);
    assert!(items
        .windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .all(|(k, ..)| &*k.0 != "opening"));
    for i in 0..11 {
        assert_eq!(cell_sum(&items, i), cell_sum(first, i));
    }
    assert_eq!(
        project(&record, first, true)
            .1
            .iter()
            .filter(|p| p[3] == "server_listed" && p[4].is_string())
            .count(),
        4
    );
    assert_groups_add_up(&items, &parts);
    for (origin, second) in [("session_start", 86349), ("after_compaction", 86351)] {
        let listed: Vec<_> = parts
            .iter()
            .filter(|p| p[1] == origin && p[3] == "server_listed")
            .collect();
        assert_eq!(listed.len(), 1);
        assert!(listed[0][4].is_null());
        for p in parts.iter().filter(|p| p[1] == origin) {
            assert_eq!(p.as_array().unwrap().len(), 13);
            assert_eq!(p[0], "model");
            assert_eq!(p[5], 1);
            assert_eq!(p[12], second);
        }
    }
    let (later, carried) = project(&record, &record.units[&11].1, false);
    assert_eq!(cell_sum(&later, 3), 123);
    assert!(carried
        .iter()
        .all(|p| p[5] == 0 && p[6].is_null() && p[12].is_null()));
    assert_eq!(
        carried.iter().map(|p| p[7].as_u64().unwrap()).sum::<u64>(),
        7
    );
    let cleared = page_record(Source::Codex, &lines, 13, |index, state, resumed| {
        if resumed {
            let mut ack = UploadAck::default();
            ack.windows.insert(
                format!("a/{}/10", state.counts[0].generation),
                Receipt {
                    revision: 1,
                    answered: true,
                    ..Default::default()
                },
            );
            index.gate.clear(&mut state.counts, &ack, true);
        }
    });
    assert!(!cleared.units.contains_key(&10));
    assert_eq!(
        project(&cleared, &cleared.units[&11].1, false),
        (later, carried)
    );
    for split in [6, 10, 11] {
        let resumed = read(split);
        for day in [10, 11] {
            assert_eq!(
                project(&resumed, &resumed.units[&day].1, false),
                project(&record, &record.units[&day].1, false)
            );
        }
    }
}

/// [behaviour] A consent change masks pending and fitted places before the
/// next save. The day floor moves starts and the item rows together.
#[test]
fn revoked_labels_and_floor_apply_to_both_tables() {
    let lines = sequence();
    for split in [6, 11] {
        let record = page_record(Source::Codex, &lines, split, |index, state, resumed| {
            state.counts[0].floor = 11;
            if resumed {
                index.gate.current.labels_on_since = None;
            }
        });
        assert_eq!(record.units.len(), 1);
        let (items, parts) = project(&record, &record.units[&11].1, true);
        assert_eq!(items.head[2], 2);
        assert_eq!(
            parts
                .iter()
                .filter(|p| p[3] == "system" && p[5] == 1)
                .count(),
            2
        );
        assert!(parts.iter().all(|p| p[4].is_null()));
    }
}

/// [behaviour] Copied compaction evidence creates no replacement. A broken
/// tally leaves only the affected window undivided.
#[test]
fn copied_history_and_inconsistent_charges_keep_openings() {
    let lines = sequence();
    let copied = page_record(Source::Codex, &lines, 0, |_, state, _| {
        state.copied = CopiedMode::BeforeOrdinal(11);
    });
    let sums = &copied.units[&10].1;
    assert_eq!(sums.starts[0].2, [123, 0, 0, 0]);
    assert_eq!(project(&copied, sums, true), (sums.clone(), vec![]));
    assert_eq!(row(sums, "opening").2[1], 123);

    let mut broken = lines[..10].to_vec();
    broken.insert(7, "{".into());
    let interrupted = page_record(Source::Codex, &broken, 8, |_, _, _| {});
    let sums = &interrupted.units[&10].1;
    assert_eq!(project(&interrupted, sums, true), (sums.clone(), vec![]));

    let record = page_record(Source::Codex, &lines, 0, |_, _, _| {});
    let mut sums = record.units[&10].1.clone();
    sums.starts[0].2[1] -= 1;
    let (items, parts) = project(&record, &sums, true);
    assert_eq!(row(&items, "opening"), row(&sums, "opening"));
    assert!(row(&items, "restart_summary").2[1] > 0);
    assert!(parts.iter().all(|p| p[1] == "after_compaction"));
}

/// [behaviour] Two replacements on one day share a row. Both contribute
/// charges and starts, only the later one supplies the size.
#[test]
fn latest_restart_sizes_win() {
    let mut lines = sequence();
    let mut boundary: Value = serde_json::from_str(&lines[10]).unwrap();
    let receipt = native("2", "second", [123, 0, 0, 40], [213, 20, 15, 73]);
    boundary["payload"]["latest_token_usage_record"] = receipt.clone();
    boundary["payload"]["compaction_response_id"] = json!("second");
    boundary["timestamp"] = json!("1970-01-11T23:59:12Z");
    lines.truncate(12);
    lines.push(
        json!({"timestamp":"1970-01-11T23:59:11Z","type":"token_usage_record","payload":receipt})
            .to_string(),
    );
    lines.push(boundary.to_string());
    let last = native("2", "last", [130, 0, 0, 0], [343, 20, 15, 73]);
    lines.push(
        json!({"timestamp":"1970-01-11T23:59:13Z","type":"token_usage_record","payload":last})
            .to_string(),
    );
    let record = page_record(Source::Codex, &lines, 0, |_, _, _| {});
    let (items, parts) = project(&record, &record.units[&10].1, true);
    let summary: Vec<_> = parts.iter().filter(|p| p[3] == "summary").collect();
    assert_eq!(summary.len(), 1);
    let p = summary[0];
    assert_eq!(p[5], 2);
    assert_eq!(p[12], 86353);
    let sizes: Vec<_> = items
        .windows
        .iter()
        .flat_map(|(_, rows)| rows)
        .filter(|(k, ..)| &*k.0 == "restart_summary")
        .map(|(_, _, cells)| cells[1])
        .collect();
    assert_eq!(sizes.len(), 2);
    assert_eq!(p[6], sizes[1]);
    assert_eq!(p[10], sizes.iter().sum::<u64>());
}

/// [behaviour] A list of parts too long for the first piece is left out with
/// its split, and the day's counts still go.
#[test]
fn parts_too_long_for_a_piece_leave_the_opening() {
    let record = page_record(Source::Codex, &sequence(), 0, |_, _, _| {});
    let sums = &record.units[&10].1;
    let first = |record: &Record| {
        let receipt = Receipt {
            by_column: true,
            ..Default::default()
        };
        let (_, mut pieces) = receipt.pieces(record, sums, "key", &info()).unwrap();
        json!(pieces.next().unwrap())
    };
    let openings = |piece: &Value| {
        let kinds = piece["rows"][1].as_array().unwrap();
        kinds.iter().filter(|kind| *kind == "opening").count()
    };
    let divided = first(&record);
    assert!(divided["start_parts"][0].as_u64().unwrap() > 0);
    assert_eq!(openings(&divided), 0);
    let mut long = record.clone();
    long.starts.lengthen_names(PIECE_BYTES);
    let whole = first(&long);
    assert!(whole.get("start_parts").is_none());
    assert_eq!(openings(&whole), 2);
    assert_eq!(whole["requests"], divided["requests"]);
}

/// [behaviour] A list of parts that leaves no room for a row on the first
/// piece is left out as well: the receiver takes it only beside rows.
#[test]
fn parts_never_stand_on_a_piece_without_rows() {
    let record = page_record(Source::Codex, &sequence(), 0, |_, _, _| {});
    let sums = &record.units[&10].1;
    let first = |bytes: usize| {
        let mut long = record.clone();
        long.starts.lengthen_names(bytes);
        let receipt = Receipt {
            by_column: true,
            ..Default::default()
        };
        let (_, mut pieces) = receipt.pieces(&long, sums, "key", &info()).unwrap();
        json!(pieces.next().unwrap())
    };
    // Find the longest names that still leave the list on the first piece.
    let (mut fits, mut over) = (1, PIECE_BYTES);
    assert!(first(fits).get("start_parts").is_some());
    assert!(first(over).get("start_parts").is_none());
    while over - fits > 1 {
        let middle = fits + (over - fits) / 2;
        if first(middle).get("start_parts").is_some() {
            fits = middle;
        } else {
            over = middle;
        }
    }
    let piece = first(fits);
    assert!(piece["start_parts"][0].as_u64().unwrap() > 0);
    assert!(piece["rows"][0].as_u64().unwrap() > 0);
    // Without the list the day still goes, whole.
    let whole = first(over);
    assert!(whole["rows"][0].as_u64().unwrap() > 0);
    assert_eq!(whole["requests"], piece["requests"]);
}

/// [compatibility] Starts a later build saved in words this one does not know
/// are left whole, and the counts beside them stay.
#[test]
fn unknown_starts_leave_the_counts() {
    let record = page_record(Source::Codex, &sequence(), 0, |_, _, _| {});
    let known = json!(record);
    let text = known.to_string();
    assert!(text.contains("\"server_listed\""));
    let text = text.replace("\"server_listed\"", "\"a_later_kind\"");
    let read: Record = serde_json::from_str(&text).unwrap();
    assert!(read.starts.is_empty());
    let read = json!(read);
    assert_eq!(read["units"], known["units"]);
    assert_eq!(read["window"], known["window"]);
    let same: Record = serde_json::from_str(&known.to_string()).unwrap();
    assert_eq!(json!(same), known);
}
