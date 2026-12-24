//! Compare the complete units the receiver sees on both paths.

use super::post::content;
use super::*;

fn check_recount(env: &Env, server: &mut Server) {
    let normalize = |units: &[Value]| units.iter().cloned().map(content).collect::<Vec<_>>();
    let served = |s: &Server| s.served.values().cloned().map(content).collect::<Vec<_>>();
    let plain = served(server);
    server.posts.clear();
    let line = server.step(env, SOURCE, None, &mut None).unwrap();
    assert!(line.contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
    assert_eq!(server.marked.len(), 1);
    let units = server.marked[0]["units"].as_array().unwrap();
    assert_eq!(normalize(units), plain);
    assert_eq!(normalize(&server.posts), plain);
    assert_eq!(served(server), plain);
}

#[test]
fn recount_matches_live_ownership_for_a_held_file_and_first_import_for_a_new_one() {
    let early = base_now() + time::Duration::days(8);
    let mut c = Case::import_with("recount-birth", SOURCE, 2, |lines| {
        for line in &mut lines[..3] {
            line["timestamp"] = json!(ts(early.date(), 1));
        }
    });
    let birth = checkpoint::born_secs(&fs::metadata(&c.path).unwrap()).unwrap();
    assert!(early.unix_timestamp() + 60 < birth);
    assert_eq!(c.checkpoint().created, birth);
    assert_eq!(c.server.served.len(), 1);
    c.reset_selection();
    c.edit_checkpoint(&c.key, |cp| cp.parse.counts.clear());
    check_recount(&c.env, &mut c.server);

    // The same bytes in a reader that first saw the file before the early reply.
    let mut live = Env {
        clock: Default::default(),
        root: c.env.root.with_file_name("empty"),
        state: harvest::state_dir(&c.env.root.with_file_name("live")),
        workspace: c.env.workspace.clone(),
    };
    let mut server = Server::new(c.server.day, true, 14);
    live.run(SOURCE, early, Some(&mut server));
    let file = install_path(&live.state, SOURCE.label());
    let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    install["gate"]["since_nanos"] = json!(1);
    checkpoint::write_json(&file, &install).unwrap();
    live.root = c.env.root.clone();
    record_opening_verdict(&live, SOURCE, &c.path, early, false);
    assert_eq!(live.run(SOURCE, early, Some(&mut server)).files_read, 1);
    let held = live.scope(SOURCE);
    assert_eq!(held.files[&c.key].created, early.unix_timestamp());
    assert_eq!(server.served.len(), 2);
    assert_eq!(server.served[&early.date().to_string()]["requests"], 1);
    fs::remove_file(journal(&live)).unwrap();
    check_recount(&live, &mut server);
    c.env.cleanup();
}

// The import's time limit is not an input of the recount. Two readers
// hold the same file: one imported it with a limit before its first line,
// the other with a limit inside it, as an early step of an import does.
#[test]
fn a_recount_reads_the_file_whole_whatever_limit_its_import_had() {
    let first = (OffsetDateTime::now_utc().unix_timestamp() / 86_400) as i32 + 1;
    let day = |n: i32| json!(midnight(first + n).date().to_string());
    let all = (0..5).map(day).collect::<Vec<_>>();
    let days = |units: &[Value]| units.iter().map(|u| u["day"].clone()).collect::<Vec<_>>();
    let numbers = |units: &[Value]| {
        units
            .iter()
            .map(|u| {
                (
                    u["day"].clone(),
                    u["requests"].clone(),
                    tokens(u),
                    u["rows"].clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    let case = |name, limit: i32| {
        let limit = (midnight(first + limit).unix_timestamp(), 0);
        let c = Case::import_limited(name, SOURCE, first, 5, None, limit, |_| {});
        // The import sent the days from its limit on and no other.
        let sent = c.server.served.values().cloned().collect::<Vec<_>>();
        (c, sent)
    };
    let (mut wide, sent) = case("recount-limit-wide", -1);
    assert_eq!(days(&sent), all);
    wide.reset_selection();
    let line = wide.step();
    assert!(line.contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
    let whole = numbers(&wide.server.posts);
    assert_eq!(days(&wide.server.posts), all);
    assert!(whole
        .iter()
        .all(|(_, _, tokens, _)| tokens.iter().sum::<u64>() > 0));
    wide.env.cleanup();

    // A first read and a repair after the narrow import: the same days as
    // after the wide one, none fewer, with the same numbers in each.
    for repair in [false, true] {
        let (mut narrow, sent) = case("recount-limit-narrow", 2);
        assert_eq!(days(&sent), all[2..]);
        if repair {
            narrow.behind();
            assert!(narrow.step().contains("repaired=1"));
        } else {
            narrow.reset_selection();
            let line = narrow.step();
            assert!(line.contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
        }
        assert_eq!(days(&narrow.server.posts), all, "repair={repair}");
        assert_eq!(numbers(&narrow.server.posts), whole, "repair={repair}");
        narrow.env.cleanup();
    }
}

fn tokens(unit: &Value) -> [u64; 5] {
    let mut totals = [0; 5];
    for row in unit["rows"].as_array().unwrap() {
        assert_eq!(row.as_array().unwrap().len(), 22);
        for (i, total) in totals.iter_mut().enumerate() {
            *total += row[17 + i].as_u64().unwrap();
        }
    }
    totals
}

// Each row's tokens by type under its names. A row can also hold sizes alone.
fn tokens_by_row(unit: &Value) -> BTreeMap<String, Vec<Value>> {
    let rows = unit["rows"].as_array().unwrap().iter();
    rows.map(|row| row.as_array().unwrap())
        .filter(|row| row[17..].iter().any(|n| *n != 0))
        .map(|row| (json!(row[..5]).to_string(), row[17..].to_vec()))
        .collect()
}

#[test]
fn a_recount_settles_a_three_day_old_reply_once_in_the_same_step() {
    let mut c = Case::fresh(1);
    let day = c.first + 1;
    let mut open = turn(&c.env.cwd(), day, 2);
    open[1]["message"]["stop_reason"] = Value::Null;
    append_records(&c.path, &open[..2]);
    // A recent touch leaves settlement to the sender on both paths.
    let touched = midnight(day + 2).unix_timestamp() as u64;
    File::open(&c.path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(touched))
        .unwrap();
    c.server.day = day + 2;
    c.normal();
    assert_eq!(c.checkpoint().parse.counts[0].pending_day(), Some(day));
    let date = midnight(day).date().to_string();
    assert!(!c.server.served.contains_key(&date));
    c.server.day += 1;
    assert_eq!(c.normal().windows["stored"], 1);
    assert_eq!(tokens(&c.server.served[&date]), [0, 0, 0, 102, 4]);

    c.server.posts.clear();
    let expected = content(c.server.served[&date].clone());
    assert!(c
        .step()
        .contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
    let marked = &c.server.marked[0]["units"][1];
    assert_eq!(marked["day"], date);
    assert_eq!(marked["rows"][0].as_array().unwrap().len(), 17);
    assert_eq!(c.checkpoint().parse.counts[0].pending_day(), None);
    assert_eq!(content(c.server.served[&date].clone()), expected);
    c.normal();
    let mut sent = c.server.posts.iter().filter(|unit| unit["day"] == date);
    assert_eq!(content(sent.next().unwrap().clone()), expected);
    assert!(sent.next().is_none());
    c.env.cleanup();
}

#[test]
fn a_recount_restores_an_eligible_tool_name_and_codex_start_part_name() {
    let first = (base_now().unix_timestamp() / 86_400) as i32 + 5;
    for source in [SOURCE, Source::Codex] {
        let mut c = Case::import_at("recount-names", source, first, 2, Some(1), |lines| {
            lines[1]["message"]["content"][0]["name"] = json!("garden");
        });
        c.reset_selection();
        let (table, column, name) = if source == SOURCE {
            ("rows", 1, "garden")
        } else {
            ("start_parts", 4, "blue")
        };
        let named = |unit: &Value| {
            unit[table]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row[column] == name)
        };
        let day = midnight(first).date().to_string();
        assert!(named(&c.server.served[&day]));
        c.edit_checkpoint(&c.key, |cp| {
            window_upload::tests::recount::omit_names(&mut cp.parse.counts[0], source == SOURCE);
        });
        let saved = json!(c.checkpoint().parse.counts[0]);
        let field = if source == SOURCE { "units" } else { "starts" };
        assert!(!saved[field].to_string().contains(name));
        assert_eq!(saved["withheld"], false);
        c.server.day += 3;
        assert!(c.step().contains("reads=1 posts=1"));
        assert!(named(&c.server.marked[0]["units"][0]));
        assert!(named(&c.server.served[&day]));
        assert!(json!(c.checkpoint().parse.counts[0])[field]
            .to_string()
            .contains(name));
        c.env.cleanup();
    }
}

#[test]
fn a_recount_restores_the_split_of_an_idle_day_from_an_earlier_rule() {
    let mut c = Case::fresh(1);
    let mut open = turn(&c.env.cwd(), c.first, 2);
    open[1]["message"]["stop_reason"] = Value::Null;
    append_records(&c.path, &open[..2]);
    c.normal();
    let day = c.first.to_string();
    c.edit_checkpoint(&c.key, |cp| {
        let mut record = json!(cp.parse.counts[0]);
        assert!(record["window"]["charge"].is_object());
        record["window"]["type_rules"] = json!(TYPE_RULES - 1);
        record["units"][&day][1]["type_rules"] = json!(TYPE_RULES - 1);
        cp.parse.counts[0] = serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
    });
    c.server.day += 3;
    let now = midnight(c.server.day).unix_timestamp();
    let revision = c.env.scope(SOURCE).generation + 1;
    c.edit_checkpoint(&c.key, |cp| {
        assert!(cp.compact_idle(revision, now));
        assert_eq!(cp.parse.counts[0].pending_day(), None);
    });
    let date = midnight(c.first).date().to_string();
    c.normal();
    let old = &c.server.served[&date];
    assert_eq!(old["requests"], 2);
    assert_eq!(old["rows"][0].as_array().unwrap().len(), 17);
    assert!(c.step().contains("reads=1 posts=1"));
    let expected = [0, 0, 0, 203, 8];
    assert_eq!(tokens(&c.server.marked[0]["units"][0]), expected);
    assert_eq!(tokens(&c.server.served[&date]), expected);
    c.env.cleanup();
}

#[test]
fn sending_a_recount_cannot_settle_an_unread_tail_or_an_unvisited_sibling() {
    let mut c = Case::fresh(1);
    let mut open = turn(&c.env.cwd(), c.first, 2);
    open[1]["message"]["stop_reason"] = Value::Null;
    append_records(&c.path, &open[..2]);
    c.normal();
    assert_eq!(c.checkpoint().parse.counts[0].pending_day(), Some(c.first));
    let other = c.sibling();
    // Both pins cover the same prefix. Only the second is selected.
    c.server.seconds = 300;
    assert!(c.step().contains("todo=2 "));
    c.change(|j, k| {
        j["files"].as_object_mut().unwrap().remove(k);
    });
    c.server.seconds = 600;
    c.server.day += 3;
    append_records(&c.path, &open[2..]);
    assert!(c.step().contains("reads=1 posts=1"));
    let scope = c.env.scope(SOURCE);
    for key in [&c.key, &other] {
        let cp = &scope.files[key];
        assert!(cp.offset < fs::metadata(&c.path).unwrap().len());
        assert_eq!(cp.parse.counts[0].pending_day(), Some(c.first));
    }
    c.env.cleanup();
}

#[test]
fn a_recounted_day_counts_the_first_reply_after_a_compaction_apart() {
    let first = (OffsetDateTime::now_utc().unix_timestamp() / 86_400) as i32 + 1;
    let mut c = Case::import_at("recount-cache-type", SOURCE, first, 1, None, |lines| {
        let mut after = turn(lines[0]["cwd"].as_str().unwrap(), first, 5);
        after[1]["message"]["diagnostics"] = json!({"cache_miss_reason":{
            "type":"messages_changed", "cache_missed_input_tokens":7
        }});
        lines.push(
            json!({"type":"system","subtype":"compact_boundary","uuid":"boundary",
            "timestamp":ts(midnight(first).date(), 4)}),
        );
        lines.extend(after);
    });
    c.reset_selection();
    c.server.skills_cache = true;
    c.edit_checkpoint(&c.key, |cp| {
        window_upload::tests::recount::reported_type(&mut cp.parse.counts[0]);
    });
    c.server.day += 3;
    assert!(c.step().contains("reads=1 posts=1"));
    let expected = json!([["after_compaction", 1, 7, 0]]);
    let day = midnight(first).date().to_string();
    assert_eq!(c.server.marked[0]["units"][0]["cache_changes"], expected);
    assert_eq!(c.server.served[&day]["cache_changes"], expected);
    c.env.cleanup();
}

#[test]
fn a_recounted_claude_day_gains_its_start_parts_and_keeps_its_tokens_by_type() {
    let first = (OffsetDateTime::now_utc().unix_timestamp() / 86_400) as i32 + 1;
    let day = midnight(first).date().to_string();
    let mut c = Case::import_at("recount-claude-start", SOURCE, first, 1, None, |lines| {
        let cwd = lines[0]["cwd"].clone();
        let logged = window_upload::tests::recount::claude_sequence();
        *lines = logged
            .iter()
            .map(|line| {
                let line = line.replace("1970-01-11T23:59", &format!("{day}T00:00"));
                let mut line: Value = serde_json::from_str(&line).unwrap();
                if line["type"] != "api-request-blob" {
                    line["cwd"] = cwd.clone();
                    line["sessionId"] = json!("s1");
                }
                line
            })
            .collect();
        lines.extend(turn(cwd.as_str().unwrap(), first, 20));
    });
    let whole = content(c.server.served[&day].clone());
    c.reset_selection();
    let mut saved = [0; 5];
    let mut index = Value::Null;
    c.edit_checkpoint(&c.key, |cp| {
        index = json!(cp.parse.counts[0].starts)["claude"].clone();
        saved = window_upload::tests::recount::forget_starts(&mut cp.parse.counts[0]);
    });
    assert!(saved[3] > 0);
    assert!(index.is_object());
    c.server.day += 3;
    assert!(c.step().contains("reads=1 posts=1"));
    for unit in [&c.server.marked[0]["units"][0], &c.server.served[&day]] {
        let parts = unit["start_parts"].as_array().unwrap();
        for origin in ["session_start", "after_compaction"] {
            assert!(parts.iter().any(|part| part[1] == origin), "{origin}");
        }
        assert_eq!(tokens(unit), saved);
        assert_eq!(tokens_by_row(unit), tokens_by_row(&whole));
        // The quiet file has settled since: its last call now has its size.
        let mut unit = content(unit.clone());
        unit["rows"] = whole["rows"].clone();
        assert_eq!(unit, whole);
    }
    let starts = json!(c.checkpoint().parse.counts[0].starts);
    assert_eq!(starts["claude"], index);
    c.env.cleanup();
}

// The stage rows a recount step writes, and its log line if it wrote one.
fn stage_rows(c: &mut Case) -> (Option<String>, Vec<Value>) {
    let (line, rows) = crate::local_resource_diagnostics::capture(|| {
        c.server.step(&c.env, SOURCE, None, &mut None)
    });
    let own = |row: &Value| row["stage"] == "context_composition_recount";
    (line, rows.into_iter().filter(own).collect())
}

#[test]
fn only_a_step_that_reads_a_file_writes_a_stage_row() {
    let mut c = Case::import_with("recount-stage-row", SOURCE, 2, |_| {});
    c.reset_selection();

    // The receiver does not ask for a recount.
    let asked = std::mem::take(&mut c.server.days);
    let (line, rows) = stage_rows(&mut c);
    assert!(line.is_none() && rows.is_empty());
    c.server.days = asked;

    // One file is chosen and read: one row, shaped like the read stage's.
    let (line, rows) = stage_rows(&mut c);
    assert!(line.unwrap().contains("reads=1 "));
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["source"], "claude_code");
    assert!(rows[0]["observation"]["wall_elapsed_us"].is_u64());

    // Nothing is left to read.
    let (line, rows) = stage_rows(&mut c);
    assert!(line.unwrap().contains("todo=0 "));
    assert!(rows.is_empty());
}

#[test]
fn a_step_that_waits_for_labels_writes_no_stage_row() {
    let mut c = Case::import_with("recount-stage-row-labels", SOURCE, 2, |_| {});
    c.reset_selection();
    c.server.labels_off = true;
    let (line, rows) = stage_rows(&mut c);
    assert!(line.unwrap().contains(r#""labels_off": 1"#));
    assert!(rows.is_empty());
}

#[test]
fn a_step_whose_chosen_file_waits_writes_no_stage_row() {
    let mut c = Case::fresh(1);
    // Too little time is left to start the file: it is chosen and not read.
    c.server.seconds = 300;
    let (line, rows) = stage_rows(&mut c);
    assert!(line.unwrap().contains("todo=1 "));
    assert!(rows.is_empty());
    c.server.seconds = 600;
    let mut index = read_index(&c.env.state, SOURCE);
    index.files.get_mut(&c.key).unwrap().waiting = true;
    checkpoint::write_json(&harvest::index_path(&c.env.state, SOURCE), &index).unwrap();
    let (line, rows) = stage_rows(&mut c);
    let line = line.unwrap();
    assert!(line.contains("todo=1 done=0 ") && line.contains("reads=0 posts=0"));
    assert!(line.contains(r#""held_full_read": 1"#));
    assert!(rows.is_empty());
    c.env.cleanup();
}
