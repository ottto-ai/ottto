//! The file table is independent of item layouts, checkpoint age and retries.
use super::super::super::file::checked_file_path;
use super::*;
use crate::context_counter::files::{tests::previous, Costs, Name, Parent, Place, ResultFiles};
use crate::context_counter::{Charge, Usage};
use columns::tests::decode;
use serial_test::serial;

fn named(path: &str) -> Name {
    Name(None, Some(path.into()), Some("rs".into()))
}

fn parent() -> Parent {
    Some((
        Some("model".into()),
        "file_tool".into(),
        Some("Read".into()),
        None,
    ))
}

fn send(record: &Record, sums: &DaySums, wide: bool, reads: bool, hidden: bool) -> Value {
    let receipt = Receipt {
        revision: 7,
        by_column: true,
        instruction_paths: true,
        file_costs: wide,
        file_reads: reads,
        withheld: hidden,
        ..Default::default()
    };
    sent(receipt, record, sums)
}

fn sent(mut receipt: Receipt, record: &Record, sums: &DaySums) -> Value {
    let mut scope = info();
    scope.identity.repository_hash = Some("a".repeat(64));
    receipt.freeze(record, sums, KEY, &scope).unwrap();
    let mut units = receipt.frozen.iter().map(|r| json!(r)).collect::<Vec<_>>();
    let names = columns::name_positions(&mut units);
    decode(&json!({"names":names,"units":units}))["units"].take()
}

fn request_with_input(w: &mut Window, n: u64) {
    w.reply_starts(Some(DAY * 10), Some("model"));
    w.measured_with_charge(
        Usage {
            input: Some(n),
            output: Some(0),
            thinking: None,
        },
        Some(Charge {
            types: [0, 0, 0, n],
            done: true,
            ..Default::default()
        }),
    );
}

fn read(w: &mut Window, path: &str) {
    let key = Key(
        "file_tool".into(),
        Some("Read".into()),
        None,
        Some("rs".into()),
    );
    let result = ResultFiles {
        weight: 400,
        overhead: 0,
        files: vec![(named(path), 400, 1)],
    };
    w.tool_result_weighted(
        None,
        [(key, 400, 400, 400, Some(result)).into()],
        crate::context_counter::CallStatus::Unknown,
        None,
        false,
        0,
    );
}

#[test]
fn first_send_includes_open_prompt_and_old_reader_sends_no_list() {
    let (index, mut state) = enabled();
    let record = &mut state.counts[0];
    let w = record.window.as_mut().unwrap();
    request_with_input(w, 1);
    read(w, "a.rs");
    request_with_input(w, 101);
    read(w, "waiting.rs");
    finish(std::slice::from_mut(record), 7, false);
    let sums = &record.units[&10].1;
    let sent = send(record, sums, true, true, false);
    let rows = sent[0]["file_reads"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0],
        json!([
            "file",
            null,
            null,
            null,
            "a.rs",
            "rs",
            "model",
            "file_tool",
            "Read",
            null,
            1,
            400,
            0,
            0,
            0,
            100
        ])
    );
    assert_eq!(rows[1][1], "smaller");
    assert_eq!(rows[1][15], 0);
    let old = send(record, sums, false, true, false);
    assert_eq!(
        old[0]["file_reads"],
        json!([["a.rs", "rs", 1, 400], ["waiting.rs", "rs", 1, 400]])
    );
    assert_eq!(old[0]["rows"], sent[0]["rows"]);
    assert_eq!(old[0]["start_parts"], sent[0]["start_parts"]);
    assert!(send(record, sums, false, false, false)[0]
        .get("file_reads")
        .is_none());
    let (prior, mut resumed) = previous(sums, record.window.as_ref().unwrap());
    let older = send(record, &prior, false, true, false);
    assert!(older[0].get("file_reads").is_none());
    assert_eq!(older[0]["rows"], sent[0]["rows"]);
    request_with_input(&mut resumed, 201);
    resumed.idle();
    let mut merged = prior;
    for day in resumed.drain() {
        merged.merge(&day);
    }
    assert!(merged.file_costs.is_none());

    let mut off = index.gate.clone();
    off.current.labels_on_since = None;
    assert!(record.apply_labels(&off));
    let saved = json!(record).to_string();
    assert!(
        !saved.contains("a.rs") && !saved.contains("waiting.rs") && !saved.contains("\"marks\"")
    );
    record.apply_labels(&index.gate);
    assert!(record.withheld);
    assert_eq!(
        send(record, &record.units[&10].1, true, true, true)[0]["file_reads"],
        json!([[null, "rs", 2, 800]])
    );
}

#[test]
fn a_previous_list_is_taken_once_without_payment() {
    let mut saved = json!(rows(1, 1));
    saved.as_object_mut().unwrap().remove("file_costs");
    saved["files"] = json!([["old.rs", "rs", 1, 350]]);
    let mut sums: DaySums = serde_json::from_value(saved).unwrap();
    sums.merge(&DaySums::default());
    sums.merge(&DaySums::default());
    assert!(sums.files.is_none());
    let costs = sums.file_costs.as_ref().unwrap();
    assert_eq!(costs.entries[&named("old.rs")][0].1, [1, 350, 0, 0, 0, 0]);
    let (_, state) = counted();
    let old = send(&state.counts[0], &sums, false, true, false);
    assert_eq!(old[0]["file_reads"], json!([["old.rs", "rs", 1, 350]]));
}

#[test]
fn a_day_by_type_stays_so_when_it_is_merged_and_sent() {
    let mut day = rows(1, 1);
    let costs = day.file_costs.as_mut().unwrap();
    costs.add(named("a.rs"), parent(), [1, 350, 0, 0, 0, 1]);
    day.mask_files();
    let mut merged = DaySums::default();
    merged.merge(&day);
    for sums in [&day, &merged] {
        assert!(sums.file_costs.as_ref().unwrap().by_type);
    }
    let (_, state) = counted();
    let sent = send(&state.counts[0], &day, true, true, false);
    assert_eq!(sent[0]["file_reads"], json!([[null, "rs", 1, 350]]));
}

#[test]
fn an_empty_table_still_takes_names_after_labels_were_off() {
    let mut day = rows(1, 1);
    day.mask_files();
    let costs = day.file_costs.as_mut().unwrap();
    costs.add(named("a.rs"), parent(), [1, 350, 0, 0, 0, 1]);
    assert_eq!(costs.entries[&named("a.rs")][0].0, parent());
}

#[test]
fn both_forms_hold_every_read_and_its_size_by_type() {
    let md = |place, path: Option<&str>| Name(place, path.map(Into::into), Some("md".into()));
    let mut day = rows(1, 1);
    let costs = day.file_costs.as_mut().unwrap();
    for (name, size, paid) in [
        (named("told.rs"), 400, 9),
        (named("smaller.rs"), 500, 1),
        (Name(Some(Place::Agent), None, Some("rs".into())), 600, 1),
        (named("refused:name.rs"), 700, 0),
        (md(None, Some("refused:too.md")), 800, 5),
        (md(None, None), 900, 5),
        (Name(None, None, None), 1000, 0),
    ] {
        costs.add(name, parent(), [1, size, 0, 0, 0, paid]);
    }
    let costs = costs.clone();
    let (_, state) = counted();
    let sent =
        |wide, hidden| send(&state.counts[0], &day, wide, true, hidden)[0]["file_reads"].take();
    let by_type = |table: &Value, [kind, reads, size]: [usize; 3]| {
        let mut sums = std::collections::BTreeMap::<String, [u64; 2]>::new();
        for row in table.as_array().unwrap() {
            let sum = sums.entry(row[kind].to_string()).or_default();
            sum[0] += row[reads].as_u64().unwrap();
            sum[1] += row[size].as_u64().unwrap();
        }
        sums
    };
    let wide = sent(true, false);
    // The present list, and the same day sent again without names.
    for list in [sent(false, false), sent(true, true)] {
        assert_eq!(by_type(&wide, [5, 10, 11]), by_type(&list, [1, 2, 3]));
    }
    let unknown = |kind: Value, reads: u64, size: u64| {
        let empty = Value::Null;
        json!([
            "file", "unknown", empty, empty, empty, kind, empty, empty, empty, empty, reads, size,
            0, 0, 0, 0
        ])
    };
    let rows = wide.as_array().unwrap();
    for row in [
        unknown(json!("rs"), 1, 700),
        unknown(json!("md"), 2, 1700),
        unknown(Value::Null, 1, 1000),
    ] {
        assert!(rows.contains(&row), "{row}");
    }
    assert_eq!(rows.iter().filter(|row| row[1] == "smaller").count(), 1);
    assert!(!wide.to_string().contains("refused"));

    // Without a repository no path can go out: its reads go by type too.
    let bare = super::super::file_costs::cut(&costs, (false, false), 80, |_| true).unwrap();
    assert!(!bare.to_string().contains("told.rs"));
    assert_eq!(bare[0], 4);
}

#[test]
#[serial]
fn a_saved_path_that_may_not_go_out_leaves_only_its_reads_by_type() {
    use crate::context_composition::v2::file::plain_name;
    // Made here, so that the repository holds no such text.
    let key = format!("{}IA{}", "AK", "7Q2M".repeat(4));
    let home = crate::snapshot_sync::home_dir().unwrap();
    let user = home.file_name().unwrap().to_str().unwrap();
    let account = crate::upload_policy::owner_names::account().unwrap();
    let home = home.to_str().unwrap();
    let refused = [
        format!("keys/{key}.rs"),
        format!("teams/{user}/notes.rs"),
        format!("crews/{account}/notes.rs"),
        // No part equals the user's name: these hold the home folder's path.
        format!("copy{home}2/notes.rs"),
        format!("logs/{}2/notes.rs", home.replace('/', "-")),
    ];
    for path in [&refused[0], &refused[1], &refused[2], &refused[4]] {
        assert!(plain_name(path).is_some(), "only the last check refuses it");
    }
    let mut day = rows(1, 1);
    let mut costs = Costs::default();
    costs.add(named("told.rs"), parent(), [1, 400, 0, 0, 0, 9]);
    for path in &refused {
        // Large enough to be named in both forms.
        costs.add(named(path), parent(), [1, 350, 0, 0, 0, 5]);
    }
    let costs: Costs = serde_json::from_value(json!(costs)).unwrap();
    for path in &refused {
        assert!(costs.entries.contains_key(&named(path)));
    }
    day.file_costs = Some(costs);
    let (_, state) = counted();
    for wide in [true, false] {
        let body = send(&state.counts[0], &day, wide, true, false);
        let text = body.to_string();
        for hidden in refused.iter().chain([&key]) {
            assert!(!text.contains(hidden.as_str()), "{wide}");
        }
        assert!(text.contains("told.rs"));
        let row = if wide {
            json!([
                "file", "unknown", null, null, null, "rs", null, null, null, null, 5, 1750, 0, 0,
                0, 0
            ])
        } else {
            json!([null, "rs", 5, 1750])
        };
        let table = body[0]["file_reads"].as_array().unwrap();
        assert!(table.contains(&row), "{wide}");
        assert_eq!(table.len(), 2);
    }
}

#[test]
fn files_under_a_tool_with_a_key_shape_add_up_under_its_hidden_row() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}IA{}", "AK", "7Q2M".repeat(4));
    let word = crate::composition_kinds::names::masked(&shaped);
    let tool = |name: &str| {
        Key(
            "file_tool".into(),
            Some(name.into()),
            None,
            Some("rs".into()),
        )
    };
    let mut day = rows(3, 1);
    let mut costs = Costs::default();
    for (i, (name, paid)) in [(&*shaped, 30), (&*word, 12), ("Read", 5)]
        .into_iter()
        .enumerate()
    {
        day.windows[0].1[i].0 = tool(name);
        let parent = Some((None, "file_tool".into(), Some(name.into()), None));
        costs.add(named("a.rs"), parent, [1, 400, 0, 0, 0, paid]);
    }
    day.file_costs = Some(costs);
    let (_, state) = counted();
    let body = send(&state.counts[0], &day, true, true, false);
    assert!(!body.to_string().contains(&shaped));
    let under = |table: &str, cell: usize| {
        let rows = body[0][table].as_array().unwrap().iter();
        rows.filter(|row| row[cell] == *word).collect::<Vec<_>>()
    };
    // One item row, and its file with the reads and the payment of both names.
    assert_eq!(under("rows", 1).len(), 1);
    let files = under("file_reads", 8);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0][4], "a.rs");
    assert_eq!([&files[0][10], &files[0][11], &files[0][15]], [2, 800, 42]);
}

#[test]
fn cut_is_per_send_and_group_weight_takes_no_part() {
    let mut costs = Costs::default();
    for (name, n) in [
        (named("c.rs"), 1),
        (named("b.rs"), 2),
        (named("a.rs"), 7),
        (Name(Some(Place::Agent), None, Some("rs".into())), 1000),
    ] {
        costs.add(name, parent(), [1, 3, n, 0, 0, 0]);
    }
    let bytes = serde_json::to_vec(&costs).unwrap();
    let cut =
        |percent| super::super::file_costs::cut(&costs, (true, false), percent, |_| true).unwrap();
    // The group's weight neither fills the share nor makes it larger.
    assert_eq!(cut(70)[5], json!(["a.rs", null, null]));
    assert_eq!(cut(80)[5], json!(["a.rs", "b.rs", null, null]));
    assert_eq!(cut(80)[2], json!([null, null, "agent", "smaller"]));
    assert_eq!(cut(91)[5], json!(["a.rs", "b.rs", "c.rs", null]));
    assert_eq!(serde_json::to_vec(&costs).unwrap(), bytes);
}

#[test]
fn a_table_that_does_not_fit_never_changes_pieces_or_start_parts() {
    let (_, state) = counted();
    let record = &state.counts[0];
    let mut day = rows(5001, 1);
    let costs = day.file_costs.as_mut().unwrap();
    for n in 0..1001 {
        let p = Some((
            None,
            "shell_read".into(),
            None,
            Some(format!("cmd{n}").into()),
        ));
        costs.add(named("a.rs"), p, [1, 1, 0, 1, 0, 0]);
    }
    let plain = send(record, &day, false, false, false);
    let mut limited = send(record, &day, true, true, false);
    assert_eq!(limited.as_array().unwrap().len(), 2);
    assert_eq!(
        limited[0]
            .as_object_mut()
            .unwrap()
            .remove("file_reads")
            .unwrap(),
        json!([["a.rs", "rs", 1001, 1001]])
    );
    assert_eq!(plain, limited);
    let mut piece = Piece {
        envelope: json!({"rows":[]}),
        rows: Vec::new(),
        growth: PIECE_BYTES,
        expanded: 0,
    };
    Receipt {
        file_reads: true,
        file_costs: true,
        instruction_paths: true,
        ..Default::default()
    }
    .fit_files(&mut piece, &mut day, true);
    assert!(piece.envelope.get("file_reads").is_none());
}

/// An earlier version takes the saved name for a path of the session's own
/// repository and refuses it, which leaves the reads by type.
#[test]
fn a_file_of_another_repository_is_sent_with_its_id_and_name() {
    let id = "b".repeat(64);
    let text = format!("{id}:second-project:src/a.rs");
    assert!(checked_file_path(&text).is_none());
    let mut costs = Costs::default();
    let name = Name(Some(Place::Outside), Some(text.into()), Some("rs".into()));
    costs.add(name, parent(), [1, 400, 5, 0, 0, 100]);
    costs.add(named("src/a.rs"), parent(), [1, 300, 0, 0, 0, 70]);
    let saved = serde_json::to_string(&costs).unwrap();
    assert!(serde_json::from_str::<Costs>(&saved).unwrap() == costs);

    let (index, mut state) = enabled();
    let record = &mut state.counts[0];
    let w = record.window.as_mut().unwrap();
    request_with_input(w, 1);
    finish(std::slice::from_mut(record), 7, false);
    record.units.get_mut(&10).unwrap().1.file_costs = Some(costs);
    let sums = record.units[&10].1.clone();
    let rows = send(record, &sums, true, true, false)[0]["file_reads"].take();
    let cells = |place: Value, id: Value, folder: Value, counts: [u64; 6]| {
        let mut row = vec![json!("file"), place, id, folder];
        row.extend(["src/a.rs", "rs", "model", "file_tool", "Read"].map(Value::from));
        row.push(Value::Null);
        row.extend(counts.map(Value::from));
        json!(row)
    };
    let none = || Value::Null;
    let mut rows = rows.as_array().unwrap().clone();
    rows.sort_by_key(|row| row[2].is_string());
    assert_eq!(
        rows,
        [
            cells(none(), none(), none(), [1, 300, 0, 0, 0, 70]),
            cells(
                json!("repository"),
                json!(id),
                json!("second-project"),
                [1, 400, 5, 0, 0, 100]
            ),
        ]
    );
    assert_eq!(
        send(record, &sums, false, true, false)[0]["file_reads"],
        json!([["src/a.rs", "rs", 1, 300], [null, "rs", 1, 400]])
    );

    // Names turned off: no id, name or path is kept or sent, all reads are.
    let mut off = index.gate.clone();
    off.current.labels_on_since = None;
    assert!(record.apply_labels(&off));
    let kept = json!(record).to_string();
    for part in [id.as_str(), "second-project", "a.rs"] {
        assert!(!kept.contains(part), "{part}");
    }
    let hidden = record.units[&10].1.clone();
    let sent = send(record, &hidden, true, true, true);
    assert_eq!(sent[0]["file_reads"], json!([[null, "rs", 2, 700]]));
}

/// [behaviour] A file of the home folder: with its path only after the server's
/// yes, else with its cost in the group it is in today.
#[test]
fn a_file_of_the_home_folder_is_sent_with_its_path_when_the_server_takes_it() {
    // An earlier version refuses the saved text, which leaves the reads by type.
    assert!(checked_file_path(":notes/plan.md").is_none());
    let mut costs = Costs::default();
    let name = Name(
        Some(Place::Outside),
        Some(":notes/plan.md".into()),
        Some("md".into()),
    );
    assert!(name.elsewhere().is_none());
    costs.add(name, parent(), [1, 400, 5, 0, 0, 100]);
    let saved = serde_json::to_string(&costs).unwrap();
    assert!(serde_json::from_str::<Costs>(&saved).unwrap() == costs);
    let row = |place: &str, path: Value| {
        json!([
            "file",
            place,
            null,
            null,
            path,
            "md",
            "model",
            "file_tool",
            "Read",
            null,
            1,
            400,
            5,
            0,
            0,
            100
        ])
    };
    // With and without a repository of the session's own.
    for repository in [true, false] {
        let cut = |home| {
            let cut = super::super::file_costs::cut(&costs, (repository, home), 80, |_| true);
            cut.unwrap()
        };
        let table = |row| columns::table(&[row]).unwrap();
        assert_eq!(cut(true), table(row("home", json!("notes/plan.md"))));
        assert_eq!(cut(false), table(row("outside", Value::Null)));
    }
    // A saved path with the account's name in it has no name in either case.
    let account = crate::upload_policy::owner_names::account().unwrap();
    let mut costs = Costs::default();
    let path = Some(format!(":notes/my{account}list/plan.md").into());
    let name = Name(Some(Place::Outside), path, Some("md".into()));
    costs.add(name, parent(), [1, 400, 5, 0, 0, 100]);
    for home in [true, false] {
        let cut = super::super::file_costs::cut(&costs, (true, home), 80, |_| true);
        let table = columns::table(&[row("outside", Value::Null)]).unwrap();
        assert_eq!(cut.unwrap(), table);
    }
    // The shorter list has no path of it.
    assert_eq!(costs.reads(), [(None, Some("md".into()), 1, 400)]);
}

/// [safety] No part of a home folder path leaves without the server's yes, or
/// while names are off, also when they were on as the file was read.
#[test]
fn no_part_of_a_home_folder_path_leaves_without_both_yeses() {
    let (index, mut state) = enabled();
    let record = &mut state.counts[0];
    request_with_input(record.window.as_mut().unwrap(), 1);
    finish(std::slice::from_mut(record), 7, false);
    let mut costs = Costs::default();
    let path = Some(":private/plan.md".into());
    let name = Name(Some(Place::Outside), path, Some("md".into()));
    costs.add(name, parent(), [1, 400, 5, 0, 0, 100]);
    record.units.get_mut(&10).unwrap().1.file_costs = Some(costs);
    let body = |record: &Record, home_files, withheld| {
        let receipt = Receipt {
            revision: 7,
            by_column: true,
            instruction_paths: true,
            file_costs: true,
            file_reads: true,
            home_files,
            withheld,
            ..Default::default()
        };
        sent(receipt, record, &record.units[&10].1)
    };
    let shows = |sent: &Value| {
        let text = sent.to_string();
        ["private", "plan"].map(|part| text.contains(part))
    };
    assert_eq!(shows(&body(record, true, false)), [true, true]);
    let without = body(record, false, false);
    assert_eq!(shows(&without), [false, false]);
    assert_eq!(without[0]["file_reads"][0][1], "outside");

    // Names turned off after the file was read: nothing of it is kept either,
    // and the server's yes changes nothing.
    let mut off = index.gate.clone();
    off.current.labels_on_since = None;
    assert!(record.apply_labels(&off));
    assert_eq!(shows(&json!(record)), [false, false]);
    for home_files in [true, false] {
        let hidden = body(record, home_files, true);
        assert_eq!(shows(&hidden), [false, false]);
        assert_eq!(hidden[0]["file_reads"], json!([[null, "md", 1, 400]]));
    }
}

/// [cap] The name of a home folder file that has no space goes back to the
/// group it was in without a name, so the table keeps its costs.
#[test]
fn a_home_folder_name_without_space_joins_the_files_outside() {
    let mut costs = Costs::default();
    let part = |n: usize| {
        let command = Some(format!("cmd{n}").into());
        Some((None, "shell_read".into(), None, command))
    };
    let outside = |path: Option<&str>| {
        let place = Some(Place::Outside);
        Name(place, path.map(Into::into), Some("md".into()))
    };
    for n in 0..1000 {
        costs.add(outside(None), part(n), [1, 1, 0, 0, 0, 1]);
    }
    costs.add(outside(Some(":notes/plan.md")), part(0), [1, 4, 0, 0, 0, 9]);
    let table = |home| {
        let table = super::super::file_costs::cut(&costs, (true, home), 80, |_| true);
        table.expect("a table of 1,000 rows")
    };
    assert!(!table(true).to_string().contains("plan"));
    assert_eq!(table(true), table(false));
    // The saved day folds the same way.
    for n in 1000..2000 {
        costs.add(outside(None), part(n), [1, 1, 0, 0, 0, 1]);
    }
    assert!(!serde_json::to_string(&costs).unwrap().contains("plan"));
    let parents = &costs.entries[&outside(None)];
    assert_eq!((costs.entries.len(), parents.len()), (1, 2000));
    assert_eq!(parents[0].1, [2, 5, 0, 0, 0, 10]);
}
