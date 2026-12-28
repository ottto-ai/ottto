//! The table of files read, from a day's saved rows to the request.
use super::*;
use crate::context_counter::FileRow;
use columns::tests::decode;

fn file(i: usize, tokens: u64) -> FileRow {
    (
        Some(format!("src/f{i:04}.rs").into()),
        Some("rs".into()),
        1,
        tokens,
    )
}

fn day(files: Option<Vec<FileRow>>) -> DaySums {
    DaySums {
        files,
        file_costs: None,
        ..rows(1, 1)
    }
}

/// The table one receipt sends for a day.
fn sent(files: Option<Vec<FileRow>>, edit: impl FnOnce(&mut Receipt)) -> Value {
    let (_, state) = counted();
    let mut receipt = Receipt {
        revision: 7,
        by_column: true,
        file_reads: true,
        instruction_paths: true,
        ..Default::default()
    };
    edit(&mut receipt);
    let build = |receipt: &mut Receipt, files| {
        receipt
            .freeze(&state.counts[0], &day(files), KEY, &info())
            .unwrap();
        receipt.frozen[0].get().to_owned()
    };
    let text = build(&mut receipt, files.clone());
    // The same day gives the same bytes.
    assert_eq!(build(&mut receipt, files), text);
    serde_json::from_str::<Value>(&text).unwrap()["file_reads"].take()
}

#[test]
fn at_most_200_files_go_by_path_and_the_rest_by_type() {
    let mut files: Vec<FileRow> = (0..250).map(|i| file(i, 1000 + i as u64)).collect();
    files.push((None, None, 2, 9));
    let table = sent(Some(files.clone()), |_| {});
    let paths = table[1].as_array().unwrap();
    assert_eq!((&table[0], paths.len()), (&json!(202), 202));
    // The most tokens first; 50 files under their type; then no file at all.
    assert_eq!([&paths[0], &paths[199]], ["src/f0249.rs", "src/f0050.rs"]);
    assert_eq!([&paths[200], &paths[201]], [&Value::Null; 2]);
    let last = |column: usize| [&table[column][200], &table[column][201]].map(Value::clone);
    assert_eq!(last(2), [json!("rs"), json!(null)]);
    assert_eq!(last(3), [json!(50), json!(2)]);
    assert_eq!(last(4), [json!((1000..1050).sum::<u64>()), json!(9)]);

    for edit in [
        |r: &mut Receipt| r.withheld = true,
        |r: &mut Receipt| r.instruction_paths = false,
    ] {
        let table = sent(Some(files.clone()), edit);
        assert_eq!(table[1], Value::Null);
        assert_eq!(table[3], json!([250, 2]));
    }
    // Under 300 tokens a file has no line of its own.
    let small = vec![file(1, 299), file(2, 300)];
    assert_eq!(
        sent(Some(small), |_| {}),
        json!([2, ["src/f0002.rs", null], "rs", 1, [300, 299]])
    );
}

#[test]
fn a_day_counts_1000_files_whole_with_bounded_rows() {
    let mut sums = day(Some(Vec::new()));
    for i in 0..1000 {
        sums.merge(&day(Some(vec![file(i, 1 + i as u64)])));
        assert!(sums.file_costs.as_ref().unwrap().entries.len() <= 2000);
    }
    let files = sums.file_costs.unwrap().reads();
    assert_eq!(files.iter().map(|r| r.2).sum::<u64>(), 1000);
    assert_eq!(files.iter().map(|r| r.3).sum::<u64>(), 500_500);
}

#[test]
fn a_day_partly_counted_by_an_earlier_build_sends_no_table() {
    assert_eq!(sent(None, |_| {}), Value::Null);
    assert_eq!(
        sent(Some(vec![file(1, 900)]), |r| r.file_reads = false),
        Value::Null
    );
    assert_eq!(sent(Some(Vec::new()), |_| {}), json!([0]));
    let mut old = json!(day(Some(Vec::new())));
    old.as_object_mut().unwrap().remove("files");
    let mut old: DaySums = serde_json::from_value(old).unwrap();
    old.merge(&day(Some(vec![file(1, 900)])));
    assert_eq!(old.files, None);
}

#[test]
fn a_result_without_a_request_sends_its_day_again() {
    let (mut index, mut s) = counted();
    index
        .begin_counts(&mut s, Mode::Forward, 30, 40, None, 2, 100)
        .unwrap();
    let read = |s: &mut ParseState| {
        with_sink(|out| {
            let w = out.counter(s, false).unwrap();
            use crate::context_counter::files::{Name, ResultFiles};
            let key = Key::part("file_tool");
            let result = ResultFiles {
                weight: 10,
                overhead: 0,
                files: vec![(
                    Name(None, Some("src/a.rs".into()), Some("rs".into())),
                    10,
                    1,
                )],
            };
            w.tool_result_weighted(
                None,
                [(key, 10, 10, 10, Some(result))],
                crate::context_counter::CallStatus::Unknown,
                None,
                false,
                0,
            );
        });
        finish(&mut s.counts, 5, false);
    };
    read(&mut s);
    let units = &s.counts[0].units;
    assert_eq!((units.len(), units[&10].0), (1, 5));
    assert_eq!(units[&10].1.file_costs.as_ref().unwrap().entries.len(), 1);
    // A day already answered and cleared is not made again from a read alone.
    s.counts[0].units.clear();
    read(&mut s);
    assert!(s.counts[0].units.is_empty());
    // Labels turned off reach what still waits in the window.
    let mut gate = index.gate.clone();
    gate.current.labels_on_since = None;
    assert!(s.counts[0].apply_labels(&gate));
    assert!(!json!(s.counts[0]).to_string().contains("src/a.rs"));
    // A removed path does not come back when they are turned on again.
    s.counts[0].apply_labels(&index.gate);
    assert!(!json!(s.counts[0]).to_string().contains("src/a.rs"));
}

fn column_hint() -> Option<Hint> {
    Some(Hint {
        token_types: true,
        file_reads: true,
        instruction_paths: true,
        ..hint("a", 12)
    })
}

#[test]
fn a_piece_near_the_limit_goes_alone_in_one_request() {
    let mut e = Example::new(|record| {
        days(record);
        let files = (0..200).map(|i| file(i, 1000)).collect();
        let big = DaySums {
            files: Some(files),
            ..rows(5000, 330)
        };
        record.units.insert(10, (7, big));
    });
    e.relay.live = column_hint();
    e.run(false);
    let units: Vec<usize> = (e.relay.bodies.iter())
        .map(|body| body["units"].as_array().unwrap().len())
        .collect();
    assert_eq!(units, [1, 2]);
    let body = decode(&e.relay.bodies[0]);
    let unit = &body["units"][0];
    assert_eq!((&unit["pieces"], &unit["piece"]), (&json!(1), &json!(0)));
    assert_eq!(unit["rows"].as_array().unwrap().len(), 5000);
    assert_eq!(unit["file_reads"].as_array().unwrap().len(), 200);
    assert_eq!(
        unit["file_reads"][0],
        json!(["src/f0000.rs", "rs", 1, 1000])
    );
    let bytes = e
        .relay
        .last_body
        .len()
        .max(e.relay.bodies[0].to_string().len());
    assert!(
        (PIECE_BYTES * 3 / 4..PIECE_BYTES).contains(&bytes),
        "{bytes}"
    );
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
}

#[test]
fn days_that_never_reach_the_server_are_counted() {
    let mut e = Example::new(|_| {});
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["invalid"]}));
    assert_eq!(e.run(false).windows["days_given_up"], 1);

    let (mut index, s) = counted();
    let key = format!("a/{}/10", s.counts[0].generation);
    let dropped = |gate: &Gate, start: Option<i32>, receipt: Option<Receipt>| {
        let mut ack = UploadAck::default();
        ack.windows.extend(receipt.map(|r| (key.clone(), r)));
        let epoch = OffsetDateTime::UNIX_EPOCH.date().to_julian_day();
        gate.dropped_unsent(&s.counts, &ack, start.map(|day| epoch + day))
    };
    let receipt = |revision, answered, given_up: bool| Receipt {
        revision,
        answered,
        invalid_build: given_up.then(|| "build".into()),
        ..Default::default()
    };
    index.gate.observe(hint("a", 23), 2);
    assert_eq!(dropped(&index.gate, None, None), 0, "still in time");
    index.gate.observe(hint("a", 24), 2);
    assert_eq!(dropped(&index.gate, None, None), 1);
    assert_eq!(dropped(&index.gate, Some(10), None), 1);
    assert_eq!(dropped(&index.gate, Some(11), None), 0, "before the start");
    for (receipt, days) in [
        (receipt(1, false, false), 1),
        (receipt(0, true, false), 1),
        (receipt(1, true, false), 0),
        (receipt(1, false, true), 0),
    ] {
        assert_eq!(dropped(&index.gate, None, Some(receipt)), days);
    }
    // No pass had an answer after that day before this one.
    index.gate.answered_before = 10;
    assert_eq!(dropped(&index.gate, None, None), 0);
    index.gate.observe(hint("b", 40), 2);
    index.gate.observe(hint("b", 41), 2);
    assert_eq!(dropped(&index.gate, None, None), 0, "another account's day");
}

#[test]
fn a_request_refused_for_its_size_stays_owed_and_goes_again_each_pass() {
    let mut e = Example::new(|_| {});
    e.relay.status = 413;
    for sent in 1..=2 {
        let stats = e.run(false);
        assert_eq!(stats.windows["days_held_for_size"], 1);
        assert_eq!(stats.oldest_unsent_day_age, Some(2));
        assert!(!stats.windows.contains_key("days_given_up"));
        assert_eq!(e.relay.bodies.len(), sent);
    }
}
