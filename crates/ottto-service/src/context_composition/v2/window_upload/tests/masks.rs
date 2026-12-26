//! Name masks and their confirmation: what a sender hides and for how long.
use super::*;

#[test]
fn sender_mask_survives_ack_loss_and_a_return_to_the_original_stamp() {
    let mut e = Example::new(|record| {
        record
            .units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1));
    });
    e.relay.status = 500;
    e.relay.live.as_mut().unwrap().labels_on_since = None;
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 1);
    std::fs::remove_file(ack_path(&e.dir, SOURCE, SCOPE)).unwrap();
    e.relay.live = Some(hint("a", 12));
    e.relay.status = 200;
    e.pass(true);
    assert_eq!(e.relay.bodies.len(), 2);
    for body in &e.relay.bodies {
        assert_eq!(body["units"][0]["tools"], json!([["other", 7, 1]]));
        assert_eq!(body["units"][0]["names_withheld"], true);
    }
}

#[test]
fn legacy_confirmation_uses_load_time_once_and_masks_existing_names() {
    let mut e = Example::new(|r| {
        r.labels_confirmed_at = None;
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("old_name".into(), 7, 1));
    });
    let path = install_path(&e.dir, SOURCE.label());
    let mut saved = read_json::<InstallRecord>(&path).unwrap().unwrap();
    saved.gate.labels_confirmed_at = None;
    write_json(&e.dir.join(CLOCK_FILE), &ClockMark { nanos: 1 }).unwrap();
    write_json(&path, &saved).unwrap();
    let start = OffsetDateTime::now_utc().unix_timestamp_nanos();
    e.relay.live = None;
    e.pass(false);
    let confirmed = e.index.gate.labels_confirmed_at.unwrap();
    let migrated = read_json::<InstallRecord>(&path).unwrap().unwrap();
    assert_eq!(migrated.gate.labels_confirmed_at, Some(confirmed));
    assert!(saved_mark(&e.dir) >= confirmed);
    assert!(
        (start..=OffsetDateTime::now_utc().unix_timestamp_nanos()).contains(&i128::from(confirmed))
    );
    assert!(e.relay.bodies.is_empty());
    e.relay.live = Some(hint("a", 12));
    e.pass(false);
    assert_eq!(e.index.gate.labels_confirmed_at, Some(confirmed));
    let unit = &e.relay.bodies[0]["units"][0];
    assert_eq!(unit["names_withheld"], true);
    assert_eq!(unit["tools"], json!([["other", 7, 1]]));
}

#[test]
fn new_local_confirmation_of_same_server_time_permanently_masks_record() {
    let (mut index, mut state) = counted();
    let original = index.gate.clone();
    index.gate.observe(
        Hint {
            labels_on_since: None,
            ..hint("a", 12)
        },
        2,
    );
    index.gate.observe(hint("a", 12), 3);
    assert_eq!(index.gate.current, original.current);
    assert!(state.counts[0].apply_labels(&index.gate));
    assert!(state.counts[0].withheld);
    assert_eq!(state.counts[0].labels_confirmed_at, Some(3));
    assert!(state.counts[0].apply_labels(&original));
    assert!(state.counts[0].withheld);
}

#[test]
fn older_install_acquires_one_durable_era() {
    let mut e = Example::new(|_| {});
    let path = install_path(&e.dir, SOURCE.label());
    write_json(
        &path,
        &json!({"schema":super::super::super::STATE_SCHEMA,"cutoff":34}),
    )
    .unwrap();
    e.pass(false);
    let saved = read_json::<InstallRecord>(&path).unwrap().unwrap();
    assert_eq!(saved.cutoff, 34);
    assert!(saved.gate.era.is_some());
    assert_eq!(saved.gate.era, e.index.gate.era);
    e.pass(false);
    assert_eq!(saved.gate.era, e.index.gate.era);
}

#[test]
fn masking_pending_definitions_keeps_sizes_and_loads() {
    let (mut index, mut state) = enabled();
    state.counts[0]
        .window
        .as_mut()
        .unwrap()
        .tool_list([("first_private".into(), 20), ("second_private".into(), 30)]);
    let mut state = save(&mut state, 1, 30);
    index.gate.observe(
        Hint {
            labels_on_since: None,
            ..hint("a", 12)
        },
        2,
    );
    index
        .begin_counts(&mut state, Mode::Forward, 30, 60, None, 2, 101)
        .unwrap();
    let mut state = save(&mut state, 2, 60);
    index
        .begin_counts(&mut state, Mode::Forward, 60, 90, None, 3, 102)
        .unwrap();
    let mut compacted = state.clone();
    with_sink(|out| out.compacted(&mut compacted, false, None, None));
    compacted.counts[0]
        .window
        .as_mut()
        .unwrap()
        .tool_list([("other".into(), 70)]);
    request(&mut compacted, 10);
    let compacted = save(&mut compacted, 3, 90);
    assert_eq!(
        compacted.counts[0].units[&10].1.tools,
        vec![("other".into(), 70, 1)]
    );

    request(&mut state, 10);
    let mut state = save(&mut state, 3, 90);
    assert_eq!(
        state.counts[0].units[&10].1.tools,
        vec![("other".into(), 50, 2)]
    );
    index
        .begin_counts(&mut state, Mode::Forward, 90, 120, None, 4, 103)
        .unwrap();
    state.counts[0].window.as_mut().unwrap().listed(
        aggregate::stable_hash(b"first_private"),
        "other".into(),
        25,
    );
    request(&mut state, 10);
    let state = save(&mut state, 4, 120);
    assert_eq!(
        state.counts[0].units[&10].1.tools,
        vec![("other".into(), 55, 2)]
    );
}

#[test]
fn failed_presend_hint_cannot_freeze_names_from_the_start_hint() {
    let mut e = Example::new(|r| {
        r.units
            .get_mut(&10)
            .unwrap()
            .1
            .tools
            .push(("private_tool".into(), 7, 1));
    });
    e.index.gate.checked_at = OffsetDateTime::now_utc().unix_timestamp();
    e.index.gate.fresh_hint = true;
    e.index.window_check = Some((e.index.gate.epoch, e.index.gate.checked_at));
    e.index.window_check_era = e.index.gate.era;
    e.relay.live = None;
    e.run(false);
    assert!(e.ack().windows.is_empty());
    assert!(e.relay.bodies.is_empty());
    e.relay.live = Some(Hint {
        labels_on_since: Some(1),
        ..hint("a", 12)
    });
    e.pass(true);
    assert_eq!(
        e.relay.bodies[0]["units"][0]["tools"],
        json!([["other", 7, 1]])
    );
}

/// [privacy] A day with a name of the shape of a key goes once, without it. A
/// day that was accepted before is not sent again.
#[test]
fn a_day_with_a_key_shape_is_sent_once_and_an_accepted_one_stays() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    for accepted_before in [false, true] {
        let mut e = Example::new(|record| {
            let tools = &mut record.units.get_mut(&10).unwrap().1.tools;
            tools.extend([(Box::from(&*shaped), 7, 1), ("docs/list".into(), 5, 1)]);
        });
        if accepted_before {
            crate::key_shapes::without_the_rule(|| e.pass(true));
        } else {
            e.pass(true);
        }
        assert_eq!(e.relay.bodies.len(), 1);
        assert_eq!(
            e.relay.bodies[0].to_string().contains(&shaped),
            accepted_before
        );
        assert!(e.relay.bodies[0].to_string().contains("docs/list"));
        for _ in 0..2 {
            // As after a restart: what was sent is read from disk.
            e.handed = Handed::default();
            e.pass(true);
            assert_eq!(e.relay.bodies.len(), 1);
        }
    }
}

/// [privacy] The daily totals of a folder are not sent because a name in them is
/// hidden now. Their next upload carries the other names without it.
#[test]
fn daily_totals_leave_a_key_shape_out_at_their_next_upload() {
    use crate::composition_kinds::{Kind, Part};
    use aggregate::{FileKey, FileTotals, ToolTotals};
    // Made here, so that the repository holds no such text.
    let front = format!("{}p_{}", "gh", "kV7q".repeat(2));
    let shaped = format!("{front}{}", "kV7q".repeat(3));
    let across = format!("{front}/{}", "kV7q".repeat(2));
    let mut scope = Scope::new(SCOPE, info());
    // The label of the last tool is cut right after `otel_`.
    let cut = format!("{}otel_exporter", "x".repeat(59));
    let tools = [&*shaped, &*across, &*cut, "docs/list", "otel_exporter/list"];
    for (tool, day) in tools.into_iter().zip(8..) {
        let totals = ToolTotals {
            calls: 3,
            tokens: 40,
            sessions: 1,
            kind: Some(Kind::OtherTools),
        };
        scope.agg.all_tools.insert(tool.into(), totals);
        scope.agg.day_tools.insert((day, tool.into()), totals);
    }
    for path in [format!("src/{shaped}.rs"), "src/lib.rs".to_string()] {
        let key = FileKey {
            path: path.into(),
            kind: Kind::FilesRead,
            part: Part::FileTool,
        };
        let totals = FileTotals {
            events: 1,
            tokens: 50,
            last: Some(10 * 86400),
        };
        scope.agg.all_files.insert(key, totals);
    }
    let mut e = Example::new(|_| {});
    let window = aggregate::Window::ending(12);
    let mut upload = |now: OffsetDateTime| {
        let mut target = UploadTarget {
            uploader: &mut e.relay,
            machine_id: "test-machine",
            destination: "test-device",
            policy: crate::upload_policy::SnapshotUploadPolicy {
                workspace_labels_enabled: true,
                session_attribution_enabled: true,
                session_attribution_labels_enabled: true,
                ..Default::default()
            },
            details_enabled: true,
            names_withheld: false,
            start: None,
        };
        upload_scope(&e.dir, SOURCE, &scope, &mut target, now, window);
        e.relay.compositions.clone()
    };
    let first = crate::key_shapes::without_the_rule(|| upload(e.now));
    assert_eq!(first.len(), 1);
    assert!(first[0].to_string().contains(&shaped));
    let hour = time::Duration::hours(1);
    assert_eq!(upload(e.now + hour).len(), 1, "nothing changed");
    let sent = upload(e.now + hour * 24 * 8);
    assert_eq!(sent.len(), 2);
    let text = sent[1].to_string();
    assert!(!text.contains(&front));
    assert!(!text.contains("xxx"));
    for kept in ["docs/list", "otel_exporter/list", "src/lib.rs"] {
        assert!(text.contains(kept), "{kept}");
    }
}
