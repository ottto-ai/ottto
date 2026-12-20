//! Recovery of published counts and previous receipt formats.
use super::*;

fn readable_window(name: &str) -> (Env, Receiver, OffsetDateTime, PathBuf) {
    let (env, mut receiver, now, path) = setup(name);
    let file = install_path(&env.state, SOURCE.label());
    let mut install = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    install["gate"]["labels_confirmed_at"] = json!(1);
    checkpoint::write_json(&file, &install).unwrap();
    let mut lines = vec![
        json!({"type":"api-request-shape","timestamp":ts(now.date(),1),
        "shape":{"tools":[{"name":"private_tool"}]}}),
    ];
    let mut events = turn(&env.cwd(), now.date(), 1);
    events[1]["message"]["content"][0]["name"] = json!("private_tool");
    lines.extend(events);
    write_records(&path, &lines);
    env.run(SOURCE, now, Some(&mut receiver));
    let saved = record(&env, KEY);
    assert_eq!(saved["withheld"], false);
    assert!(saved["window"]["tools"]
        .to_string()
        .contains("private_tool"));
    (env, receiver, now, path)
}

#[test]
fn legacy_receipt_masks_the_open_window_before_roll_and_survives_ack_loss() {
    let (env, mut receiver, now, path) = readable_window("legacy-mask");
    let file = ack_file(&env);
    let mut ack = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    let receipt = ack["windows"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    assert_eq!(receipt["answered"], true);
    assert!(receipt.get("frozen").is_none());
    receipt["withheld"] = json!(true);
    receipt.as_object_mut().unwrap().remove("shard");
    checkpoint::write_json(&file, &ack).unwrap();

    append_records(
        &path,
        &[
            json!({"type":"api-request-shape","timestamp":ts(now.date(),2),
        "shape":{"tools":[{"name":"Read"}]}}),
        ],
    );
    grow(&env, &path, now, 2);
    receiver.replies.push_back(None);
    env.run(SOURCE, now, Some(&mut receiver));
    let successor = record(&env, KEY);
    assert_eq!(successor["continues"], receiver.unit(0)["generation"]);
    assert_eq!(successor["withheld"], true);
    assert!(!successor.to_string().contains("private_tool"));
    fs::remove_file(file).unwrap();
    env.run(SOURCE, now, Some(&mut receiver));
    for i in [1, 2] {
        let body = receiver.unit(i);
        assert_eq!(body["names_withheld"], true);
        assert!(!body.to_string().contains("private_tool"));
        assert!(body["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t[0] == "other"));
    }
    env.cleanup();
}

#[test]
fn empty_rolled_window_recovers_idle_mask_coverage_after_receipt_prune() {
    for switch in [false, true] {
        let (env, mut receiver, now, path) = readable_window("recover-mask");
        let before = read_index(&env.state, SOURCE);
        append_records(&path, &[json!({"type":"ignored"})]);
        env.run(SOURCE, now, Some(&mut receiver));
        assert!(record(&env, KEY)["units"].as_object().unwrap().is_empty());
        assert!(ack(&env).windows.is_empty());
        checkpoint::write_json(&harvest::index_path(&env.state, SOURCE), &before).unwrap();
        let recovery = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(recovery.files_read, 0);
        let id = env.scope(SOURCE).scope_id;
        assert!(read_index(&env.state, SOURCE)
            .window_masks
            .contains_key(&id));
        assert!(record(&env, KEY)["window"]
            .to_string()
            .contains("private_tool"));
        if switch {
            receiver.other_account = true;
            env.run(SOURCE, now, Some(&mut receiver));
            assert_eq!(read_index(&env.state, SOURCE).window_masks[&id].0, "b");
            receiver.other_account = false;
        }
        receiver.labels_off = true;
        let idle = env.run(SOURCE, now, Some(&mut receiver));
        assert_eq!(idle.files_read, 0);
        assert_eq!(receiver.posts.len(), 1);
        assert!(!record(&env, KEY).to_string().contains("private_tool"));
        assert_eq!(record(&env, KEY)["withheld"], true);
        env.cleanup();
    }
}

fn marker(env: &Env) -> PathBuf {
    scope_path(&env.state, SOURCE, &sha256_hex(&[env.cwd().as_str()])).with_extension("committed")
}

#[test]
fn reset_interrupted_before_moves_initializes_replacement_before_first_post() {
    for crash in [false, true] {
        let (env, mut receiver, now, path) = setup("unapplied-reset");
        env.run(SOURCE, now, Some(&mut receiver));
        let id = env.scope(SOURCE).scope_id;
        let reset = env
            .state
            .join("quarantined-scopes")
            .join(format!("{}-{id}.json", SOURCE.label()));
        checkpoint::write_json(&reset, &day_of(now.date())).unwrap();
        grow(&env, &path, now, 2);
        let next = now + time::Duration::days(1);
        if crash {
            harvest::tests::set_crash_after(Some(1));
            window_upload::tests::roll::FAIL_INITIAL.set(true);
        }
        let restarted = env.run(SOURCE, next, Some(&mut receiver));
        harvest::tests::set_crash_after(None);
        window_upload::tests::roll::FAIL_INITIAL.set(false);
        assert_eq!(restarted.bytes_new + restarted.bytes_repair, 0);
        if crash {
            assert!(!marker(&env).exists());
            assert!(!read_index(&env.state, SOURCE)
                .scope_generations
                .contains_key(&id));
            env.run(SOURCE, next, Some(&mut receiver));
        }
        assert!(marker(&env).is_file());
        assert_eq!(
            env.scope(SOURCE).files[KEY].offset,
            fs::metadata(&path).unwrap().len()
        );
        assert_eq!(total_tokens(&env.scope(SOURCE).agg), 0);
        let new = env.root.join("p/new.jsonl");
        write_records(&new, &as_session(turn(&env.cwd(), next.date(), 3), "new"));
        env.run(SOURCE, next, Some(&mut receiver));
        assert_eq!(receiver.unit(1)["requests"], 1);
        assert_eq!(receiver.unit(1)["start_offset"], 0);
        env.run(SOURCE, next, Some(&mut receiver));
        assert_eq!(receiver.posts.len(), 2);
        env.cleanup();
    }
}

#[test]
fn failed_recovery_marker_restores_pins_and_ordinary_upload_before_idle_catchup() {
    let (env, mut receiver, now, path) = setup_scope("first-marker", false);
    harvest::tests::set_crash_after(Some(1));
    env.run(SOURCE, now, Some(&mut receiver));
    harvest::tests::set_crash_after(None);
    let scope = env.scope(SOURCE);
    let id = &scope.scope_id;
    let generation = record(&env, KEY)["generation"].as_u64().unwrap();
    fs::remove_file(marker(&env)).unwrap();
    fs::remove_file(ack_file(&env)).unwrap();
    assert!(!read_index(&env.state, SOURCE)
        .scope_generations
        .contains_key(id));
    window_upload::tests::roll::FAIL_INITIAL.set(true);
    let recovered = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(recovered.files_read, 0);
    assert_eq!(recovered.pins_rebuilt, 1);
    assert_eq!(recovered.uploaded, 1);
    let index = read_index(&env.state, SOURCE);
    assert_eq!(index.files[KEY].start, fs::metadata(&path).unwrap().len());
    assert_eq!(index.scope_generations[id], scope.generation);
    assert!(index.last_window_ms >= generation >> 21);
    assert!(index.owed_windows.contains(id));
    assert!(receiver.posts.is_empty());
    assert!(!marker(&env).exists());
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.files_read, 0);
    assert_eq!(retry.windows["markers_created"], 1);
    assert_eq!(receiver.unit(0)["generation"], generation);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 1);
    env.cleanup();
}

#[test]
fn legacy_index_without_day_history_gets_its_first_marker() {
    let (env, mut receiver, now, _) = setup("unused-marker");
    assert!(ack(&env).windows.is_empty());
    fs::remove_file(marker(&env)).unwrap();
    let stats = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(stats.windows["markers_created"], 1);
    assert_eq!(stats.windows["reservations"], 1);
    assert_eq!(receiver.unit(0)["requests"], 1);
    env.cleanup();
}

#[test]
fn missing_marker_with_possible_send_history_stays_blocked() {
    for lost_reply in [false, true] {
        let (env, mut receiver, now, path) = setup("lost-marker");
        if lost_reply {
            receiver.replies.push_back(None);
        }
        env.run(SOURCE, now, Some(&mut receiver));
        fs::remove_file(marker(&env)).unwrap();
        grow(&env, &path, now, 2);
        for _ in 0..2 {
            env.run(SOURCE, now, Some(&mut receiver));
            assert_eq!(receiver.posts.len(), 1);
            assert!(!marker(&env).exists());
            assert!(read_index(&env.state, SOURCE)
                .owed_windows
                .contains(&env.scope(SOURCE).scope_id));
        }
        env.cleanup();
    }
}

#[test]
fn unreadable_scope_directory_does_not_advance_discovery() {
    let (env, mut receiver, now, _) = setup("scope-enumeration");
    let scopes = env.state.join("scopes");
    let old = env.state.join("previous-scopes");
    fs::rename(&scopes, &old).unwrap();
    fs::write(&scopes, b"blocked").unwrap();
    let before = fs::read(harvest::index_path(&env.state, SOURCE)).unwrap();
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(failed.scan_errors, 1);
    assert_eq!(failed.files_read, 0);
    assert_eq!(
        fs::read(harvest::index_path(&env.state, SOURCE)).unwrap(),
        before
    );
    fs::remove_file(&scopes).unwrap();
    fs::rename(old, scopes).unwrap();
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.requests(), 1);
    env.cleanup();
}

#[test]
fn obstructed_first_marker_recovers_without_rereading() {
    let (env, mut receiver, now, _) = setup("blocked-marker");
    let path = marker(&env);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let blocked = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(blocked.files_read, 1);
    assert!(receiver.posts.is_empty());
    fs::remove_dir(&path).unwrap();
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.files_read, 0);
    assert_eq!(retry.windows["markers_created"], 1);
    assert_eq!(receiver.unit(0)["requests"], 1);
    env.cleanup();
}
