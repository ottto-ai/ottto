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
