//! Repair starts a separate additive generation without a continuation link.
use super::*;

fn repair(held: bool) -> (Env, Receiver, OffsetDateTime, u64, u64) {
    let (env, mut receiver, now, path) = setup("ordered-repair");
    receiver.roll = false;
    if held {
        receiver.replies.push_back(Some(vec!["invalid".into()]));
    }
    env.run(SOURCE, now, Some(&mut receiver));
    let g = receiver.unit(0)["generation"].as_u64().unwrap();
    assert_eq!(receiver.unit(0)["start_offset"], 0);
    write_records(&path, &turn(&env.cwd(), now.date(), 2)[..1]);
    let boundary = fs::metadata(&path).unwrap().len();
    let repair = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(repair.bytes_repair, boundary);
    let previous = receiver.posts.len();
    receiver.roll = held;
    append_records(
        &path,
        &[json!({"type":"system","subtype":"compact_boundary","uuid":"owned"})],
    );
    grow(&env, &path, now, 3);
    env.run(SOURCE, now, Some(&mut receiver));
    let scope = env.scope(SOURCE);
    let records = &scope.files[KEY].parse.counts;
    let h = json!(records.last().unwrap());
    assert_eq!(h["start"], boundary);
    assert!(!h["units"].as_object().unwrap().is_empty());
    assert!(h.get("continues").is_none());
    let generation = h["generation"].as_u64().unwrap();
    assert!(generation > g);
    assert_eq!(receiver.posts.len(), previous + usize::from(!held));
    if held {
        assert_eq!(previous, 1);
        assert_eq!(json!(records[0])["generation"], g);
        assert!(read_index(&env.state, SOURCE)
            .owed_windows
            .contains(&scope.scope_id));
    }
    (env, receiver, now, g, generation)
}

#[test]
fn invalid_start_zero_blocks_repair_until_build_change_then_sends_first() {
    let (env, mut receiver, now, g, h) = repair(true);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.posts.len(), 1);
    change_build(&env);
    let retry = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(retry.files_read, 0);
    assert_eq!(receiver.unit(1)["generation"], g);
    assert_eq!(receiver.unit(1)["start_offset"], 0);
    assert_eq!(receiver.unit(2)["generation"], h);
    assert!(receiver.unit(2)["start_offset"].as_u64().unwrap() > 0);
    assert!(receiver.unit(2).get("continues").is_none());
    assert_eq!(receiver.requests(), 2);
    assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
    env.cleanup();
}

#[test]
fn answered_start_zero_allows_immediate_repair_upload() {
    let (env, receiver, _, _, h) = repair(false);
    let additive = receiver.unit(receiver.posts.len() - 1);
    assert_eq!(additive["generation"], h);
    assert!(additive.get("continues").is_none());
    assert_eq!(receiver.requests(), 2);
    assert!(read_index(&env.state, SOURCE).owed_windows.is_empty());
    env.cleanup();
}

fn change_build(env: &Env) {
    let file = ack_file(env);
    let mut saved = checkpoint::read_json::<Value>(&file).unwrap().unwrap();
    let receipts = saved["windows"].as_object_mut().unwrap();
    assert_eq!(receipts.len(), 1);
    let root = receipts.values_mut().next().unwrap();
    assert!(root["invalid_build"].is_string());
    root["invalid_build"] = json!("prior-build");
    checkpoint::write_json(&file, &saved).unwrap();
}

#[test]
fn failed_root_receipt_save_keeps_repair_waiting() {
    let (env, mut receiver, now, g, h) = repair(true);
    change_build(&env);
    window_upload::tests::roll::FAIL_ACK.set(true);
    let failed = env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(failed.windows["scope_failed"], 1);
    assert_eq!(receiver.posts.len(), 2);
    assert_eq!(receiver.unit(1)["generation"], g);
    env.run(SOURCE, now, Some(&mut receiver));
    assert_eq!(receiver.unit(2)["generation"], g);
    assert_eq!(receiver.unit(3)["generation"], h);
    assert_eq!(receiver.requests(), 2);
    env.cleanup();
}
