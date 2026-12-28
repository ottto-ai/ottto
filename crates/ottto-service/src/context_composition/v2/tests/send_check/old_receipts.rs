//! The receipts file of a folder that is read as a new one.
use super::*;

/// The app has no record of the folder any more, only its receipts, and new
/// work follows. Returns where the receipts were.
fn read_as_new(source: Source, old: &Value) -> (Handover, PathBuf) {
    let handover = Handover::new("receipts", source, Some(1));
    let env = &handover.env;
    let id = env.scope(source).scope_id.clone();
    let receipts = upload::ack_path(&env.state, source, &id);
    for file in scope::scope_files(&scope_path(&env.state, source, &id)) {
        fs::remove_file(file).unwrap();
    }
    let mut index = read_index(&env.state, source);
    index.scope_generations.remove(&id);
    index.files.clear();
    checkpoint::write_json(&harvest::index_path(&env.state, source), &index).unwrap();
    checkpoint::write_json(&receipts, old).unwrap();
    append_records(&handover.path, &handover.work(3, AFTER));
    handover.pass(3, "b");
    assert_ne!(env.scope(source).files.len(), 0);
    (handover, receipts)
}

/// Old receipts never count for what is read again.
#[test]
fn a_folder_read_as_new_drops_its_receipts() {
    for source in [Source::Claude, Source::Codex] {
        let key = format!("b/1/{}", day(3).unix_timestamp() / 86400);
        let old = json!({"windows":{key:{"revision":3,"answered":true,
            "invalid_build":null,"withheld":true,"folder":null}},
            "generation":1,"state_sha":"","posted_at":0,"destination":""});
        let (handover, receipts) = read_as_new(source, &old);
        let saved = checkpoint::read_json::<upload::UploadAck>(&receipts).unwrap();
        assert!(saved.unwrap_or_default().windows.is_empty());
        handover.env.cleanup();
    }
}

/// Receipts that cannot be read are moved aside with the folder's damaged
/// state.
#[test]
fn unreadable_receipts_are_moved_aside() {
    for source in [Source::Claude, Source::Codex] {
        let handover = Handover::new("receipts-unread", source, Some(1));
        let env = &handover.env;
        let id = env.scope(source).scope_id.clone();
        let receipts = upload::ack_path(&env.state, source, &id);
        fs::create_dir(&receipts).unwrap();
        damage_scope_state(&scope_path(&env.state, source, &id), "bad_manifest");
        append_records(&handover.path, &handover.work(3, AFTER));
        handover.pass(3, "b");
        assert!(!receipts.exists());
        append_records(&handover.path, &handover.work(4, AFTER));
        handover.pass(4, "b");
        assert_ne!(env.scope(source).files.len(), 0);
        handover.env.cleanup();
    }
}
