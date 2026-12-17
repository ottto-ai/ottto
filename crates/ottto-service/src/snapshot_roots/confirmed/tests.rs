//! Local admission and reader boundaries.
use super::*;
use crate::test_scratch::ScratchDir;
use std::os::unix::fs::symlink;

pub(crate) fn change_roster(support: &Path, source: SnapshotSource) {
    let mut registry = Registry::load(support).unwrap();
    registry.rows.push(Row {
        source,
        id: format!("folder_{}", "a".repeat(32)),
        path: support.join("removed"),
        device: 1,
        inode: 1,
        active: false,
    });
    registry.save(support).unwrap();
}

#[test]
fn missing_invalid_and_unavailable_have_distinct_effects() {
    let dir = ScratchDir::canonical("folder-state");
    let app = SnapshotSource::ClaudeCode;
    let capture = || Scope::capture(&dir, &dir, app);
    let empty = capture().unwrap();
    let mut db = Registry::load(&dir).unwrap();
    let path = dir.join("custom");
    fs::create_dir_all(path.join("projects")).unwrap();
    let id = db.add(&dir, app, &path).unwrap().id;
    assert!(folders::valid_id(app, &id));
    db.save(&dir).unwrap();
    assert!(!empty.current());
    let before = capture().unwrap();
    assert_eq!(before.folders().count(), 1);
    fs::rename(&path, dir.join("moved")).unwrap();
    fs::create_dir_all(path.join("projects")).unwrap();
    assert!(!before.current());
    let after = capture().unwrap();
    assert!(after.incomplete());
    assert_eq!(after.folders().count(), 0);
    db.remove(app, &id).unwrap();
    db.save(&dir).unwrap();
    let stopped = capture().unwrap();
    assert!(!stopped.admits_pin(&path.join("projects/a.jsonl")));
    assert!(stopped.admits_pin(&dir.join("legacy/a.jsonl")));
    assert!(!stopped.incomplete());
    let new = db.add(&dir, app, &path).unwrap().id;
    assert_ne!(id, new);
    assert_eq!(db.remove(app, &id), Err("stale_folder"));
    db.save(&dir).unwrap();
    assert!(!stopped.current());
    fs::write(dir.join(FILE), b"{").unwrap();
    assert!(capture().is_err());
    assert!(Registry::load(&dir).is_err());
    assert!(Scope::capture(&dir, &dir, SnapshotSource::Pi)
        .unwrap()
        .current());
}

#[test]
fn rejects_aliases_containment_and_unsafe_side_inputs() {
    let dir = ScratchDir::canonical("folder-links");
    let mut db = Registry::load(&dir).unwrap();
    let app = SnapshotSource::Codex;
    let path = dir.join("one");
    let tree = path.join("sessions");
    fs::create_dir_all(&tree).unwrap();
    let link = dir.join("alias");
    symlink(&path, &link).unwrap();
    assert_eq!(db.add(&dir, app, &link).err(), Some(LINK));
    let file = path.join("state_5.sqlite");
    symlink(&link, &file).unwrap();
    assert_eq!(db.add(&dir, app, &path).err(), Some(LINK));
    fs::remove_file(file).unwrap();
    db.add(&dir, app, &path).unwrap();
    assert_eq!(db.add(&dir, app, &path).err(), Some("already_covered"));
    fs::create_dir_all(tree.join("sessions")).unwrap();
    assert_eq!(db.add(&dir, app, &tree).err(), Some(SHARED));
    let default = dir.join(".codex");
    fs::create_dir_all(default.join("sessions")).unwrap();
    assert_eq!(db.add(&dir, app, &default).err(), Some("already_covered"));
}

#[test]
fn process_home_survives_stop_and_a_stale_reader_never_recovers_mid_pass() {
    let dir = ScratchDir::canonical("folder-pass");
    let app = SnapshotSource::Codex;
    let home = dir.join("extra");
    let root = home.join("sessions");
    fs::create_dir_all(&root).unwrap();
    let mut db = Registry::load(&dir).unwrap();
    let id = db.add(&dir, app, &home).unwrap().id;
    db.save(&dir).unwrap();
    let pass = Scope::capture(&dir, &dir, app).unwrap();
    db.remove(app, &id).unwrap();
    db.save(&dir).unwrap();
    assert!(!pass.current());
    let stopped = Scope::capture(&dir, &dir, app).unwrap();
    let key = root.join("a.jsonl");
    assert!(!stopped.admits_pin(&key));
    let mut index = crate::snapshots::ScanIndex::default();
    index.admit_folders(app, &stopped, &mut vec![root.clone()]);
    assert!(!index.parked(key.to_str().unwrap()));
    index.admit_folders(app, &stopped, &mut vec![dir.join("other")]);
    assert!(index.parked(key.to_str().unwrap()));
    db.add(&dir, app, &home).unwrap();
    db.save(&dir).unwrap();
    assert!(!pass.current());
}

#[test]
fn companion_commands_have_separate_version_and_redacted_arguments() {
    use ottto_protocol::LocalControlRequest;
    use serde_json::json;
    for (command, extra) in [
        ("transcript_folders_list", json!({"after_id":"sensitive"})),
        ("transcript_folder_add", json!({"path":"sensitive"})),
        ("transcript_folder_remove", json!({"id":"sensitive"})),
    ] {
        let mut value = json!({"request_id":"r","command":command,"protocol_version":16,"client_kind":"companion_app","source":"codex","schema_version":1});
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let request: LocalControlRequest = serde_json::from_value(value.clone()).unwrap();
        assert!(!format!("{request:?}").contains("sensitive"));
        let round: LocalControlRequest =
            serde_json::from_value(serde_json::to_value(&request).unwrap()).unwrap();
        assert_eq!(request, round);
        value["protocol_version"] = json!(15);
        assert!(serde_json::from_value::<LocalControlRequest>(value).is_err());
    }
}

#[test]
fn stopped_home_fences_both_containment_directions_but_permits_exact_reentry() {
    let dir = ScratchDir::canonical("stopped-nesting");
    let outer = dir.join("outer");
    let inner = outer.join("projects/inner");
    fs::create_dir_all(inner.join("projects")).unwrap();
    for (first, other) in [(&outer, &inner), (&inner, &outer)] {
        let mut db = Registry::load(&dir).unwrap();
        let source = SnapshotSource::ClaudeCode;
        let id = db.add(&dir, source, first).unwrap().id;
        db.remove(source, &id).unwrap();
        assert_eq!(db.add(&dir, source, other).err(), Some(SHARED));
        assert_ne!(db.add(&dir, source, first).unwrap().id, id);
    }
}

#[test]
fn watcher_keeps_only_slots_on_slot_failure_and_pi_on_registry_failure() {
    let dir = ScratchDir::canonical("watcher-coverage");
    let source = SnapshotSource::Codex;
    let slot = dir.join("slot/sessions");
    let old = dir.join("old");
    let tree = old.join("sessions");
    fs::create_dir_all(&tree).unwrap();
    let mut db = Registry::load(&dir).unwrap();
    let id = db.add(&dir, source, &old).unwrap().id;
    let prior = vec![(source, slot.clone()), (source, tree.clone())];
    db.remove(source, &id).unwrap();
    let refresh = |prior: &[(SnapshotSource, PathBuf)], registry| {
        super::super::refresh_watches(
            &dir,
            prior,
            Err(anyhow::anyhow!("slot")),
            registry,
            &ottto_core::FileClaudeConfigSlotSettingsStore::default(),
        )
        .unwrap()
    };
    let next = refresh(&prior, Ok(db));
    assert!(next.contains(&(source, slot)));
    assert!(!next.contains(&(source, tree)));
    for old in [&[][..], &prior[..]] {
        let kept = refresh(old, Err(UNKNOWN));
        assert!(old.iter().all(|p| kept.contains(p)));
        assert!(SnapshotSource::Pi
            .default_roots(&dir)
            .iter()
            .all(|path| kept.contains(&(SnapshotSource::Pi, path.clone()))));
    }
}

#[test]
fn broken_claude_slots_do_not_keep_a_removed_codex_watch() {
    let dir = ScratchDir::canonical("watcher-invalid-claude");
    let source = SnapshotSource::Codex;
    let old = dir.join("old");
    let tree = old.join("sessions");
    fs::create_dir_all(&tree).unwrap();
    let mut registry = Registry::load(&dir).unwrap();
    let id = registry.add(&dir, source, &old).unwrap().id;
    registry.remove(source, &id).unwrap();
    let path = dir.join("broken.json");
    fs::write(&path, b"{").unwrap();
    let slots = ottto_core::FileClaudeConfigSlotSettingsStore::new(path);
    assert!(slots.registered_config_dirs().is_err());
    let claude = (SnapshotSource::ClaudeCode, dir.join("slot/projects"));
    let prior = [claude.clone(), (source, tree.clone())];
    let fresh = dir.join("fresh");
    let roots =
        super::super::refresh_watches(&dir, &prior, Ok(vec![fresh.clone()]), Ok(registry), &slots)
            .unwrap();
    assert!(roots.contains(&claude));
    assert!(roots.contains(&(source, fresh.join("sessions"))));
    assert!(!roots.contains(&(source, tree)));
    assert!(SnapshotSource::Pi
        .default_roots(&dir)
        .iter()
        .all(|root| roots.contains(&(SnapshotSource::Pi, root.clone()))));
}
