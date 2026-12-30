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
        stopped: false,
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
    assert_eq!(db.remove(app, &id), Err("folder_present"));
    fs::rename(&path, dir.join("moved")).unwrap();
    assert_eq!(db.add(&dir, app, &dir.join("moved")).err(), Some(SHARED));
    assert!(capture().unwrap().incomplete());
    assert!(db.rows[0].require_missing().is_ok());
    fs::create_dir_all(path.join("projects")).unwrap();
    assert!(before.current());
    assert_eq!(capture().unwrap().folders().next().unwrap().id, id);
    fs::remove_dir_all(&path).unwrap();
    db.remove(app, &id).unwrap();
    db.save(&dir).unwrap();
    assert!(!before.current());
    let new = db.add(&dir, app, &dir.join("moved")).unwrap().id;
    assert_ne!(new, id);
    assert_eq!(db.remove(app, &id), Err("stale_folder"));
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
fn present_links_and_uncheckable_paths_cannot_be_removed() {
    let dir = ScratchDir::canonical("folder-pass");
    let app = SnapshotSource::Codex;
    let parent = dir.join("parent");
    let home = parent.join("extra");
    fs::create_dir_all(home.join("sessions")).unwrap();
    let mut db = Registry::load(&dir).unwrap();
    let id = db.add(&dir, app, &home.join(".")).unwrap().id;
    db.save(&dir).unwrap();
    let pass = Scope::capture(&dir, &dir, app).unwrap();
    fs::remove_dir_all(&home).unwrap();
    symlink(dir.join("gone"), &home).unwrap();
    assert_eq!(db.remove(app, &id), Err("folder_present"));
    assert!(!Scope::capture(&dir, &dir, app)
        .unwrap()
        .admits_pin(&[], &home.join("sessions/f.jsonl")));
    fs::remove_dir_all(&parent).unwrap();
    fs::write(&parent, b"x").unwrap();
    assert_eq!(db.remove(app, &id), Err("not_permitted"));
    fs::remove_file(&parent).unwrap();
    db.remove(app, &id).unwrap();
    db.save(&dir).unwrap();
    assert!(!pass.current());
    assert!(Registry::load(&dir).unwrap().rows.is_empty());
    fs::create_dir_all(home.join("sessions")).unwrap();
    let mut roots = vec![home.join("sessions")];
    crate::snapshots::ScanIndex::default().admit_folders(
        app,
        &Scope::capture(&dir, &dir, app).unwrap(),
        &mut roots,
    );
    assert_eq!(roots, [home.join("sessions")]);
    let empty = Scope::capture(&dir, &dir, app).unwrap();
    let pin = home.join("sessions/f.jsonl");
    assert!(!empty.admits_pin(&[], &pin));
    assert!(empty.admits_pin(&roots, &pin));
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
fn watcher_keeps_only_slots_on_slot_failure_and_pi_on_registry_failure() {
    let dir = ScratchDir::canonical("watcher-coverage");
    let source = SnapshotSource::Codex;
    let slot = dir.join("slot/sessions");
    let old = dir.join("old");
    let tree = old.join("sessions");
    fs::create_dir_all(&tree).unwrap();
    let mut db = Registry::load(&dir).unwrap();
    let id = db.add(&dir, source, &old).unwrap().id;
    let prior = vec![
        (source, slot.clone()),
        (
            SnapshotSource::Pi,
            SnapshotSource::Pi.default_roots(&dir).remove(0),
        ),
        (source, tree.clone()),
    ];
    fs::remove_dir_all(&old).unwrap();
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
    db.save(&dir).unwrap();
    let next = refresh(&prior, Registry::load(&dir));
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
    fs::remove_dir_all(&old).unwrap();
    registry.remove(source, &id).unwrap();
    registry.save(&dir).unwrap();
    let path = dir.join("broken.json");
    fs::write(&path, b"{").unwrap();
    let slots = ottto_core::FileClaudeConfigSlotSettingsStore::new(path);
    assert!(slots.registered_config_dirs().is_err());
    let claude = (SnapshotSource::ClaudeCode, dir.join("slot/projects"));
    let prior = [
        claude.clone(),
        (SnapshotSource::Pi, dir.join("pi")),
        (source, tree.clone()),
    ];
    let fresh = dir.join("fresh");
    let roots = super::super::refresh_watches(
        &dir,
        &prior,
        Ok(vec![fresh.clone()]),
        Registry::load(&dir),
        &slots,
    )
    .unwrap();
    assert!(roots.contains(&claude));
    assert!(roots.contains(&(source, fresh.join("sessions"))));
    assert!(!roots.contains(&(source, tree)));
    assert!(SnapshotSource::Pi
        .default_roots(&dir)
        .iter()
        .all(|root| roots.contains(&(SnapshotSource::Pi, root.clone()))));
}

/// A stopped row is saved last and only when true, changes `current`, stays
/// in the session scan's scope and is left out of every other reader's view,
/// even when a process also supplied its tree. Start restores the bytes.
#[test]
fn stopped_folder_stays_in_the_scan_and_leaves_other_readers() {
    let dir = ScratchDir::canonical("folder-stopped");
    let app = SnapshotSource::ClaudeCode;
    let mut db = Registry::load(&dir).unwrap();
    let path = dir.join("custom");
    fs::create_dir_all(path.join("projects")).unwrap();
    db.add(&dir, app, &path).unwrap();
    db.save(&dir).unwrap();
    let sending_bytes = fs::read(dir.join(FILE)).unwrap();
    assert!(!String::from_utf8_lossy(&sending_bytes).contains("\"stopped\""));
    let before = Scope::capture(&dir, &dir, app).unwrap();
    assert!(!before.any_stopped());

    db.rows[0].stopped = true;
    db.save(&dir).unwrap();
    let text = fs::read_to_string(dir.join(FILE)).unwrap();
    assert!(text.find("\"stopped\"").unwrap() > text.find("\"inode\"").unwrap());
    assert!(!before.current());
    assert!(Registry::load(&dir).unwrap().rows[0].stopped);

    let scan = Scope::capture(&dir, &dir, app).unwrap();
    assert!(scan.any_stopped() && scan.current());
    let tree = scan.stopped_trees().next().unwrap().clone();
    assert!(scan.stops(&tree.join("session.jsonl")));
    assert_eq!(scan.folders().count(), 1);
    assert!(scan.registration(&tree).is_some());
    let mut roots = vec![tree.clone()];
    scan.append(&mut roots);
    assert_eq!(roots, std::slice::from_ref(&tree));

    let readers = Scope::capture(&dir, &dir, app).unwrap().sending();
    assert!(readers.current());
    assert_eq!(readers.folders().count(), 0);
    assert_eq!(readers.registrations().count(), 0);
    assert!(readers.registration(&tree).is_none());
    let mut roots = vec![dir.join("default"), tree.clone()];
    readers.append(&mut roots);
    assert_eq!(roots, [dir.join("default")]);

    db.rows[0].stopped = false;
    db.save(&dir).unwrap();
    assert!(!readers.current());
    assert_eq!(fs::read(dir.join(FILE)).unwrap(), sending_bytes);
    let started = Scope::capture(&dir, &dir, app).unwrap().sending();
    assert_eq!(started.folders().count(), 1);
}
