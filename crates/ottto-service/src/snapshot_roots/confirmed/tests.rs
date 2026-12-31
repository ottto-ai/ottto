//! Local admission and reader boundaries.
use super::*;
use crate::test_scratch::ScratchDir;
use std::os::unix::fs::symlink;

thread_local! {
    pub(crate) static SAVES: Cell<usize> = const { Cell::new(0) };
}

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
        (
            "transcript_folder_set_stopped",
            json!({"id":"sensitive","stopped":true}),
        ),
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

/// [money] A stopped row is saved only when true and changes `current`. The
/// session scan keeps its tree; every other reader drops it, also through a
/// root that links into it. Start restores the registry bytes.
#[test]
fn stopped_folder_stays_in_the_scan_and_leaves_other_readers() {
    let dir = ScratchDir::canonical("folder-stopped");
    let app = SnapshotSource::ClaudeCode;
    let mut db = Registry::load(&dir).unwrap();
    let path = dir.join("custom");
    let tree = path.join("projects");
    fs::create_dir_all(&tree).unwrap();
    db.add(&dir, app, &path).unwrap();
    db.save(&dir).unwrap();
    let sending_bytes = fs::read(dir.join(FILE)).unwrap();
    assert!(!String::from_utf8_lossy(&sending_bytes).contains("\"stopped\""));
    let before = Scope::capture(&dir, &dir, app).unwrap();
    db.rows[0].stopped = true;
    db.save(&dir).unwrap();
    assert!(!before.current());

    let linked = dir.join("linked");
    std::os::unix::fs::symlink(&path, &linked).unwrap();
    let scan = Scope::capture(&dir, &dir, app).unwrap();
    assert!(scan.current() && scan.stops(&tree.join("session.jsonl")));
    assert!(!scan.stops(&linked.join("projects")));
    assert!(scan.stops_root(&linked.join("projects")));
    assert_eq!(scan.folders().count(), 1);
    let mut roots = vec![tree.clone()];
    scan.append(&mut roots);
    assert_eq!(roots, std::slice::from_ref(&tree));

    let readers = Scope::capture(&dir, &dir, app).unwrap().sending();
    assert_eq!(readers.registrations().count(), 0);
    assert!(readers.registration(&tree).is_none());
    let mut roots = vec![dir.join("default"), linked.join("projects"), tree.clone()];
    readers.append(&mut roots);
    assert_eq!(roots, [dir.join("default")]);

    db.rows[0].stopped = false;
    db.save(&dir).unwrap();
    assert_eq!(fs::read(dir.join(FILE)).unwrap(), sending_bytes);
    let started = Scope::capture(&dir, &dir, app).unwrap().sending();
    assert_eq!(started.folders().count(), 1);
}

#[test]
fn recognition_saves_only_new_marked_homes_together() {
    for (source, prefix, tree, marker, container, broken) in [
        (
            SnapshotSource::ClaudeCode,
            ".claude",
            "projects",
            "settings.json",
            ".ccswap/accounts",
            ".ccam/accounts",
        ),
        (
            SnapshotSource::Codex,
            ".codex",
            "archived_sessions",
            "config.toml",
            ".cxs/accounts",
            "Library/Application Support/codex-profile-switcher/profiles",
        ),
    ] {
        let home = ScratchDir::canonical("recognition");
        let mark = |name: &str| {
            let path = home.join(name);
            fs::create_dir_all(path.join(tree)).unwrap();
            fs::write(path.join(marker), []).unwrap();
            path
        };
        let support = mark(&format!("{prefix}-support"));
        mark(prefix);
        mark(".claude-swap-backup");
        let known = mark(&format!("{prefix}-known"));
        let mut db = Registry::load(&support).unwrap();
        db.add(&home, source, &known).unwrap();
        db.rows[0].stopped = true;
        let original = db.rows[0].clone();
        db.save(&support).unwrap();
        let first = mark(&format!("{prefix}-work"));
        let second = mark(&format!("{container}/personal"));
        let unmarked = mark(&format!("{prefix}-empty"));
        fs::remove_file(unmarked.join(marker)).unwrap();
        symlink(&first, home.join(format!("{prefix}-link"))).unwrap();
        let linked = mark(&format!("{prefix}-linked-marker"));
        fs::remove_file(linked.join(marker)).unwrap();
        symlink(first.join(marker), linked.join(marker)).unwrap();
        let broken = home.join(broken);
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(&broken).unwrap();
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o000)).unwrap();
        let before = SAVES.get();
        assert!(db.recognize(&support, &home, source, &[]));
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o700)).unwrap();
        let mut saved = Registry::load(&support).unwrap();
        assert!(saved.rows[0] == original);
        let added: Vec<_> = saved.rows[1..]
            .iter()
            .map(|r| (&r.path, r.stopped))
            .collect();
        let mut expected = [(&first, false), (&second, false)];
        expected.sort();
        assert_eq!(added, expected);
        assert!(!saved.recognize(&support, &home, source, &[]));
        assert_eq!(SAVES.get() - before, 1);
        mark(&format!("{prefix}-later"));
        let old = saved.rows.clone();
        assert!(!saved.recognize(&support.join(FILE), &home, source, &[]));
        assert!(saved.rows == old);
    }
}

#[test]
fn codex_recognition_skips_a_copy_even_at_another_depth() {
    let home = ScratchDir::canonical("recognition-copy");
    let support = home.join("support");
    let source = SnapshotSource::Codex;
    for (dir, name) in [
        (".codex", "sessions/2026/01/a.jsonl"),
        (".codex-copy", "archived_sessions/a.jsonl.zst"),
        (".codex-linked-copy", "sessions/c.jsonl"),
        (".codex-old", "sessions/2026/02/b.jsonl.zst"),
        (".codex-work", "sessions/b.jsonl"),
        ("current", "sessions/recent.jsonl.zst"),
        (".codex-current-copy", "sessions/recent.jsonl"),
        (".codex-new", "sessions/unique.jsonl"),
    ] {
        let file = home.join(dir).join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, []).unwrap();
        fs::write(home.join(dir).join("config.toml"), []).unwrap();
    }
    let relocated = home.join("archive");
    fs::create_dir(&relocated).unwrap();
    fs::write(relocated.join("c.jsonl"), []).unwrap();
    symlink(relocated, home.join(".codex/archived_sessions")).unwrap();
    let mut db = Registry::load(&support).unwrap();
    assert!(db.recognize(&support, &home, source, &[home.join("current")]));
    assert_eq!(db.rows.len(), 1);
    assert_eq!(db.rows[0].path, home.join(".codex-new"));
}
