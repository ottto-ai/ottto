//! Admission follows the registered tree even when a day has no folder label.

use super::*;
use crate::snapshot_roots::folders::{Page, TEST_REGISTRY};
use crate::snapshots::{SnapshotItem, SnapshotSource};

const APP: SnapshotSource = SnapshotSource::ClaudeCode;

fn registered(name: &str) -> (Case, confirmed::Registry, String) {
    let mut c = Case::new(name);
    c.behind();
    c.server.folders = true;
    let home = c.env.root.parent().unwrap();
    let mut registry = confirmed::Registry::load(home).unwrap();
    let id = registry.add(home, APP, &c.env.root).unwrap().id;
    assert!(id.starts_with("folder_"));
    registry.save(home).unwrap();
    (c, registry, id)
}

fn step(c: &mut Case) -> String {
    TEST_REGISTRY.set(Some(c.env.root.parent().unwrap().to_owned()));
    let line = c.step();
    TEST_REGISTRY.set(None);
    line
}

fn capture(c: &mut Case) {
    let home = c.env.root.parent().unwrap();
    c.server.roster = Some(confirmed::Scope::capture(home, home, APP).unwrap());
}

#[test]
fn an_extra_confirmed_folder_repairs_without_a_day_label() {
    let (mut c, _, id) = registered("recount-extra");
    capture(&mut c);
    let home = c.env.root.parent().unwrap();
    let mut page = Page::with_registry(vec![], &[], home, home, APP).unwrap();
    let item = SnapshotItem::default();
    page.observe(std::iter::once(c.path.parent()), &item);
    assert_eq!(page.id(&item), Some(id.as_str()));
    assert_eq!(page.transcript_id(&c.path), None);
    assert!(step(&mut c).contains("repaired=1 watched=0 behind=0 reads=1"));
    assert!(c.server.generation > c.posted);
    assert!(!c.server.posts.is_empty());
    for unit in &c.server.posts {
        assert!(unit.get("config_root_id").is_none());
    }
    c.env.cleanup();
}

#[test]
fn a_removed_registration_blocks_the_returned_file_before_any_probe() {
    let (mut c, mut registry, id) = registered("recount-removed");
    let home = c.env.root.parent().unwrap();
    let moved = home.join("moved");
    fs::rename(&c.env.root, &moved).unwrap();
    registry.remove(APP, &id).unwrap();
    registry.save(home).unwrap();
    fs::rename(moved, &c.env.root).unwrap();
    assert!(c.path.is_file());
    capture(&mut c);
    let bytes = checkpoint::TRANSCRIPT_BYTES.get();
    let line = step(&mut c);
    assert!(line.contains("behind=1 reads=0"));
    assert!(line.contains("tries=0"));
    assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), bytes);
    assert_eq!(
        c.saved()["files"][window_upload::file_key(&c.key)]["tries"],
        0
    );
    assert!(c.server.posts.is_empty());
    c.env.cleanup();
}

#[test]
fn a_broken_registry_or_missing_tree_keeps_the_repair_for_the_next_pass() {
    let (mut c, registry, _) = registered("recount-incomplete");
    let home = c.env.root.parent().unwrap().to_owned();
    let tree = c.path.parent().unwrap().to_owned();
    let moved = home.join("moved");
    c.change(|j, k| {
        j["files"][k]["ended"] = Value::Null;
        j["files"][k]["wait_until"] = Value::Null;
    });
    let saved = c.saved();
    let bytes = checkpoint::TRANSCRIPT_BYTES.get();
    for labels in [true, false] {
        c.server.folders = labels;
        capture(&mut c);
        fs::write(home.join("transcript-folders.json"), b"{").unwrap();
        assert!(step(&mut c).contains("behind=1 reads=0"));
        assert_eq!(c.saved(), saved);
        registry.save(&home).unwrap();
    }
    capture(&mut c);
    fs::rename(&tree, &moved).unwrap();
    // First lose the tree after capture, then start with it missing.
    assert!(step(&mut c).contains("behind=1 reads=0"));
    assert_eq!(c.saved(), saved);
    capture(&mut c);
    assert!(step(&mut c).contains("behind=1 reads=0"));
    assert_eq!(c.saved(), saved);
    assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), bytes);
    assert!(c.server.posts.is_empty());
    fs::rename(moved, tree).unwrap();
    capture(&mut c);
    assert!(step(&mut c).contains("repaired=1"));
    c.env.cleanup();
}

#[test]
fn an_extra_confirmed_folder_recounts_without_a_day_label() {
    let (mut c, _, _) = registered("recount-extra-post");
    c.reset_selection();
    capture(&mut c);
    assert!(step(&mut c).contains("done=1 repaired=0 watched=0 behind=0 reads=1 posts=1"));
    assert_eq!(c.server.marked.len(), 1);
    assert_eq!(c.server.posts.len(), 1);
    for unit in [&c.server.marked[0]["units"][0], &c.server.posts[0]] {
        assert!(unit.get("config_root_id").is_none());
    }
    c.env.cleanup();
}
