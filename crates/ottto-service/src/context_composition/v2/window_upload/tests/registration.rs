//! A day receipt can outlive the registration that labelled a session.
use super::*;
use crate::snapshot_roots::{
    confirmed::Registry,
    folders::{codex_folders, Page},
};
use crate::snapshots::{SnapshotItem, SnapshotSource};

#[test]
fn delayed_day_keeps_legacy_receipts_and_never_serializes_a_registration_id() {
    let dir = ScratchDir::canonical("day-registration");
    let app = SnapshotSource::Codex;
    let home = dir.join("extra");
    let tree = home.join("sessions");
    let slot = format!("codex_slot_{}", "a".repeat(32));
    // Every projection retries the same checkpoint, including its random generation.
    let (index, state) = counted();
    let project = |page: Page, file: &Path, old: UploadAck| {
        let sender = Sender {
            start: None,
            gate: &index.gate,
            build: "test",
            folders: Some(page),
        };
        let mut stage = Projections {
            first_day: None,
            prior: old.windows,
            sequence: 12,
            bad_days: BTreeSet::new(),
            owner_conflict: false,
            held_days: BTreeMap::new(),
            delivery: Delivery::default(),
        };
        stage.stage(
            &sender,
            (0, &state.counts[0], false, false),
            file,
            KEY,
            &info(),
            &mut SourceStats::default(),
        );
        assert!(!stage.delivery.queue.is_empty());
        stage.delivery.ack
    };
    let page = || {
        let folders = codex_folders(&dir, std::iter::once(Ok((slot.clone(), dir.join("slot")))))
            .collect::<anyhow::Result<Vec<_>>>()
            .unwrap();
        Page::with_registry(folders, &[], &dir, &dir, app).unwrap()
    };
    let files = [
        dir.join(".codex/sessions"),
        dir.join("slot/sessions"),
        tree.clone(),
    ];
    let baseline = files
        .each_ref()
        .map(|root| project(page(), &root.join(KEY), UploadAck::default()));
    for (ack, label) in baseline
        .iter()
        .zip([Some("default"), Some(slot.as_str()), None])
    {
        let receipt = ack.windows.values().next().unwrap();
        for piece in &receipt.frozen {
            let unit: Value = serde_json::from_str(piece.get()).unwrap();
            assert_eq!(
                unit.get("config_root_id").map(|v| v.as_str().unwrap()),
                label
            );
        }
    }
    let verify = |expected: Option<&str>| {
        let mut captured = page();
        let item = SnapshotItem::default();
        captured.observe(std::iter::once(Some(tree.as_path())), &item);
        assert_eq!(captured.id(&item), expected);
        for (root, prior) in files.iter().zip(&baseline) {
            let path = root.join(KEY);
            for old in [UploadAck::default(), prior.clone()] {
                let next = project(page(), &path, old);
                assert_eq!(
                    serde_json::to_vec(&next).unwrap(),
                    serde_json::to_vec(prior).unwrap()
                );
            }
        }
    };
    fs::create_dir_all(&tree).unwrap();
    let mut registry = Registry::load(&dir).unwrap();
    let first = registry.add(&dir, app, &home).unwrap().id;
    registry.save(&dir).unwrap();
    verify(Some(&first));
    fs::rename(&home, dir.join("moved")).unwrap();
    registry.remove(app, &first).unwrap();
    registry.save(&dir).unwrap();
    fs::rename(dir.join("moved"), &home).unwrap();
    let next = registry.add(&dir, app, &home).unwrap().id;
    assert_ne!(first, next);
    registry.save(&dir).unwrap();
    verify(Some(&next));
    fs::write(dir.join("transcript-folders.json"), b"{").unwrap();
    verify(None);
}

/// [behaviour] A saved day of a stopped folder's file waits, owed with its
/// receipt and shard, and goes once the folder sends again.
#[test]
fn stopped_day_waits_owed_and_goes_after_start() {
    let (index, state) = counted();
    let sender = Sender {
        start: None,
        gate: &index.gate,
        build: "test",
        folders: None,
    };
    let stage = |prior: BTreeMap<String, Receipt>, stopped: bool| {
        let mut stage = Projections {
            first_day: None,
            prior,
            sequence: 12,
            bad_days: BTreeSet::new(),
            owner_conflict: false,
            held_days: BTreeMap::new(),
            delivery: Delivery::default(),
        };
        stage.stage(
            &sender,
            (0, &state.counts[0], false, stopped),
            Path::new(KEY),
            KEY,
            &info(),
            &mut SourceStats::default(),
        );
        stage
    };
    let held = stage(BTreeMap::new(), true);
    assert!(held.delivery.queue.is_empty());
    assert!(!held.held_days.is_empty());
    assert!(held
        .held_days
        .keys()
        .all(|id| held.delivery.ack.windows[id].shard.is_some()));
    let started = stage(held.delivery.ack.windows.clone(), false);
    assert!(!started.delivery.queue.is_empty());
}
