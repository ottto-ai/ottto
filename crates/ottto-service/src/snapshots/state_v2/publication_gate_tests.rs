//! Collection admission and same-process publication recovery over synthetic input.
use super::*;
use crate::snapshots::{self as s, ScanIndexLoadOrigin, SnapshotSource};

const SOURCES: [SnapshotSource; 3] = [
    SnapshotSource::ClaudeCode,
    SnapshotSource::Codex,
    SnapshotSource::Pi,
];

fn fixture(source: SnapshotSource) -> tests::Fixture {
    let mut fixture = tests::Fixture::new();
    fixture
        .path
        .set_file_name(format!("{}-test-scan-index.json", source.api_slug()));
    fixture
}

fn ignored_events(rows: &[serde_json::Value]) -> usize {
    rows.iter()
        .filter(|row| {
            row["stage"] == "claude_state_v2" && row["counts"]["latest"]["old_state_ignored"] == 1
        })
        .count()
}

/// [format] Older input at an unpublished route leaves an empty native G0.
#[test]
fn unpublished_routes_publish_empty_and_report_old_names_once() {
    let frozen: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/scan_index/real-shaped-v1.json"
    ))
    .unwrap();
    for source in SOURCES {
        for old in [
            "none",
            "monolithic",
            "sharded",
            "shards-only",
            "baseline-only",
            "baseline-shards-only",
        ] {
            let f = fixture(source);
            let mut retained = None;
            match old {
                "none" => {}
                "monolithic" => {
                    fs::write(&f.path, serde_json::to_vec(&frozen["logical"]).unwrap()).unwrap()
                }
                "sharded" | "shards-only" => {
                    if old == "sharded" {
                        fs::write(&f.path, frozen["root"].as_str().unwrap()).unwrap();
                    }
                    let shards = fence::sibling(&f.path, ".shards");
                    fs::create_dir(&shards).unwrap();
                    let name = frozen["payloads"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .next()
                        .unwrap();
                    retained = Some(shards.join(name));
                }
                "baseline-only" => retained = Some(fence::sibling(&f.path, ".v1-readonly")),
                "baseline-shards-only" => {
                    let shards = fence::sibling(&f.path, ".v1-readonly.shards");
                    fs::create_dir(&shards).unwrap();
                    retained = Some(shards.join("metadata.json"));
                }
                _ => unreachable!(),
            }
            if let Some(path) = &retained {
                fs::write(path, b"unreadable graph bytes").unwrap();
            }

            let ((index, origin), events) = crate::local_resource_diagnostics::capture(|| {
                ScanIndex::load_for_snapshot_source_with_origin(&f.path, source).unwrap()
            });
            assert_eq!(origin, ScanIndexLoadOrigin::Missing, "{source:?} {old}");
            assert_eq!(index.generation, 0);
            assert!(index.v2().persistence_v2.is_some());
            assert!(index.files.is_empty());
            assert!(index.accepted_snapshot_fingerprints.is_empty());
            assert_eq!(ignored_events(&events), usize::from(old != "none"));
            let fence = fs::read(&f.path).unwrap();
            drop(index);
            cold_close_for_test(&f.path).unwrap();

            let ((index, origin), events) = crate::local_resource_diagnostics::capture(|| {
                ScanIndex::load_for_snapshot_source_with_origin(&f.path, source).unwrap()
            });
            assert_eq!(origin, ScanIndexLoadOrigin::Loaded);
            assert_eq!(index.generation, 0);
            assert!(origin.is_fresh(&index));
            assert_eq!(
                fs::read(&f.path).unwrap(),
                fence,
                "the same identity reopens"
            );
            assert_eq!(ignored_events(&events), 0);
            if let Some(path) = &retained {
                assert_eq!(fs::read(path).unwrap(), b"unreadable graph bytes");
            }
        }
    }
}

/// [format] Retrying an interrupted fresh publication observes native custody
/// and admits the first save, in the same process and following a restart.
#[test]
fn interrupted_fresh_publication_recovers_and_keeps_the_first_save() {
    for source in SOURCES {
        for restart in [false, true] {
            let f = fixture(source);
            let input = br#"{"files":{},"generation":42,"historical_replay_generation":"old"}"#;
            fs::write(&f.path, input).unwrap();
            fence::FAIL_BEFORE_RENAME.set(true);
            let (error, events) = crate::local_resource_diagnostics::capture(|| {
                ScanIndex::load_for_snapshot_source_with_origin(&f.path, source).unwrap_err()
            });
            assert_eq!(error.downcast_ref::<Hold>(), Some(&Hold::ReloadRequired));
            assert_eq!(ignored_events(&events), 0);
            assert_eq!(fs::read(&f.path).unwrap(), input);
            assert!(published(&f.path).unwrap(), "custody remains latched");
            let staged_fence = fs::read(fence::sibling(&f.path, ".v2-fence.tmp")).unwrap();
            if restart {
                cold_close_for_test(&f.path).unwrap();
            }
            let ((mut index, origin), events) = crate::local_resource_diagnostics::capture(|| {
                ScanIndex::load_for_snapshot_source_with_origin(&f.path, source).unwrap()
            });
            assert_eq!(origin, ScanIndexLoadOrigin::Missing);
            assert_eq!(index.generation, 0);
            assert!(index.historical_replay_generation.is_none());
            assert_eq!(ignored_events(&events), 1);
            assert_eq!(staged_fence == fs::read(&f.path).unwrap(), !restart);

            index.historical_replay_generation = Some("saved-replay".into());
            index.save(&f.path).unwrap();
            assert_eq!(index.generation, 1);
            drop(index);
            cold_close_for_test(&f.path).unwrap();
            let (index, origin) =
                ScanIndex::load_for_snapshot_source_with_origin(&f.path, source).unwrap();
            assert_eq!(origin, ScanIndexLoadOrigin::Loaded);
            assert!(!origin.is_fresh(&index), "a saved route is no longer fresh");
            assert_eq!(
                index.historical_replay_generation.as_deref(),
                Some("saved-replay")
            );
        }
    }
}

/// [format] Final DB evidence requires a valid fence, even with a pending
/// in-process publication that could otherwise rename its staged fence.
#[test]
fn final_database_without_valid_fence_holds_before_staged_resume() {
    for source in SOURCES {
        for bad_fence in [
            None,
            Some(b"older root".as_slice()),
            Some(br#"{"schema_version":4"#.as_slice()),
        ] {
            let f = fixture(source);
            fence::FAIL_BEFORE_RENAME.set(true);
            assert_eq!(
                ScanIndex::load_for_snapshot_source_with_origin(&f.path, source)
                    .unwrap_err()
                    .downcast_ref::<Hold>(),
                Some(&Hold::ReloadRequired)
            );
            let staged = fence::sibling(&f.path, ".v2.sqlite.import");
            let final_db = fence::sibling(&f.path, ".v2.sqlite");
            fs::copy(&staged, &final_db).unwrap();
            let before = fs::read(&final_db).unwrap();
            if let Some(bytes) = bad_fence {
                fs::write(&f.path, bytes).unwrap();
            }
            for restart in [false, true] {
                if restart {
                    cold_close_for_test(&f.path).unwrap();
                }
                let (error, events) = crate::local_resource_diagnostics::capture(|| {
                    ScanIndex::load_for_snapshot_source_with_origin(&f.path, source).unwrap_err()
                });
                assert_eq!(error.downcast_ref::<Hold>(), Some(&Hold::FenceLost));
                assert_eq!(ignored_events(&events), 0);
                assert_eq!(fs::read(&final_db).unwrap(), before);
                assert_eq!(fs::read(&f.path).ok().as_deref(), bad_fence);
                assert!(staged.exists());
                assert!(fence::sibling(&f.path, ".v2-fence.tmp").exists());
            }
        }
    }
}

#[test]
fn claude_raw_hold_survives_a_native_save_and_cold_reload() {
    let f = fixture(SnapshotSource::ClaudeCode);
    let held = s::lenient_decode::read(
        std::io::Cursor::new(
            br#"{"schema_version":2,"accepted_snapshot_fingerprint_ledger_version":2,"files":{"opaque":{"size_bytes":[]}}}"#,
        ),
        "cas",
        "unattributed",
    )
    .unwrap();
    assert!(!held.decode_holds.is_empty());
    let raw: Vec<_> = held
        .decode_holds
        .v2_entries()
        .map(|(field, key, bytes, _, _)| (field.to_owned(), key.to_owned(), bytes.to_vec()))
        .collect();
    // Raw holds are admitted custody, not new damage introduced after the
    // pass adopted a clean baseline. Seed that custody through the mapper.
    let mut index = s::e2_pipeline_scan_fixture::seed_index_for_test(&held, &f.path);
    index.save(&f.path).unwrap();
    drop(index);
    cold_close_for_test(&f.path).unwrap();
    let (index, _) =
        ScanIndex::load_for_snapshot_source_with_origin(&f.path, SnapshotSource::ClaudeCode)
            .unwrap();
    let restored: Vec<_> = index
        .decode_holds
        .v2_entries()
        .map(|(field, key, bytes, _, _)| (field.to_owned(), key.to_owned(), bytes.to_vec()))
        .collect();
    assert_eq!(restored, raw);
}

#[test]
fn unbound_load_cannot_save_and_unadopted_bound_graph_requires_reload() {
    let f = fixture(SnapshotSource::ClaudeCode);
    let unbound = f.support.join("unbound.json");
    let input = serde_json::to_vec(&ScanIndex::default()).unwrap();
    fs::write(&unbound, &input).unwrap();
    let mut index = ScanIndex::load(&unbound).unwrap();
    assert_eq!(
        index.save(&unbound).unwrap_err().downcast_ref::<Hold>(),
        Some(&Hold::ForeignBinding)
    );
    assert_eq!(fs::read(&unbound).unwrap(), input);
    assert_eq!(
        index.save(&f.path).unwrap_err().downcast_ref::<Hold>(),
        Some(&Hold::ReloadRequired)
    );
    assert!(!f.path.exists());
}
