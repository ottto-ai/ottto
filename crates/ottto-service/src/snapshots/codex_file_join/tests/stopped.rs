//! Stored owner protection survives a change in transcript admission.
use super::*;
use crate::snapshot_roots::confirmed::{Registry, Scope};
use crate::snapshots::e2_pipeline_scan_fixture::{attach_raw_for_test, seed_index_for_test};

#[test]
fn stopped_history_guards_matching_owner_or_all_when_opaque_after_reload() {
    let source = SnapshotSource::Codex;
    let original = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let unrelated = "ffffffff-1111-4111-8111-ffffffffffff";
    for opaque in [false, true] {
        let scratch = crate::test_scratch::ScratchDir::canonical("stopped-owner");
        let old = scratch.join("old");
        let key = local_index_key(&old.join("sessions/previous.jsonl"));
        fs::create_dir_all(old.join("sessions")).unwrap();
        let mut registry = Registry::load(&scratch).unwrap();
        let id = registry.add(&scratch, source, &old).unwrap().id;
        registry.remove(source, &id).unwrap();
        registry.save(&scratch).unwrap();
        let mut seed = ScanIndex::default();
        let owner = if opaque {
            "invalid".to_string()
        } else {
            codex_protected_owner(original)
        };
        attach_raw_for_test(
            &mut seed,
            "files",
            &key,
            &json!({"size_bytes":[],"codex_protected_owner":owner}).to_string(),
        );
        let path = scratch.join("codex-index.json");
        let mut seed = seed_index_for_test(&seed, &path);
        seed.save(&path).unwrap();
        drop(seed);
        let mut prior = ScanIndex::load(&path).unwrap();
        let live = scratch.join("live");
        fs::create_dir_all(live.join("sessions")).unwrap();
        for (name, session) in [("match", original), ("other", unrelated)] {
            let body = member(session, name, 100, 100)
                .iter()
                .map(|r| r.to_string() + "\n")
                .collect::<String>();
            fs::write(live.join(format!("sessions/{name}.jsonl")), body).unwrap();
        }
        let scope = Scope::capture(&scratch, &scratch, source).unwrap();
        prior.admit_folders(source, &scope, &mut vec![live.join("sessions")]);
        assert!(prior.parked(&key));
        let (mut next, mut result) = scan(&live, prior, 3);
        finalize_scan_after_policy(source, &mut result, &mut next);
        result.finish_codex_capture_boundary(&mut next);
        assert!(next.decode_holds_file(&key));
        assert_eq!(result.snapshots.len(), usize::from(!opaque));
        assert!(result
            .snapshots
            .iter()
            .all(|s| s.source_session_id == unrelated));
        assert_eq!(
            result.ownership_incomplete_file_count,
            if opaque { 2 } else { 1 }
        );
    }
}
