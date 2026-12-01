// Compact scan-index writer. Only the whitespace of the saved file changes:
// every reader accepts both the older pretty files and the compact ones, and
// the restart hold admission is measured on the exact bytes the save writes.
// Synthetic fixtures only.
use crate::snapshots::lenient_decode_tests::raw_slot;
use crate::snapshots::*;

/// The shape of a live Claude index: per-file entries, fingerprints and
/// activity.
fn synthetic_index(families: usize) -> ScanIndex {
    let mut index = ScanIndex::default();
    for n in 0..families {
        let root = format!("{n:08x}-0000-4000-8000-{n:012x}");
        let key = format!("/synthetic/projects/p/{root}.jsonl");
        let fingerprint = format!("{n:064x}");
        index
            .files
            .insert(key.clone(), tests::manifest_index_entry(Some(&fingerprint)));
        index
            .file_snapshot_fingerprints
            .insert(key, BTreeSet::from([fingerprint.clone()]));
        index
            .snapshot_activity_at
            .insert(fingerprint.clone(), Some("2026-10-22T00:00:00Z".into()));
        index.accepted_snapshot_fingerprints.insert(fingerprint);
    }
    index
}

fn assert_same_state(actual: &ScanIndex, expected: &ScanIndex, label: &str) {
    assert_eq!(actual.generation, expected.generation, "{label}");
    assert_eq!(actual.files.len(), expected.files.len(), "{label}");
    assert_eq!(
        actual.accepted_snapshot_fingerprints, expected.accepted_snapshot_fingerprints,
        "{label}"
    );
    assert_eq!(
        actual.snapshot_activity_at, expected.snapshot_activity_at,
        "{label}"
    );
}

#[test]
fn pretty_and_compact_serde_keep_the_same_state() {
    // A saved seed carries every save-owned marker, so a public load of
    // either layout settles nothing and re-encodes to the same bytes.
    let scratch = crate::test_scratch::ScratchDir::new("compact-index-readers");
    let index = synthetic_index(8);
    let compact = serde_json::to_vec(&index).unwrap();
    let pretty = serde_json::to_vec_pretty(&index).unwrap();
    assert!(compact.len() < pretty.len());
    for (layout, bytes) in [("pretty", &pretty), ("compact", &compact)] {
        let path = scratch.as_ref().join(format!("{layout}.json"));
        fs::write(&path, bytes).unwrap();
        let decoded: ScanIndex = serde_json::from_slice(bytes).unwrap();
        assert_same_state(&decoded, &index, layout);
        assert!(decoded.decode_holds.is_empty(), "{layout}");
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), compact, "{layout}");
        assert_eq!(&fs::read(&path).unwrap(), bytes);
        let mut unbound = ScanIndex::load(&path).unwrap();
        assert_eq!(
            unbound
                .save(&path)
                .unwrap_err()
                .downcast_ref::<state_v2::Hold>(),
            Some(&state_v2::Hold::ForeignBinding)
        );
        assert_eq!(&fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn held_slots_preserve_raw_lexemes_across_native_save() {
    let seed = synthetic_index(16);
    let bad = serde_json::json!({"unknown": "x".repeat(64 * 1024)});
    for (layout, original) in [
        ("pretty", serde_json::to_string_pretty(&bad).unwrap()),
        ("compact", serde_json::to_string(&bad).unwrap()),
    ] {
        let mut loaded = seed.clone();
        e2_pipeline_scan_fixture::attach_raw_for_test(
            &mut loaded,
            "files",
            "held-opaque",
            &original,
        );
        let native = crate::test_scratch::ScratchDir::canonical("held-layout-native");
        let (session, mut routed) = state_v2::money_test_support::ColdSession::publish(
            scan_index_persistence::Source::Claude,
            &loaded,
            native.as_ref(),
        );
        let restarted = session.save_reload(&mut routed);
        assert!(restarted.decode_holds.same_as(&loaded.decode_holds));
        assert!(restarted.decode_holds_file("held-opaque"), "{layout}");
        assert_eq!(
            restarted.decode_holds.held_bytes(),
            loaded.decode_holds.held_bytes(),
            "{layout}"
        );
        loaded.generation = routed.generation;
        assert_same_state(&restarted, &loaded, layout);
        let saved = serde_json::to_vec(&restarted).unwrap();
        assert_eq!(raw_slot(&saved, "files", "held-opaque"), original);
        assert_eq!(restarted.files.len(), loaded.files.len());
    }
}
