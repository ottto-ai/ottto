//! Saved sidecar locators respect current read eligibility.
use super::*;
const ORIGINAL: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const SOURCE: SnapshotSource = SnapshotSource::Codex;

#[cfg(unix)]
#[test]
fn matching_locator_under_unavailable_tree_is_rejected_before_resolution() {
    let base = crate::test_scratch::ScratchDir::canonical("saved-locator");
    let old = base.join("old");
    fs::create_dir_all(&old).unwrap();
    let live = base.join(format!("rollout-2026-10-07T10-00-00-{ORIGINAL}.jsonl"));
    fs::write(&live, b"{}\n").unwrap();
    let locator = old.join("alias.jsonl");
    std::os::unix::fs::symlink(&live, &locator).unwrap();
    let mut metadata = CodexTitleMetadata::default();
    metadata.state_threads.insert(
        ORIGINAL.into(),
        CodexStateThread {
            rollout_path: Some(local_index_key(&locator)),
            ..Default::default()
        }
        .into(),
    );
    let matches = |metadata: &CodexTitleMetadata| {
        let mut acc = SnapshotAccumulator::new(SOURCE);
        acc.seed_codex_sidecar_parent(&live, &fs::metadata(&live).unwrap(), metadata);
        acc.codex_path_sidecar_candidates
            .iter()
            .find(|candidate| candidate.identity == ORIGINAL)
            .expect("timestamp-stripped identity with the recorded locator")
            .rollout_file_matches
    };
    assert!(matches(&metadata));
    metadata
        .admission
        .get_or_insert_with(Default::default)
        .exclude_for_test(&old);
    assert!(!matches(&metadata));
}
