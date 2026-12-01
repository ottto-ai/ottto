//! Upload-progress saves commit a progress page only when a row changed, and
//! a stale writer never overwrites the owner's rows. Offline; no installed
//! state or providers.
use super::*;
use crate::snapshots::state_v2::take_progress_pages_for_test;

struct Fixture {
    _scratch: crate::test_scratch::ScratchDir,
    path: PathBuf,
    progress: SnapshotUploadProgress,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let scratch = crate::test_scratch::ScratchDir::canonical(&format!("progress-{name}"));
        let index_path = scratch.join("codex-scan-index.json");
        let path = snapshot_upload_progress_path(&index_path);
        let mut progress = SnapshotUploadProgress::new(
            format!("{:064x}", 99),
            snapshot_quarantine_witness(SnapshotSource::Codex),
        );
        progress
            .accepted_cache_heads
            .insert(cache_session_key("s0"), "a".repeat(64));
        Self {
            _scratch: scratch,
            path,
            progress,
        }
    }

    fn load(&self) -> SnapshotUploadProgress {
        SnapshotUploadProgress::load_fixture(
            &self.path,
            &self.progress.destination_namespace_hash,
            snapshot_quarantine_witness(SnapshotSource::Codex),
        )
        .unwrap()
    }
}

/// [behaviour] A batch persist or pass end whose rows all match the committed
/// page commits nothing and claims no generation; the rows still load.
#[test]
fn unchanged_pass_commits_no_progress_page() {
    let mut f = Fixture::new("unchanged");
    f.progress.save_fixture(&f.path).unwrap();
    // A batch persist that changed the ledger commits it.
    f.progress
        .accepted_cache_heads
        .insert(cache_session_key("s1"), "b".repeat(64));
    f.progress.save_fixture(&f.path).unwrap();
    let generation = f.progress.generation;
    // Unchanged batch persist and pass end.
    take_progress_pages_for_test();
    f.progress.save_fixture(&f.path).unwrap();
    f.progress.finish_cycle_fixture(&f.path).unwrap();
    let pages = take_progress_pages_for_test();
    assert_eq!(
        (pages.committed, pages.unchanged),
        (0, 2),
        "no progress page committed"
    );
    assert_eq!(f.progress.generation, generation, "no generation claimed");
    let restored = f.load();
    assert_eq!(restored.generation, generation);
    assert_eq!(
        restored.accepted_cache_heads,
        f.progress.accepted_cache_heads
    );
}

/// [behaviour] A changed save after an unchanged one commits the next
/// generation. A stale writer never overwrites the owner's rows: unchanged it
/// commits nothing, changed it is refused.
#[test]
fn changed_save_after_skip_commits_next_generation_and_keeps_cas() {
    let mut f = Fixture::new("changed");
    f.progress.save_fixture(&f.path).unwrap();
    let mut stale = f.load();
    f.progress.save_fixture(&f.path).unwrap();
    assert_eq!(f.progress.generation, 1, "skipped save claims nothing");

    f.progress
        .accepted_cache_heads
        .insert(cache_session_key("s1"), "b".repeat(64));
    f.progress.save_fixture(&f.path).unwrap();
    assert_eq!(f.progress.generation, 2, "changed save after a skip");
    let saved = f.load();
    assert_eq!(saved.generation, 2);
    assert_eq!(saved.accepted_cache_heads, f.progress.accepted_cache_heads);

    // The owner keeps going: skip again, then change again.
    f.progress.finish_cycle_fixture(&f.path).unwrap();
    assert_eq!(f.progress.generation, 2);
    f.progress
        .accepted_cache_heads
        .insert(cache_session_key("s3"), "d".repeat(64));
    f.progress.finish_cycle_fixture(&f.path).unwrap();
    assert_eq!(f.progress.generation, 3);
    let restored = f.load();
    assert_eq!(restored.generation, 3);
    assert_eq!(
        restored.accepted_cache_heads,
        f.progress.accepted_cache_heads
    );

    stale
        .save_fixture(&f.path)
        .expect("an unchanged stale writer commits nothing");
    stale
        .accepted_cache_heads
        .insert(cache_session_key("s2"), "c".repeat(64));
    stale
        .save_fixture(&f.path)
        .expect_err("changed stale writer is refused");
    assert_eq!(stale.generation, 1);
    let after = f.load();
    assert_eq!(after.generation, 3, "the owner's rows stand");
    assert_eq!(after.accepted_cache_heads, f.progress.accepted_cache_heads);
}
