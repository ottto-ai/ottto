//! Native publication replacing an older scan-index file.
use super::*;

/// [format] A bound load ignores old JSON and preserves a DB missing its fence.
#[test]
fn bound_load_replaces_old_root_once_and_holds_if_its_fence_is_lost() {
    let scratch = Scratch::new();
    // Native publication refuses a symlinked ancestor, as a temp dir can be.
    let namespace = fs::canonicalize(&scratch.0).unwrap().join("b".repeat(64));
    fs::create_dir(&namespace).unwrap();
    let root = namespace.join("claude_code-scan-index.json");
    let mut index = ScanIndex::default();
    index.generation = 12;
    let old = serde_json::to_vec(&index).unwrap();
    fs::write(&root, &old).unwrap();
    let loaded = ScanIndex::load(&root).unwrap();
    assert_eq!(loaded.generation, 0);
    let database = root.with_extension("json.v2.sqlite");
    assert!(database.is_file());
    let fence = fs::read(&root).unwrap();
    assert_ne!(fence, old);
    drop(loaded);
    fs::write(&root, &old).unwrap();
    // The first load's commits may still sit in the log, which the hold's
    // session close folds into the file. The baseline is a copy of the store
    // and its log, folded by a completed checkpoint before the hold.
    let copy = scratch.0.join("expected.sqlite");
    fs::copy(&database, &copy).unwrap();
    let log = root.with_extension("json.v2.sqlite-wal");
    if log.exists() {
        fs::copy(&log, scratch.0.join("expected.sqlite-wal")).unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&copy).unwrap();
        let checkpoint: (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(checkpoint, (0, 0, 0), "the checkpoint completed");
    }
    let before = fs::read(&copy).unwrap();
    let error = ScanIndex::load(&root).unwrap_err();
    assert!(format!("{error:#}").contains("state_v2_fence_lost"));
    assert_eq!(fs::read(&root).unwrap(), old);
    assert_eq!(fs::read(&database).unwrap(), before);
}
