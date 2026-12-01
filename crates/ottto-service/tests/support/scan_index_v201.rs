//! Frozen 0.1.201 controls and the current bound-store custody boundary.
use super::*;
#[test]
fn historical_decisions_remain_guarded_in_the_integrated_production_decoder() {
    let frozen: Value = serde_json::from_str(include_str!(
        "../fixtures/scan_index/v0.1.201-decisions.json"
    ))
    .unwrap();
    assert_eq!(frozen["commit"], "f174d111fbcdfb0ab9c2abeb299c12d50b435c29");
    let scan_index = include_str!("../../src/snapshots/scan_index.rs");
    let scan_index_entry = include_str!("../../src/snapshots/scan_index/entry.rs");
    let scan_index_load = include_str!("../../src/snapshots/scan_index/load.rs");
    assert!(scan_index.contains("pub struct ScanIndex {"));
    assert!(scan_index_entry.contains("pub struct ScanIndexEntry {"));
    let mut retired = 0;
    for snippet in frozen["snippets"].as_array().unwrap() {
        let text = snippet["text"].as_str().unwrap();
        if retired_load_decision(text) {
            retired += 1;
            continue;
        }
        let source = match snippet["file"].as_str().unwrap() {
            "crates/ottto-service/src/snapshots.rs" => scan_index_load,
            "crates/ottto-service/src/snapshots/scan_index.rs" => scan_index,
            "crates/ottto-service/src/snapshots/scan_index/entry.rs" => scan_index_entry,
            "crates/ottto-service/src/snapshots/lenient_decode.rs" => {
                include_str!("../../src/snapshots/lenient_decode.rs")
            }
            _ => panic!("unrecognized frozen source"),
        };
        assert_integrated_decision(source, text);
    }
    assert_eq!(
        retired, 3,
        "the historical file has three retired load decisions"
    );
}
#[test]
fn detached_decoder_preserves_missing_renamed_syntax_and_version_behavior() {
    use ottto_service::snapshots::ScanIndex;
    let s = Scratch::new();
    assert_eq!(ScanIndex::load(&s.root()).unwrap().generation, 0);
    let mut original = ScanIndex::default();
    original.generation = 1;
    fs::write(s.root(), serde_json::to_vec(&original).unwrap()).unwrap();
    let renamed = s.0.join("renamed-index.json");
    fs::rename(s.root(), &renamed).unwrap();
    assert_eq!(ScanIndex::load(&s.root()).unwrap().generation, 0);
    assert_eq!(ScanIndex::load(&renamed).unwrap().generation, 1);
    // Invalid detached JSON still refuses without publication authority.
    fs::write(
        s.root(),
        b"{\"files\":{},\"schema_version\":2,\"generation\":\"unterminated",
    )
    .unwrap();
    let before = fs::read(s.root()).unwrap();
    let error = ScanIndex::load(&s.root()).unwrap_err();
    assert!(format!("{error:#}").contains("state_v2_foreign_binding"));
    assert_eq!(fs::read(s.root()).unwrap(), before);
    assert!(!fs::read_dir(&s.0).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .contains("corrupt")));
    let s = Scratch::new();
    for bytes in [b"{\"schema_version\":3,\"generation\":8,\"files\":{}}".as_slice(), b"{\"schema_version\":2,\"generation\":8,\"files\":{},\"accepted_snapshot_fingerprint_ledger_version\":65535}".as_slice()] {
        fs::write(s.root(), bytes).unwrap();
        let error = ScanIndex::load(&s.root()).unwrap_err();
        assert!(format!("{error:#}").contains("scan index refused:"));
        assert_eq!(fs::read(s.root()).unwrap(), bytes);
    }
    let s = Scratch::new();
    s.install();
    let bytes = fs::read(s.root()).unwrap();
    let error = ScanIndex::load(&s.root()).unwrap_err();
    assert!(format!("{error:#}").contains("scan index refused: schema_version"));
    assert_eq!(fs::read(s.root()).unwrap(), bytes);
}

/// [format] A bound load ignores old JSON and preserves a DB missing its fence.
#[test]
fn bound_load_replaces_old_root_once_and_holds_if_its_fence_is_lost() {
    use ottto_service::snapshots::ScanIndex;
    let s = Scratch::new();
    // Native publication refuses a symlinked ancestor, as a temp dir can be.
    let namespace = fs::canonicalize(&s.0).unwrap().join("b".repeat(64));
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
    let copy = s.0.join("expected.sqlite");
    fs::copy(&database, &copy).unwrap();
    let log = root.with_extension("json.v2.sqlite-wal");
    if log.exists() {
        fs::copy(&log, s.0.join("expected.sqlite-wal")).unwrap();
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

#[test]
fn pinned_0202_also_refuses_schema3_without_inline_maps_before_defaults_can_escape() {
    let frozen: Value = serde_json::from_str(include_str!(
        "../fixtures/scan_index/v0.1.202-decisions.json"
    ))
    .unwrap();
    assert_eq!(frozen["commit"], "79488a7297817edfe1eb5cfc34b779408d511726");
    let source = include_str!("../../src/snapshots/lenient_decode.rs");
    let mut retired = 0;
    for snippet in frozen["snippets"].as_array().unwrap() {
        let text = snippet["text"].as_str().unwrap();
        if retired_load_decision(text) {
            retired += 1;
            continue;
        }
        assert_integrated_decision(source, text);
    }
    assert_eq!(retired, 1, "the pinned file has one retired load decision");
    let s = Scratch::new();
    s.install();
    let root: Value = serde_json::from_slice(&fs::read(s.root()).unwrap()).unwrap();
    for field in [
        "claude_account_family_pending",
        "claude_usage_family_pending",
        "claude_request_census",
    ] {
        assert!(root.get(field).is_none());
    }
    let before = fs::read(s.root()).unwrap();
    let error = ottto_service::snapshots::ScanIndex::load(&s.root()).unwrap_err();
    assert!(format!("{error:#}").contains("scan index refused: schema_version"));
    assert_eq!(fs::read(s.root()).unwrap(), before);
    assert!(!fs::read_dir(&s.0).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .contains("corrupt")));
}

/// A historical whole-index quarantine decision: the store no longer has one.
fn retired_load_decision(text: &str) -> bool {
    text.contains("fn quarantines(")
        || text.contains("quarantine_invalid_scan_index")
        || text.contains("let quarantine_path = unique_checkpoint_sibling")
}

// Frozen historical source stays immutable. Integration changes the structural
// contexts, so pin unchanged controls verbatim and check the new guarded
// dispatch for rewritten contexts; executable legacy behavior is tested above.
fn assert_integrated_decision(source: &str, frozen: &str) {
    if source.contains(frozen) {
        return;
    }
    if frozen.contains("let headers = decoder.index(Pass::Headers)?;") {
        let mode = source
            .split("fn read_persistence_mode<")
            .nth(1)
            .unwrap()
            .split("pub(super) fn read_file")
            .next()
            .unwrap();
        let headers = mode
            .find("let mut headers = decoder.index(Pass::Headers)?;")
            .unwrap();
        let controls = mode
            .find("view_controls(&headers, source, map_only)?;")
            .unwrap();
        let full = mode
            .find("let result = decoder.index(Pass::Full);")
            .unwrap();
        assert!(headers < controls && controls < full);
        assert!(source.contains("read_persistence_mode(reader, stage, source, false, None)"));
    } else if frozen.contains("if !seen.contains(\"files\")") {
        assert!(source.contains("if !self.persistence_map && !seen.contains(\"files\")"));
        assert!(source.contains("return Err(Error::Refused(\"missing files\"));"));
    } else if frozen.contains("if !path.exists()") {
        // A path with no storage binding still loads a missing root as empty.
        assert!(source.contains("let origin = if path.exists() {"));
        assert!(source.contains("LoadOrigin::Missing => Self::default(),"));
    } else if frozen.contains("pub(super) fn controls(") {
        // The schema refusal is unchanged; the ledger check now refuses every
        // version but the current one (older ones are held, never migrated).
        assert!(source.contains("return Err(Error::Refused(\"schema_version\"));"));
        assert!(source.contains("if map_only || version == SNAPSHOT_ACCEPTED_LEDGER_VERSION {"));
        assert!(source.contains("alarm_unsupported_scan_index_ledger(source, version);"));
        assert!(source.contains("\"accepted-ledger version\""));
        assert!(source.contains("view_controls(index, source, false)"));
    } else {
        panic!("unchanged historical control drifted: {frozen}");
    }
}
