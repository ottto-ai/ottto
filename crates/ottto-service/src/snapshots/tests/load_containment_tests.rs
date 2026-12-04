// For the converted semantic checks, load preserves unrelated checkpoints
// and avoids whole-index replay. Fixtures are synthetic and content-free.
// Finalize/upload coverage also asserts existing due-retry behavior: accepted
// siblings of a repaired retry in the same file can be re-offered.
use super::*;

const LC_WINDOW: &str = "2026-10-22T23:00:00Z";

fn lc_hex(seed: char) -> String {
    seed.to_string().repeat(64)
}

fn lc_key(name: &str) -> String {
    format!("/synthetic/load-containment/{name}.jsonl")
}

fn lc_entry(source: char, body: &str) -> ScanIndexEntry {
    let mut entry = manifest_index_entry(Some(body));
    entry.scan_identity_version = Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string());
    entry.source_file_fingerprint = lc_hex(source);
    entry
}

/// Four indexed files: two accepted bodies, one RetryPending body and one
/// UnprovenTerminal body, each with a semantic activity clock.
fn lc_fixture() -> ScanIndex {
    let mut index = ScanIndex {
        accepted_snapshot_fingerprint_ledger_version: SNAPSHOT_ACCEPTED_LEDGER_VERSION,
        ..ScanIndex::default()
    };
    for (name, source, body) in [
        ("accepted-a", '1', 'c'),
        ("accepted-b", '2', 'd'),
        ("retry", '3', 'e'),
        ("terminal", '4', 'f'),
    ] {
        let body = lc_hex(body);
        index.files.insert(lc_key(name), lc_entry(source, &body));
        index
            .file_snapshot_fingerprints
            .insert(lc_key(name), BTreeSet::from([body.clone()]));
        index
            .snapshot_activity_at
            .insert(body, Some(LC_WINDOW.to_string()));
    }
    index.accepted_snapshot_fingerprints = BTreeSet::from([lc_hex('c'), lc_hex('d')]).into();
    index.quarantined_snapshot_fingerprints.insert(
        lc_hex('e'),
        snapshot_quarantine_record(SnapshotSource::ClaudeCode),
    );
    index.quarantined_snapshot_fingerprints.insert(
        lc_hex('f'),
        SnapshotQuarantineRecord {
            contract_retry_claims: None,
            reconstruction_contract: crate::snapshots::terminal_contract_retry::current_contract(),
            witness: snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
            retry_after_unix_seconds: 0,
            upload_body_witness: None,
            failed_reconstruction_count: MAX_SNAPSHOT_RECONSTRUCTION_FAILURES,
            disposition: SnapshotQuarantineDisposition::UnprovenTerminal,
        },
    );
    index
}

struct LcLoad {
    path: PathBuf,
    written: Vec<u8>,
    generation: u64,
    result: Result<ScanIndex>,
    drops: ScanIndexLoadDrops,
    lines: Vec<String>,
}

/// Publish typed fixture rows without loading them before measuring containment.
fn lc_load(scratch: &Path, name: &str, mutate: impl FnOnce(&mut Value)) -> LcLoad {
    let path = scratch.join(format!("{name}-claude_code-scan-index-v3.json"));
    let mut index = lc_fixture();
    index.generation = 1;
    let mut value = serde_json::to_value(&index).unwrap();
    mutate(&mut value);
    let index: ScanIndex = serde_json::from_value(value).unwrap();
    let generation = index.generation;
    e2_pipeline_scan_fixture::bind_source_for_test(&path, SnapshotSource::ClaudeCode);
    state_v2::money_test_support::write_index_fixture(
        &index,
        &path,
        &state_v2::money_test_support::FixtureProgress::default(),
        generation,
    );
    let written = fs::read(&path).unwrap();
    let before = scan_index_load_drops_for_test();
    let lines_before = scan_index_containment_lines_for_test().len();
    let result = ScanIndex::load_for_snapshot_source(&path, SnapshotSource::ClaudeCode);
    let after = scan_index_load_drops_for_test();
    let lines = scan_index_containment_lines_for_test().split_off(lines_before);
    LcLoad {
        path,
        written,
        generation,
        result,
        drops: ScanIndexLoadDrops {
            activity: after.activity - before.activity,
            accepted: after.accepted - before.accepted,
            quarantine: after.quarantine - before.quarantine,
        },
        lines,
    }
}

fn lc_corrupt_siblings(scratch: &Path) -> usize {
    fs::read_dir(scratch)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".corrupt."))
        .count()
}

/// The shared contract: the file was neither renamed nor rewritten, no
/// quarantine sibling exists, and the loaded index keeps the on-disk
/// generation and every file entry with its source checkpoint.
fn lc_assert_kept(scratch: &Path, load: LcLoad) -> (ScanIndex, ScanIndexLoadDrops) {
    let LcLoad {
        path,
        written,
        generation,
        result,
        drops,
        lines: _,
    } = load;
    assert!(path.exists(), "the index stays at its path");
    assert_eq!(lc_corrupt_siblings(scratch), 0, "no .corrupt.* sibling");
    assert_eq!(fs::read(&path).unwrap(), written, "load never rewrites");
    let index = result.expect("a bad record never fails the load");
    assert_eq!(index.generation, generation, "generation unchanged");
    assert_eq!(index.files.len(), 4, "every file entry survives");
    assert!(
        index
            .files
            .values()
            .all(|entry| !entry.source_file_fingerprint.is_empty()),
        "no source checkpoint is cleared"
    );
    (index, drops)
}

/// The files the existing candidate gate re-reads on the next pass, with
/// the active quarantine witness the daemon installs before scanning.
fn lc_reread(index: &mut ScanIndex) -> BTreeMap<String, Option<CandidateParseReason>> {
    index.activate_quarantine_witness(SnapshotSource::ClaudeCode);
    let mut reread = BTreeMap::new();
    for (key, entry) in &index.files {
        let mut candidate = test_candidate(PathBuf::from(key));
        candidate.size_bytes = entry.size_bytes;
        candidate.modified_unix_seconds = entry.modified_unix_seconds;
        candidate.modified_unix_nanos = entry.modified_unix_nanos.unwrap_or_default();
        candidate.source_file_fingerprint = entry.source_file_fingerprint.clone();
        let (decision, reason) = index.candidate_decision_with_reason(&candidate);
        if decision == CandidateDecision::Parse {
            reread.insert(key.clone(), reason);
        }
    }
    reread
}

/// A malformed accepted identity can never equal a real body fingerprint,
/// so dropping it alone loses no acceptance; the ledger version is kept so
/// valid acceptance evidence is retained.
#[test]
fn load_keeps_index_with_one_malformed_accepted_fingerprint() {
    let scratch = crate::test_scratch::ScratchDir::new("load-containment-accepted");
    let load = lc_load(&scratch, "accepted", |value| {
        value["accepted_snapshot_fingerprints"]
            .as_array_mut()
            .unwrap()
            .push(json!("not-a-snapshot-fingerprint"));
    });
    let (index, drops) = lc_assert_kept(&scratch, load);
    assert_eq!(
        index.accepted_snapshot_fingerprints,
        BTreeSet::from([lc_hex('c'), lc_hex('d')])
    );
    assert_eq!(
        index.accepted_snapshot_fingerprint_ledger_version,
        SNAPSHOT_ACCEPTED_LEDGER_VERSION
    );
    assert_eq!(
        drops,
        ScanIndexLoadDrops {
            accepted: 1,
            ..ScanIndexLoadDrops::default()
        }
    );
}

/// Every converted check at once: each record is handled alone.
#[test]
fn load_keeps_index_with_one_bad_record_of_every_kind() {
    let scratch = crate::test_scratch::ScratchDir::new("load-containment-all");
    let load = lc_load(&scratch, "all", |value| {
        value["snapshot_activity_at"][lc_hex('e')] = json!("not-rfc3339");
        value["accepted_snapshot_fingerprints"]
            .as_array_mut()
            .unwrap()
            .push(json!("ABC"));
        value["legacy_settlement_reconcile_after_fingerprint"] = json!("");
        value["quarantined_snapshot_fingerprints"][lc_hex('e')]["failed_reconstruction_count"] =
            json!(u8::MAX);
        value["quarantined_snapshot_fingerprints"][lc_hex('f')]["retry_after_unix_seconds"] =
            json!(1);
    });
    // One content-free line for the whole load, naming the source kind and
    // each conversion kind as its own field; the process total varies.
    assert_eq!(load.lines.len(), 1, "one line per load: {:?}", load.lines);
    assert!(
        load.lines[0].starts_with(
            "local snapshot scan index load dropped or normalized invalid record(s); \
             index kept: source=claude_code activity_dropped=1 accepted_dropped=1 \
             quarantine_normalized=2 record_repairs_this_process="
        ),
        "{}",
        load.lines[0]
    );
    let (mut index, drops) = lc_assert_kept(&scratch, load);
    assert_eq!(index.quarantined_snapshot_fingerprints.len(), 2);
    assert!(index
        .quarantined_snapshot_fingerprints
        .values()
        .all(snapshot_quarantine_deadline_is_bounded));
    assert_eq!(index.snapshot_unproven_terminal_count(), 1);
    assert_eq!(index.accepted_snapshot_fingerprints.len(), 2);
    // The retired sweep cursor is read and dropped, whatever its value.
    assert_eq!(index.legacy_settlement_reconcile_after_fingerprint, None);
    assert_eq!(
        drops,
        ScanIndexLoadDrops {
            activity: 1,
            accepted: 1,
            quarantine: 2,
        }
    );
    assert_eq!(
        lc_reread(&mut index),
        BTreeMap::from([(
            lc_key("retry"),
            Some(CandidateParseReason::ActivityOrQuarantineRetry)
        )])
    );
}

/// An accepted-ledger version above the supported one was written by a newer
/// build. It is future state, like a schema mismatch: refuse, never rebuild.
#[test]
fn load_refuses_future_ledger_version_without_quarantine() {
    let scratch = crate::test_scratch::ScratchDir::new("load-containment-future-ledger");
    let load = lc_load(&scratch, "future-ledger", |value| {
        value["accepted_snapshot_fingerprint_ledger_version"] =
            json!(SNAPSHOT_ACCEPTED_LEDGER_VERSION + 1);
    });
    assert!(load.result.is_err(), "future ledger state is refused");
    assert!(load.path.exists(), "the index stays at its path");
    assert_eq!(lc_corrupt_siblings(&scratch), 0, "no .corrupt.* sibling");
    assert_eq!(fs::read(&load.path).unwrap(), load.written);
    assert_eq!(load.drops, ScanIndexLoadDrops::default());
}

/// [behaviour] An accepted ledger from an older build (0 or 1) is never
/// migrated: every load refuses it, the alarm names the reset once per source,
/// a save over it is refused, and its bytes and generation stay as written.
#[test]
fn load_and_save_refuse_older_ledger_versions_and_keep_bytes() {
    for version in [0_u8, 1] {
        let scratch = crate::test_scratch::ScratchDir::new("load-containment-older-ledger");
        let load = lc_load(&scratch, "older-ledger", |value| {
            value["accepted_snapshot_fingerprint_ledger_version"] = json!(version);
        });
        let Err(error) = &load.result else {
            panic!("an older ledger is refused");
        };
        assert_eq!(
            error.downcast_ref::<state_v2::Hold>(),
            Some(&state_v2::Hold::OlderLedger)
        );
        // One alarm per source per process: only the first refusal says so.
        let alarms = load
            .lines
            .iter()
            .filter(|line| line.contains("older build; reset needed"))
            .count();
        assert_eq!(alarms, usize::from(version == 0), "{:?}", load.lines);
        let mut working = lc_fixture();
        assert!(
            working.save(&load.path).is_err(),
            "a save never overwrites it"
        );
        let again = ScanIndex::load_for_snapshot_source(&load.path, SnapshotSource::ClaudeCode);
        assert!(again.is_err(), "the next cycle refuses it again");
        assert!(load.path.exists(), "the index stays at its path");
        assert_eq!(fs::read(&load.path).unwrap(), load.written);
        let on_disk: Value = serde_json::from_slice(&load.written).unwrap();
        assert_eq!(on_disk["generation"].as_u64(), Some(load.generation));
        assert_eq!(lc_corrupt_siblings(&scratch), 0, "no .corrupt.* sibling");
        assert_eq!(load.drops, ScanIndexLoadDrops::default());
    }
}

/// [format] A native load keeps a valid graph, and detached bytes load as missing.
/// Structural decoding of detached old JSON was specific to the retired reader.
#[test]
fn native_load_keeps_valid_graph_and_unbound_ignores_truncation() {
    let scratch = crate::test_scratch::ScratchDir::new("load-containment-structural");
    let valid = lc_load(&scratch, "valid", |_| {});
    let (mut index, drops) = lc_assert_kept(&scratch, valid);
    assert_eq!(drops, ScanIndexLoadDrops::default());
    assert!(lc_reread(&mut index).is_empty());

    let path = scratch.join("truncated-claude_code-scan-index-v3.json");
    fs::write(&path, b"{\"schema_version\":").unwrap();
    let (detached, origin) = ScanIndex::load_inner(&path, None).unwrap();
    assert!(matches!(origin, LoadOrigin::Missing));
    assert_eq!(detached.generation, 0);
    assert_eq!(fs::read(&path).unwrap(), b"{\"schema_version\":");
    assert_eq!(lc_corrupt_siblings(&scratch), 0);
}

#[test]
fn load_repairs_superseded_terminal_without_changing_witness_body_or_disposition() {
    let scratch = crate::test_scratch::ScratchDir::new("load-containment-superseded");
    let mut expected = snapshot_quarantine_record(SnapshotSource::ClaudeCode);
    expected.upload_body_witness = Some(lc_hex('a'));
    expected.disposition = SnapshotQuarantineDisposition::SupersededTerminal;
    expected.failed_reconstruction_count = MAX_SNAPSHOT_RECONSTRUCTION_FAILURES;
    expected.retry_after_unix_seconds = 0;
    let load = lc_load(&scratch, "superseded", |value| {
        let mut corrupt = expected.clone();
        corrupt.failed_reconstruction_count = u8::MAX;
        corrupt.retry_after_unix_seconds = 1;
        value["quarantined_snapshot_fingerprints"][lc_hex('f')] = json!(corrupt);
    });
    let (mut index, drops) = lc_assert_kept(&scratch, load);
    assert_eq!(
        index.quarantined_snapshot_fingerprints[&lc_hex('f')],
        expected
    );
    assert!(snapshot_quarantine_deadline_is_bounded(&expected));
    assert_eq!(index.snapshot_unproven_terminal_count(), 0);
    assert_eq!(
        drops,
        ScanIndexLoadDrops {
            quarantine: 1,
            ..ScanIndexLoadDrops::default()
        }
    );
    assert!(lc_reread(&mut index).is_empty());
}

#[test]
fn unbound_semantic_repairs_cannot_replace_the_legacy_input() {
    let scratch = crate::test_scratch::ScratchDir::new("load-containment-save");
    let load = lc_load(&scratch, "save", |value| {
        value["snapshot_activity_at"][lc_hex('c')] = json!("not-rfc3339");
    });
    let path = scratch.join("detached.json");
    let raw = serde_json::to_vec(&lc_fixture()).unwrap();
    fs::write(&path, &raw).unwrap();
    let (mut repaired, drops) = lc_assert_kept(&scratch, load);
    assert_eq!(drops.activity, 1);
    let generation = repaired.generation;
    let error = repaired.save(&path).unwrap_err();
    assert_eq!(
        error.downcast_ref::<state_v2::Hold>(),
        Some(&state_v2::Hold::ForeignBinding)
    );
    assert_eq!(repaired.generation, generation);
    assert_eq!(fs::read(&path).unwrap(), raw);
    assert_eq!(lc_corrupt_siblings(&scratch), 0);
}
