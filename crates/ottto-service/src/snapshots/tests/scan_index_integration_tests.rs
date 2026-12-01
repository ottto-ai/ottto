use super::*;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;

struct Fixture {
    scratch: PathBuf,
    root: PathBuf,
    shards: PathBuf,
    manifest: Value,
}
impl Fixture {
    fn new() -> Self {
        let scratch = crate::test_scratch::private_dir("scanindex-integrated-unknown");
        let namespace = scratch.join("a".repeat(64));
        fs::create_dir(&namespace).unwrap();
        fs::set_permissions(&namespace, fs::Permissions::from_mode(0o700)).unwrap();
        let root = namespace.join("claude_code-scan-index-v3.json");
        let shards = namespace.join("claude_code-scan-index-v3.json.shards");
        fs::create_dir(&shards).unwrap();
        fs::set_permissions(&shards, fs::Permissions::from_mode(0o700)).unwrap();
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/scan_index/real-shaped-v1.json"
        ))
        .unwrap();
        for (name, text) in fixture["payloads"].as_object().unwrap() {
            let path = shards.join(name);
            fs::write(&path, text.as_str().unwrap()).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let manifest = serde_json::from_str(fixture["root"].as_str().unwrap()).unwrap();
        let value = Self {
            scratch,
            root,
            shards,
            manifest,
        };
        fs::write(&value.root, serde_json::to_vec(&value.manifest).unwrap()).unwrap();
        fs::set_permissions(&value.root, fs::Permissions::from_mode(0o600)).unwrap();
        value
    }
    fn load(&self) -> ScanIndex {
        ScanIndex::load_for_snapshot_source_with_origin(&self.root, SnapshotSource::ClaudeCode)
            .unwrap()
            .0
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.scratch).unwrap();
        crate::snapshots::state_v2::close_removed_routes_for_test();
    }
}

#[test]
fn fresh_publication_keeps_first_save_cas() {
    let fixture = Fixture::new();
    fs::remove_dir_all(&fixture.shards).unwrap();
    fs::write(
        &fixture.root,
        b"{\"schema_version\":2,\"files\":{},\"generation\":\"broken",
    )
    .unwrap();
    let (mut rebuilt, origin) =
        ScanIndex::load_for_snapshot_source_with_origin(&fixture.root, SnapshotSource::ClaudeCode)
            .unwrap();
    assert_eq!(origin, ScanIndexLoadOrigin::Missing);
    assert!(origin.is_fresh(&rebuilt));
    assert_eq!(rebuilt.generation, 0);
    let mut stale = rebuilt.clone();
    rebuilt.save(&fixture.root).unwrap();
    assert_eq!(rebuilt.generation, 1);
    assert!(stale.save(&fixture.root).is_err());
    assert_eq!(fixture.load().generation, 1);
}

#[test]
fn observed_fresh_load_keeps_first_save_custody_across_same_pass_progress() {
    let fixture = Fixture::new();
    fs::remove_file(&fixture.root).unwrap();
    fs::remove_dir_all(&fixture.shards).unwrap();
    let mut fresh = fixture.load();
    assert_eq!(fresh.generation, 0);
    assert!(fresh.v2().persistence_v2.is_some());
    let mut stale = fresh.clone();
    let progress = fixture
        .root
        .with_file_name("claude_code-scan-index-v3-upload-progress.json");
    fs::write(&progress, b"{}").unwrap();
    // The real finish boundary persists progress before its first index save.
    fresh.save(&fixture.root).unwrap();
    assert_eq!(fixture.load().generation, 1);
    fs::remove_file(&fixture.root).unwrap();
    assert!(stale.save(&fixture.root).is_err());
    assert!(
        !fixture.root.exists(),
        "native custody forbids resetting a lost fence"
    );
}

#[test]
fn integrated_no_store_true_first_install_still_initializes_without_transcript_reads() {
    let fixture = Fixture::new();
    fs::remove_file(&fixture.root).unwrap();
    fs::remove_dir_all(&fixture.shards).unwrap();
    let ((), reads) = terminal_contract_retry::source_acquisitions(|| {
        with_transcript_io_denied(|| {
            let (mut index, origin) = ScanIndex::load_for_snapshot_source_with_origin(
                &fixture.root,
                SnapshotSource::ClaudeCode,
            )
            .unwrap();
            assert!(matches!(origin, ScanIndexLoadOrigin::Missing));
            assert_eq!(index.generation, 0);
            assert!(index.files.is_empty());
            index.save(&fixture.root).unwrap();
            assert!(fixture.root.exists());
        })
    });
    assert!(reads.is_empty());
}

/// [format] A large old manifest starts fresh like a compact old manifest.
#[test]
fn large_and_compact_old_manifests_start_fresh() {
    let compact = Fixture::new();
    let large = Fixture::new();
    assert_eq!(large.manifest["storage_format"], json!(1));
    let mut bytes = fs::read(&large.root).unwrap();
    bytes.extend_from_slice(&vec![b' '; 8192]);
    assert!(bytes.len() > 4096);
    assert!(bytes.len() < 256 * 1024);
    fs::write(&large.root, &bytes).unwrap();
    let mut expected = compact.load();
    let mut actual = large.load();
    assert!(expected.v2().persistence_v2.is_some());
    assert!(actual.v2().persistence_v2.is_some());
    assert_eq!(expected.generation, 0);
    assert_eq!(actual.generation, expected.generation);
    assert_eq!(
        serde_json::to_vec(&actual).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
    for fixture in [&compact, &large] {
        let raw: Value = serde_json::from_slice(&fs::read(&fixture.root).unwrap()).unwrap();
        assert_eq!(raw["schema_version"], 4);
        assert_eq!(raw["files"], json!({}));
    }
    expected.save(&compact.root).unwrap();
    actual.save(&large.root).unwrap();
    assert_eq!(actual.generation, expected.generation);
    let (expected, actual) = (compact.load(), large.load());
    assert_eq!(
        serde_json::to_vec(&actual).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
    assert!(large.root.with_extension("json.v2.sqlite").exists());
}

fn replay_indexed(index: &mut ScanIndex, key: &str) {
    index.files.insert(
        key.into(),
        crate::snapshots::tests::manifest_index_entry(Some("synthetic-fingerprint")),
    );
}

fn replay_delivered(index: &ScanIndex, key: &str) -> bool {
    index
        .files
        .get(key)
        .is_some_and(|entry| entry.last_snapshot_fingerprint.is_some())
}

/// [behaviour] A pass replays through the sync expression
/// `pending && index.prepare_historical_replay(generation)`, which takes no
/// source, so Claude, Codex and Pi share it: no pending replay changes
/// nothing; a pending one resets delivery and records its generation; a
/// repeated same-generation replay resets nothing indexed since; a new
/// generation replays again.
#[test]
fn historical_replay_runs_once_per_generation_only_when_pending() {
    let key = "/s/replay.jsonl";
    let replay = |index: &mut ScanIndex, pending: bool, generation: &str| {
        pending && index.prepare_historical_replay(generation.into())
    };
    let mut index = ScanIndex::default();
    replay_indexed(&mut index, key);

    assert!(!replay(&mut index, false, "g1"));
    assert_eq!(index.historical_replay_generation, None);
    assert!(replay_delivered(&index, key));

    assert!(replay(&mut index, true, "g1"));
    assert_eq!(index.historical_replay_generation.as_deref(), Some("g1"));
    assert!(!replay_delivered(&index, key));

    // The replay pass indexes the file again.
    replay_indexed(&mut index, key);
    assert!(!replay(&mut index, true, "g1"));
    assert!(
        replay_delivered(&index, key),
        "a repeated replay resets nothing"
    );

    assert!(replay(&mut index, true, "g2"));
    assert_eq!(index.historical_replay_generation.as_deref(), Some("g2"));
    assert!(!replay_delivered(&index, key));
}

/// [behaviour] Replay custody on a real index file: a replay whose save
/// fails leaves the pre-replay file, so the reloaded pass replays again;
/// once saved, the reloaded generation holds, nothing is pending, and a
/// repeated replay resets nothing indexed since.
#[test]
fn a_failed_save_after_a_replay_replays_again_and_a_saved_replay_holds() {
    const GENERATION: &str = "codex:replay-custody:g1";
    let key = "/s/replay-custody.jsonl";
    let scratch = crate::test_scratch::ScratchDir::canonical("replay-custody");
    let pending =
        |index: &ScanIndex| index.historical_replay_generation.as_deref() != Some(GENERATION);
    let mut disk = ScanIndex::default();
    replay_indexed(&mut disk, key);
    let (session, mut disk) = state_v2::money_test_support::ColdSession::publish(
        scan_index_persistence::Source::Claude,
        &disk,
        scratch.as_ref(),
    );
    let path = session.path().to_owned();
    disk.save(&path).unwrap();

    // The replay resets the loaded copy; its save fails.
    let mut index = ScanIndex::load(&path).unwrap();
    assert!(pending(&index));
    assert!(index.prepare_historical_replay(GENERATION.into()));
    assert!(!replay_delivered(&index, key));
    drop(index);

    // The reloaded file is still pre-replay: the replay re-runs, and the
    // pass that indexes the file again saves.
    let mut index = ScanIndex::load(&path).unwrap();
    assert_eq!(index.historical_replay_generation, None);
    assert!(replay_delivered(&index, key));
    assert!(pending(&index));
    assert!(index.prepare_historical_replay(GENERATION.into()));
    replay_indexed(&mut index, key);
    index.save(&path).unwrap();

    let mut index = ScanIndex::load(&path).unwrap();
    assert_eq!(
        index.historical_replay_generation.as_deref(),
        Some(GENERATION)
    );
    assert!(!pending(&index));
    assert!(!index.prepare_historical_replay(GENERATION.into()));
    assert!(replay_delivered(&index, key));
    drop(index);
    drop(session);
}

// Count surviving complete offers at the real post-policy finalizer.
// Parser completion and an equal body suppressed as a semantic noop are not
// publication. This runs portably; Pi has no production durable source registration.
