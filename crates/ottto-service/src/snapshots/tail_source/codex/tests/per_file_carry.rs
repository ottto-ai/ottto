//! The Codex half of the previous-release per-file carry check, run only by
//! the carry harness. The target stores Codex Tail heads whose prelude fact
//! is version 2, each start sealed by this build itself (one with a proven
//! request-1 breakdown), and grows transcripts. After the previous release has run on that store, the target
//! resumes the files it held, and every sealed start is still there byte for
//! byte.
use super::{event, lines, parse_lines, SESSION};
use crate::durable_tail_codec::{Dec, Enc};
use crate::snapshots::e2_pipeline_scan_fixture::E2ScanFixture;
use crate::snapshots::state_v2::{self, Collection};
use crate::snapshots::tail_source::{self, codex::Codex, TailSource};
use crate::snapshots::{
    finalize_scan_after_policy, local_index_key, ScanIndex, SnapshotAccumulator, SnapshotSource,
};
use crate::transcript_acquisition::ReadMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const SOURCE: SnapshotSource = SnapshotSource::Codex;
/// The Codex prelude session fact.
const PRELUDE: u64 = 5;
const GROWN: &str = "019a0c2a-8e11-7222-8333-94444555a001";
const QUIET: &str = "019a0c2a-8e11-7222-8333-94444555a002";
const PROVEN: &str = "019a0c2a-8e11-7222-8333-94444555a004";
const CONTROL: &str = "019a0c2a-8e11-7222-8333-94444555a003";

#[derive(Deserialize, Serialize)]
struct Manifest {
    index_path: PathBuf,
    corpus_root: PathBuf,
    support: PathBuf,
    tail_keys: Vec<String>,
    control_key: String,
    /// Closed turns each file holds now.
    turns: BTreeMap<String, usize>,
    /// The length-prefixed sealed start each file's prelude fact ends with.
    sealed: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct Format {
    revision: u32,
    facts: BTreeMap<u64, u64>,
}

fn carry_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("OTTTO_CODEX_PER_FILE_CARRY_DIR").expect("the carry harness"))
        .canonicalize()
        .unwrap()
}

fn rollout(root: &Path, session: &str) -> PathBuf {
    root.join(format!("rollout-2026-10-18T10-00-00-{session}.jsonl"))
}

/// The PROVEN file's first turn also logs its native usage record, before
/// the tool output, so this build proves request 1; the others prove none.
fn session_lines(session: &str, turns: usize) -> Vec<String> {
    let mut lines: Vec<String> = lines(turns)
        .into_iter()
        .map(|line| line.replace(SESSION, session))
        .collect();
    // The growing and quiet clocks share the store with a readable
    // growing file whose first result has no preceding prompt.
    if matches!(session, PROVEN | QUIET) && turns > 0 {
        lines.insert(
            3,
            event(0, serde_json::json!({"type":"user_message","message":"go"})),
        );
    }
    if session == PROVEN && turns > 0 {
        let usage = serde_json::json!({"input_tokens":100,"cached_input_tokens":0,
            "cache_write_input_tokens":0,"output_tokens":10,"reasoning_output_tokens":0,
            "total_tokens":110});
        let native = serde_json::json!({"timestamp":"2026-10-18T10:00:00Z",
            "type":"token_usage_record","payload":{"thread_id":session,
            "response_id":"resp-0000","turn_id":"turn-0000","usage":usage,
            "thread_token_usage":usage}})
        .to_string();
        let call = lines
            .iter()
            .position(|line| line.contains("\"function_call\""))
            .expect("turn 0 calls a tool");
        lines.insert(call + 1, native);
    }
    lines
}

fn write_rollout(root: &Path, session: &str, turns: usize) -> PathBuf {
    let path = rollout(root, session);
    fs::write(&path, session_lines(session, turns).join("\n") + "\n").unwrap();
    path
}

fn session_id(key: &str) -> &str {
    Path::new(key)
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .rsplit_once("-00-00-")
        .unwrap()
        .1
}

/// Grow `key` by one closed turn; `lines(n)` is a prefix of `lines(n + 1)`.
fn grow(manifest: &mut Manifest, key: &str) {
    let session = session_id(key);
    let turns = manifest.turns.get_mut(key).unwrap();
    let before = session_lines(session, *turns).len();
    *turns += 1;
    let mut file = fs::OpenOptions::new().append(true).open(key).unwrap();
    for line in &session_lines(session, *turns)[before..] {
        writeln!(file, "{line}").unwrap();
    }
}

fn scan_and_save(scanner: &E2ScanFixture, manifest: &Manifest, index: ScanIndex) -> ScanIndex {
    let (mut index, mut scan, _) = scanner.scan_other(
        SOURCE,
        std::slice::from_ref(&manifest.corpus_root),
        &manifest.support,
        index,
        true,
    );
    finalize_scan_after_policy(SOURCE, &mut scan, &mut index);
    scan.finish_codex_capture_boundary(&mut index);
    index.save(&manifest.index_path).unwrap();
    index
}

/// The committed head's revision, each session fact's version, and the
/// prelude fact's bytes, along with the restored reduction.
fn stored(index: &ScanIndex, key: &str) -> (Format, Vec<u8>, SnapshotAccumulator) {
    let head = state_v2::load_head(index, key, Codex::REDUCTION_REVISION)
        .unwrap()
        .expect("committed Codex Tail head");
    assert!(!head.metadata_only);
    let mut accumulator = SnapshotAccumulator::new(SOURCE);
    Codex::decode_head(head.revision, &head.body, &mut accumulator).unwrap();
    let (mut facts, mut prelude) = (BTreeMap::new(), Vec::new());
    state_v2::load_tail(index, key, &head, |collection, page, bytes| {
        Codex::decode_page(collection, page, &bytes, &mut accumulator).unwrap();
        if collection == Collection::SessionFacts {
            let mut fact = Dec::new(&bytes);
            assert_eq!(fact.varint().unwrap(), page);
            facts.insert(page, fact.varint().unwrap());
            if page == PRELUDE {
                prelude = bytes;
            }
        }
        Ok(())
    })
    .unwrap();
    let format = Format {
        revision: head.revision,
        facts,
    };
    (format, prelude, accumulator)
}

/// The length-prefixed extension `key`'s committed prelude fact ends with,
/// as this build wrote it.
fn native_seal(index: &ScanIndex, key: &str) -> Vec<u8> {
    let head = state_v2::load_head(index, key, Codex::REDUCTION_REVISION)
        .unwrap()
        .expect("committed Codex Tail head");
    let mut accumulator = SnapshotAccumulator::new(SOURCE);
    Codex::decode_head(head.revision, &head.body, &mut accumulator).unwrap();
    state_v2::load_tail(index, key, &head, |collection, page, bytes| {
        Codex::decode_page(collection, page, &bytes, &mut accumulator).unwrap();
        Ok(())
    })
    .unwrap();
    assert!(
        accumulator.session_start.has_sealed_codex_start(),
        "this build seals the start: {key}"
    );
    Enc::count_write(usize::MAX, |e| {
        accumulator.session_start.put_sealed_codex_start(e)
    })
    .unwrap()
}

#[test]
#[ignore = "run by the historical carry harness"]
fn write_codex_per_file_carry_fixture() {
    let dir = carry_dir();
    let support = dir.join("support");
    let parent = support.join("snapshots/destinations").join("a".repeat(64));
    fs::create_dir_all(&parent).unwrap();
    let corpus_root = dir.join("sessions");
    fs::create_dir(&corpus_root).unwrap();
    // Each file: its session, closed turns, and whether it grows before the
    // previous release runs. This build seals every start itself; PROVEN's
    // with a proven request-1 breakdown, the others' with none.
    let files = [(GROWN, 3, true), (PROVEN, 3, true), (QUIET, 2, false)];
    let (mut tail_keys, mut turns, mut growing) = (Vec::new(), BTreeMap::new(), Vec::new());
    for (session, count, grows) in files {
        let key = local_index_key(&write_rollout(&corpus_root, session, count));
        turns.insert(key.clone(), count);
        if grows {
            growing.push(key.clone());
        }
        tail_keys.push(key);
    }
    let mut manifest = Manifest {
        index_path: parent.join("codex-test-scan-index.json"),
        control_key: local_index_key(&rollout(&corpus_root, CONTROL)),
        turns,
        tail_keys,
        corpus_root,
        support,
        sealed: BTreeMap::new(),
    };
    let index = ScanIndex::load_for_snapshot_source(&manifest.index_path, SOURCE).unwrap();
    assert!(state_v2::published(&manifest.index_path).unwrap());
    let index = scan_and_save(&E2ScanFixture::default(), &manifest, index);
    for key in manifest.tail_keys.clone() {
        let sealed = native_seal(&index, &key);
        manifest.sealed.insert(key, sealed);
    }
    let formats: BTreeMap<_, _> = manifest
        .tail_keys
        .iter()
        .map(|key| {
            let (format, prelude, _) = stored(&index, key);
            assert_eq!(format.revision, 2);
            assert_eq!(format.facts.get(&PRELUDE), Some(&2), "{format:?}");
            assert_eq!(
                format.facts.get(&9).copied(),
                matches!(session_id(key), PROVEN | QUIET).then_some(1),
                "{format:?}"
            );
            assert!(
                prelude.ends_with(&manifest.sealed[key]),
                "the sealed start is stored"
            );
            (key.clone(), format)
        })
        .collect();
    state_v2::clean_checkpoint_for_test(&index);

    for key in &growing {
        grow(&mut manifest, key);
    }
    // A fresh file proves collection can progress past every held file.
    write_rollout(&manifest.corpus_root, CONTROL, 2);
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("formats.json"),
        serde_json::to_vec(&formats).unwrap(),
    )
    .unwrap();
    println!("CODEX_PER_FILE_CARRY_FIXTURE_WRITTEN");
}

#[test]
#[ignore = "run by the historical carry harness"]
fn verify_codex_per_file_carry_reupgrade() {
    let dir = carry_dir();
    let mut manifest: Manifest =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let formats: BTreeMap<String, Format> =
        serde_json::from_slice(&fs::read(dir.join("formats.json")).unwrap()).unwrap();
    let held: Vec<String> =
        serde_json::from_slice(&fs::read(dir.join("held.json")).unwrap()).unwrap();
    let mut index = ScanIndex::load(&manifest.index_path).unwrap();
    // The previous release kept every sealed start, whether it held the file
    // or read it on.
    for key in &manifest.tail_keys {
        let (format, prelude, _) = stored(&index, key);
        assert_eq!(
            format.facts.get(&PRELUDE),
            Some(&2),
            "{key}: prelude fact version"
        );
        assert!(
            prelude.ends_with(&manifest.sealed[key]),
            "Codex (sealed start, {key}): the previous release dropped or changed a sealed \
             Codex start extension"
        );
    }
    let mut continuations = BTreeMap::new();
    for key in held {
        assert_eq!(
            stored(&index, &key).0,
            formats[&key],
            "Codex Tail format changed during downgrade"
        );
        let offset = tail_source::committed_sealed_offset(SOURCE, &index, &key)
            .expect("target reads the committed Codex Tail checkpoint");
        continuations.insert(key, Some(offset));
    }
    if continuations.is_empty() {
        continuations.insert(manifest.tail_keys[0].clone(), None);
    }
    // Grow even a quiet held file so this pass must continue its Tail.
    for key in continuations.keys() {
        grow(&mut manifest, key);
    }
    // An older build can leave its scan generation open, and the upgraded
    // build resumes that generation before it walks again. A file the open
    // generation already listed as unchanged is read on the next walk, so
    // allow up to three passes and check the reads across all of them.
    let scanner = E2ScanFixture::default();
    let mut resumed: BTreeMap<PathBuf, Vec<u64>> = BTreeMap::new();
    for _ in 0..3 {
        index = scan_and_save(&scanner, &manifest, index);
        // Keep this pass's reads before the next pass.
        for read in std::mem::take(&mut *scanner.acquisitions.lock().unwrap()) {
            if matches!(read.mode, ReadMode::Tail) {
                resumed.entry(read.path).or_default().push(read.start);
            }
        }
        let pending = continuations.iter().any(|(key, offset)| {
            offset.is_some_and(|offset| {
                !resumed
                    .get(Path::new(key))
                    .is_some_and(|starts| starts.contains(&offset))
            })
        });
        if !pending {
            break;
        }
    }
    assert!(
        index.files.contains_key(&manifest.control_key),
        "control file was not collected"
    );
    for (key, offset) in continuations {
        let path = Path::new(&key);
        if let Some(offset) = offset {
            assert!(
                resumed
                    .get(path)
                    .is_some_and(|starts| starts.contains(&offset)),
                "target did not resume the held Codex Tail checkpoint"
            );
        }
        assert_eq!(
            tail_source::committed_sealed_offset(SOURCE, &index, &key),
            Some(fs::metadata(path).unwrap().len()),
            "target did not commit the appended suffix"
        );
    }
    for key in &manifest.tail_keys {
        let (_, prelude, restored) = stored(&index, key);
        let rows = session_lines(session_id(key), manifest.turns[key]);
        let name = Path::new(key).file_name().unwrap().to_str().unwrap();
        let (cold, _) = parse_lines(SOURCE, &rows, name);
        let expected = cold.finish_view().0;
        assert_eq!(
            restored.accepted_usage_totals, expected.accepted_usage_totals,
            "{key}"
        );
        assert_eq!(restored.codex_active, expected.codex_active, "{key}");
        assert!(
            prelude.ends_with(&manifest.sealed[key]),
            "the target dropped a sealed Codex start"
        );
    }
    println!("CODEX_PER_FILE_CARRY_REUPGRADE_VERIFIED");
}
