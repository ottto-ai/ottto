#!/usr/bin/env python3
"""Linux CI-only carry check against the previous release's source.

When the target raises the writer capability, it writes two synthetic stores:
  1. a published route whose store holds upload progress rows, and
  2. a telemetry-only route with its accepted custody.
The previous release is built from its own source with the probes below
appended. It must refuse each store as newer (a writer capability
or representation it does not know) and leave every row of every store table
as it was. Finally the target opens both stores again and reads exactly what
it wrote: re-upgrade equals no downgrade.

For every release, the target also publishes one store per source (Claude
and Codex) with Tail heads and session facts, then grows a transcript. The
Codex store's prelude facts are version 2 sealed starts, the format a later
build writes. If the previous release can open a store, it must collect a
fresh transcript. Each Tail file is judged by the previous release's own
session-fact decision (`load::check_fact_tags` where that source has it):
  * a file it holds is never read, and only its upload-debt record may change
    (see HELD_DEBT_ROW_KINDS); the reduction and every page stay identical;
  * a file it reads on progresses by a Tail read, never a Full, drops at most
    the SKIPPED_FACT page and keeps every other session-fact page identical.
The probe records rows and decisions; `check_per_file_report` judges them, so
`scripts/test_previous_release_carry.py` tests the rules without a build.
Each source's probe runs even when the other fails, and the job reports
every failing source. The target then resumes those checkpoints and, for
Codex, finds every sealed start unchanged.

With --rollback-open, run only the target's ignored rollback fixture writer
and the previous release's native Claude load on a copy of that fixture.
Dispatch it with the full SHA of a target that implements the fixture writer:
  gh workflow run previous-release-carry.yml -f target="$TARGET_SHA" -f previous="$PREVIOUS_SHA" -f rollback_open=true
This mode skips the ordinary carry. Dispatch the ordinary carry separately.

The previous release is a commit of this repository, given by full SHA; its
signed build is macOS-only, so this builds the same commit's source.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

PROGRESS_PROBE = r'''
#[cfg(test)]
mod previous_release_carry_probe_progress {
    use super::*;
    use sha2::Digest;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Every row of every table of the store, as values: page and WAL churn
    /// is not a write, a changed row is.
    fn rows(path: &Path) -> BTreeMap<String, BTreeSet<String>> {
        let db = PathBuf::from(format!("{}.v2.sqlite", path.display()));
        let conn = rusqlite::Connection::open_with_flags(
            &db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(|name| name.unwrap())
            .collect();
        let mut out = BTreeMap::new();
        for table in tables {
            let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns = stmt.column_count();
            let rows = stmt
                .query_map([], |row| {
                    let mut text = String::new();
                    for n in 0..columns {
                        let value: rusqlite::types::Value = row.get(n)?;
                        text.push_str(&format!("{value:?}|"));
                    }
                    Ok(text)
                })
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            out.insert(table, rows);
        }
        out
    }

    /// Every store file but the shared-memory index and the lock, by content.
    fn files(path: &Path) -> Vec<(String, String)> {
        let mut files = Vec::new();
        for entry in fs::read_dir(path.parent().unwrap()).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_dir() || name.ends_with("-shm") || name.ends_with(".lock") {
                continue;
            }
            let bytes = fs::read(entry.path()).unwrap();
            files.push((name, crate::hex::encode(&sha2::Sha256::digest(&bytes))));
        }
        files.sort();
        files
    }

    #[test]
    fn newer_writer_is_refused() {
        let root = PathBuf::from(std::env::var_os("OTTTO_PROGRESS_CARRY_DIR").unwrap());
        let path = PathBuf::from(fs::read_to_string(root.join("index-path.txt")).unwrap());
        let before = files(&path);
        assert!(before.iter().any(|(name, _)| name.ends_with(".v2.sqlite")));
        let rows_before = rows(&path);
        let opened = {
            let _lock = crate::snapshots::CheckpointLock::acquire(&path).unwrap();
            __LOAD_LOCKED__
        };
        let error = match opened {
            Ok(_) => panic!("the previous release opened a newer writer's store"),
            Err(error) => error,
        };
        assert!(
            error.chain().any(|e| e.downcast_ref::<Hold>() == Some(&Hold::NewerSchema))
                || format!("{error:#}").contains("state_v2_newer_schema_refused"),
            "{error:#}"
        );
        let rows_after = rows(&path);
        let mut changed = Vec::new();
        for table in rows_before.keys().chain(rows_after.keys()).collect::<BTreeSet<_>>() {
            let empty = BTreeSet::new();
            let old = rows_before.get(table).unwrap_or(&empty);
            let new = rows_after.get(table).unwrap_or(&empty);
            for row in old.symmetric_difference(new) {
                let side = if old.contains(row) { "-" } else { "+" };
                changed.push(format!("{table} {side} {}", &row[..row.len().min(240)]));
            }
        }
        println!("PROGRESS_CARRY_FILES before={before:?} after={:?}", files(&path));
        assert!(changed.is_empty(), "the refused open changed rows:\n{}", changed.join("\n"));
        println!("PREVIOUS_RELEASE_PROGRESS_REFUSED");
    }
}
'''

TELEMETRY_PROBE = r'''
#[cfg(test)]
mod previous_release_carry_probe_telemetry {
    use crate::snapshots::ScanIndex;
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};

    fn rows(path: &Path) -> BTreeMap<String, BTreeSet<String>> {
        let db = PathBuf::from(format!("{}.v2.sqlite", path.display()));
        let conn = rusqlite::Connection::open_with_flags(
            &db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(|name| name.unwrap())
            .collect();
        let mut out = BTreeMap::new();
        for table in tables {
            let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns = stmt.column_count();
            let rows = stmt
                .query_map([], |row| {
                    let mut text = String::new();
                    for n in 0..columns {
                        let value: rusqlite::types::Value = row.get(n)?;
                        text.push_str(&format!("{value:?}|"));
                    }
                    Ok(text)
                })
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            out.insert(table, rows);
        }
        out
    }

    #[test]
    fn newer_store_is_refused() {
        let path = PathBuf::from(std::env::var_os("OTTTO_OTEL_CARRY_INDEX").unwrap());
        let before = rows(&path);
        let error = match ScanIndex::load(&path) {
            Ok(_) => panic!("the previous release opened a newer telemetry-only store"),
            Err(error) => error,
        };
        assert!(
            error.chain().any(|cause| matches!(
                cause.to_string().as_str(),
                "state_v2_newer_schema_refused" | "scan_index_representation_refused"
            )),
            "{error:#}"
        );
        assert_eq!(before, rows(&path), "the refused open changed stored rows");
        println!("PREVIOUS_RELEASE_TELEMETRY_REFUSED");
    }
}
'''

PER_FILE_PROBE = r'''
#[cfg(test)]
mod previous_release_per_file_probe {
    use super::{claude::Claude, codex::Codex, committed_sealed_offset, TailSource};
    use crate::snapshots::e2_pipeline_scan_fixture::E2ScanFixture;
    use crate::snapshots::state_v2::{self, Hold, TailHead};
    use crate::snapshots::{
        finalize_scan_after_policy, ScanIndex, SnapshotAccumulator, SnapshotSource,
    };
    use rusqlite::{params, types::Value, Connection, OpenFlags};
    use serde::Deserialize;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[derive(Deserialize)]
    struct Manifest {
        index_path: PathBuf,
        corpus_root: PathBuf,
        support: PathBuf,
        tail_keys: Vec<String>,
        control_key: String,
    }

    /// The Tail row value encodings: the row holds the value, or one zstd frame.
    const INLINE: i64 = 1;
    const ZSTD_INLINE: i64 = 3;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn cell(value: Value) -> serde_json::Value {
        match value {
            Value::Null => serde_json::Value::Null,
            Value::Integer(n) => n.into(),
            Value::Real(x) => x.to_string().into(),
            Value::Text(text) => text.into(),
            Value::Blob(bytes) => format!("x'{}'", hex(&bytes)).into(),
        }
    }

    // Every stored column of the file's Tail rows, with each value's bytes
    // (inline or out of line) and a head's logical bytes, and every stored
    // chunk row under the file's keys, whatever its owner. File digests here
    // follow the Tail fragment and set-aside keys. The harness compares them.
    fn rows(path: &Path, key: &str) -> serde_json::Value {
        fn digest(domain: &[u8], key: &str) -> [u8; 32] {
            let mut hash = Sha256::new();
            hash.update(domain);
            hash.update(key.as_bytes());
            hash.finalize().into()
        }
        let frag = digest(b"ottto.scan-index.state-v2.tail-frag.v1\0", key);
        let set_aside = digest(b"ottto.scan-index.state-v2.tail-set-aside.v1\0", key);
        let mut db = path.as_os_str().to_owned();
        db.push(".v2.sqlite");
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let file_key = "kind GLOB 'tail.*'
            AND (key_bytes = ?1 OR (kind = 'tail.frag' AND substr(key_bytes, 1, 32) = ?2)
                OR (kind = 'tail.set_aside' AND key_bytes = ?3))";
        // Each stored chunk row as it is, and each owner's joined bytes.
        let mut chunk_rows = Vec::new();
        let mut chunks: BTreeMap<(String, Vec<u8>, i64), Vec<u8>> = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT kind, key_bytes, position, chunk_no, chunk FROM (
                    SELECT owner_kind AS kind, owner_key AS key_bytes, position, chunk_no, chunk
                    FROM value_chunks WHERE owner_table = 'records'
                ) WHERE {file_key} ORDER BY kind, key_bytes, position, chunk_no"
                ))
                .expect("previous-release per-file probe requires the Tail row schema");
            let mut found = stmt
                .query(params![key.as_bytes(), frag.as_slice(), set_aside.as_slice()])
                .unwrap();
            while let Some(row) = found.next().unwrap() {
                let kind: String = row.get(0).unwrap();
                let key_bytes: Vec<u8> = row.get(1).unwrap();
                let position: i64 = row.get(2).unwrap();
                let chunk_no: i64 = row.get(3).unwrap();
                let chunk: Vec<u8> = row.get(4).unwrap();
                chunk_rows.push(json!({
                    "kind": kind.clone(),
                    "key": hex(&key_bytes),
                    "position": position,
                    "chunk_no": chunk_no,
                    "chunk": hex(&chunk),
                }));
                chunks
                    .entry((kind, key_bytes, position))
                    .or_default()
                    .extend_from_slice(&chunk);
            }
        }
        let mut stmt = conn
            .prepare(&format!(
                "SELECT * FROM records WHERE {file_key} ORDER BY kind, key_bytes, position"
            ))
            .expect("previous-release per-file probe requires the Tail row schema");
        let names: Vec<String> = stmt.column_names().into_iter().map(String::from).collect();
        let mut out = Vec::new();
        let mut found = stmt
            .query(params![key.as_bytes(), frag.as_slice(), set_aside.as_slice()])
            .unwrap();
        while let Some(row) = found.next().unwrap() {
            let mut columns = serde_json::Map::new();
            for (n, name) in names.iter().enumerate() {
                columns.insert(name.clone(), cell(row.get(n).unwrap()));
            }
            let kind: String = row.get("kind").unwrap();
            let key_bytes: Vec<u8> = row.get("key_bytes").unwrap();
            let position: i64 = row.get("position").unwrap();
            let version: i64 = row.get("value_version").unwrap();
            let inline: Option<Vec<u8>> = row.get("inline_value").unwrap();
            let stored = inline.unwrap_or_else(|| {
                chunks
                    .get(&(kind.clone(), key_bytes.clone(), position))
                    .cloned()
                    .unwrap_or_default()
            });
            let head = match (kind.as_str(), version) {
                ("tail.head", INLINE) => Some(hex(&stored)),
                ("tail.head", ZSTD_INLINE) => Some(hex(
                    &zstd::stream::decode_all(stored.as_slice())
                        .expect("previous-release probe expands a zstd Tail head"),
                )),
                _ => None,
            };
            out.push(json!({
                "kind": kind,
                "key": hex(&key_bytes),
                "position": position,
                "columns": columns,
                "value": hex(&stored),
                "head": head,
            }));
        }
        json!({ "rows": out, "chunks": chunk_rows })
    }

__FACT_PAGES__

    /// What the previous release decides for one file: its session-fact pages
    /// when it keeps reading the file, or why it holds it. Also the file's
    /// length and committed sealed offset, so the harness can see progress.
    fn facts<S: TailSource>(index: &ScanIndex, key: &str, name: &str) -> serde_json::Value {
        let facts = match state_v2::load_head(index, key, S::REDUCTION_REVISION) {
            Ok(Some(head)) => {
                let mut acc = SnapshotAccumulator::new(S::SOURCE);
                S::decode_head(head.revision, &head.body, &mut acc).unwrap_or_else(|error| {
                    panic!("previous release decodes a supported {name} Tail head: {error:?}")
                });
                match fact_pages::<S>(index, key, &head, name) {
                    Ok(pages) => {
                        let pages: serde_json::Map<String, serde_json::Value> = pages
                            .iter()
                            .map(|(page, bytes)| (page.to_string(), hex(bytes).into()))
                            .collect();
                        json!({ "pages": pages })
                    }
                    Err(reason) => json!({ "held": reason }),
                }
            }
            Err(error)
                if error
                    .chain()
                    .any(|cause| cause.downcast_ref::<Hold>() == Some(&Hold::Future)) =>
            {
                json!({ "held": "newer head" })
            }
            Err(error) => {
                panic!("previous release could not load the {name} Tail head: {error:#}")
            }
            Ok(None) => panic!("committed {name} Tail head missing"),
        };
        json!({
            "facts": facts,
            "sealed_offset": committed_sealed_offset(S::SOURCE, index, key),
            "length": fs::metadata(key).ok().map(|metadata| metadata.len()),
        })
    }

    fn write_report(
        root: &Path,
        store_refused: bool,
        files: serde_json::Map<String, serde_json::Value>,
        read: &[PathBuf],
        acquisitions: &[(PathBuf, String)],
    ) {
        let read: Vec<String> = read.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        let acquisitions: Vec<(String, &str)> = acquisitions
            .iter()
            .map(|(p, mode)| (p.to_string_lossy().into_owned(), mode.as_str()))
            .collect();
        let report = json!({
            "store_refused": store_refused,
            "files": files,
            "read": read,
            "acquisitions": acquisitions,
        });
        fs::write(root.join("carry-report.json"), serde_json::to_vec(&report).unwrap()).unwrap();
    }

    /// The previous release opens the target's store (or refuses it whole) and
    /// collects a fresh file. It records each file's rows and its own decision
    /// before and after; the harness then checks them.
    fn holds_newer<S: TailSource>(
        name: &str,
        dir_var: &str,
        marker: &str,
        scan: impl FnOnce(&Manifest, ScanIndex) -> (ScanIndex, Vec<PathBuf>, Vec<(PathBuf, String)>),
    ) {
        let root = PathBuf::from(std::env::var_os(dir_var).unwrap());
        let manifest: Manifest =
            serde_json::from_slice(&fs::read(root.join("manifest.json")).unwrap()).unwrap();
        let path = &manifest.index_path;
        let rows_before: BTreeMap<_, _> = manifest
            .tail_keys
            .iter()
            .map(|key| (key.as_str(), rows(path, key)))
            .collect();
        let index = match ScanIndex::load(path) {
            Ok(index) => index,
            Err(error)
                if error.chain().any(|cause| {
                    matches!(
                        cause.downcast_ref::<Hold>(),
                        Some(Hold::NewerSchema | Hold::Future | Hold::UnknownRecordKind)
                    )
                }) =>
            {
                let files = rows_before
                    .iter()
                    .map(|(&key, before)| {
                        let after = rows(path, key);
                        (key.to_owned(), json!({ "before": before, "after": after }))
                    })
                    .collect();
                write_report(&root, true, files, &[], &[]);
                fs::write(
                    root.join("held.json"),
                    serde_json::to_vec(&manifest.tail_keys).unwrap(),
                )
                .unwrap();
                println!("{marker}_STORE_REFUSED");
                return;
            }
            Err(error) => {
                panic!("previous release failed to open the {name} per-file carry store: {error:#}")
            }
        };
        let facts_before: BTreeMap<_, _> = rows_before
            .keys()
            .map(|&key| (key, facts::<S>(&index, key, name)))
            .collect();
        let (index, read, acquisitions) = scan(&manifest, index);
        assert!(
            read.iter()
                .any(|path| path == Path::new(&manifest.control_key)),
            "previous release did not read the fresh {name} control file"
        );
        let control = state_v2::load_head(&index, &manifest.control_key, S::REDUCTION_REVISION)
            .expect("previous release can open the saved control checkpoint")
            .expect("previous release committed the control file's Tail head");
        assert!(!control.metadata_only);
        let mut files = serde_json::Map::new();
        let mut held_keys = Vec::new();
        for (&key, before) in &facts_before {
            if before["facts"].get("held").is_some() {
                held_keys.push(key);
            }
            let mut before = before.clone();
            let stored = &rows_before[key];
            before["rows"] = stored["rows"].clone();
            before["chunks"] = stored["chunks"].clone();
            let mut after = facts::<S>(&index, key, name);
            let stored = rows(path, key);
            after["rows"] = stored["rows"].clone();
            after["chunks"] = stored["chunks"].clone();
            files.insert(key.to_owned(), json!({ "before": before, "after": after }));
        }
        write_report(&root, false, files, &read, &acquisitions);
        fs::write(
            root.join("held.json"),
            serde_json::to_vec(&held_keys).unwrap(),
        )
        .unwrap();
        println!(
            "{marker}_HELD files_read={} files_held={}",
            read.len(),
            held_keys.len()
        );
    }

    fn acquisitions(scanner: &E2ScanFixture) -> Vec<(PathBuf, String)> {
        scanner
            .acquisitions
            .lock()
            .unwrap()
            .iter()
            .map(|read| (read.path.clone(), format!("{:?}", read.mode)))
            .collect()
    }

    #[test]
    fn holds_newer_tail_files() {
        holds_newer::<Claude>(
            "Claude Code",
            "OTTTO_PER_FILE_CARRY_DIR",
            "PREVIOUS_RELEASE_PER_FILE",
            |manifest, index| {
                let source = SnapshotSource::ClaudeCode;
                let scanner = E2ScanFixture::clocked_collection();
                __BEGIN_PASS__
                let (mut index, mut scan, _) = scanner.scan(
                    std::slice::from_ref(&manifest.corpus_root),
                    &manifest.support,
                    index,
                    32,
                    true,
                    &BTreeMap::new(),
                    &[],
                );
                finalize_scan_after_policy(source, &mut scan, &mut index);
                index
                    .save(&manifest.index_path)
                    .expect("previous release saves the completed per-file scan");
                (index, scanner.paths(), acquisitions(&scanner))
            },
        );
    }

    #[test]
    fn holds_newer_codex_tail_files() {
        holds_newer::<Codex>(
            "Codex",
            "OTTTO_CODEX_PER_FILE_CARRY_DIR",
            "PREVIOUS_RELEASE_CODEX_PER_FILE",
            |manifest, index| {
                let source = SnapshotSource::Codex;
                let scanner = E2ScanFixture::default();
                let (mut index, mut scan, _) = scanner.scan_other(
                    source,
                    std::slice::from_ref(&manifest.corpus_root),
                    &manifest.support,
                    index,
                    true,
                );
                // The Tail store needs no capture-boundary pass, which older
                // releases lack.
                finalize_scan_after_policy(source, &mut scan, &mut index);
                index
                    .save(&manifest.index_path)
                    .expect("previous release saves the completed per-file scan");
                (index, scanner.paths(), acquisitions(&scanner))
            },
        );
    }
}
'''

# The previous release's own session-fact decision, `load::check_fact_tags`:
# it keeps every page it reads or skips, and holds the file on any other
# newer fact.
FACT_PAGES_OWN_DECISION = r'''
    fn fact_pages<S: TailSource>(
        index: &ScanIndex,
        key: &str,
        head: &TailHead,
        name: &str,
    ) -> Result<BTreeMap<u64, Vec<u8>>, String> {
        let mut pages = BTreeMap::new();
        let checked = super::load::check_fact_tags(index, key, head, |page, bytes| {
            pages.insert(page, bytes);
        });
        match checked {
            Ok(()) => Ok(pages),
            Err(error)
                if error
                    .chain()
                    .any(|cause| cause.downcast_ref::<Hold>() == Some(&Hold::Future)) =>
            {
                Err("newer session fact".into())
            }
            Err(error) => {
                panic!("previous release could not check the {name} session facts: {error:#}")
            }
        }
    }
'''

# A source without `check_fact_tags` reads facts only through
# `read_fact_page`, so a fact it cannot read holds the file.
FACT_PAGES_READ = r'''
    fn fact_pages<S: TailSource>(
        index: &ScanIndex,
        key: &str,
        head: &TailHead,
        name: &str,
    ) -> Result<BTreeMap<u64, Vec<u8>>, String> {
        let mut acc = SnapshotAccumulator::new(S::SOURCE);
        S::decode_head(head.revision, &head.body, &mut acc).unwrap_or_else(|error| {
            panic!("previous release decodes a supported {name} Tail head: {error:?}")
        });
        let mut pages = BTreeMap::new();
        let mut held = None;
        state_v2::load_tail(index, key, head, |collection, page, bytes| {
            if collection == state_v2::Collection::SessionFacts {
                match super::read_fact_page(page, &bytes, &mut acc) {
                    Ok(()) => {}
                    Err(super::ReconstructCause::Incompatible(_)) => {
                        held = Some(format!("newer session fact at slot {page}"));
                    }
                    Err(error) => panic!(
                        "previous release could not decode {name} session fact {page}: {error:?}"
                    ),
                }
                pages.insert(page, bytes);
            }
            Ok(())
        })
        .unwrap_or_else(|error| {
            panic!("previous release reads the committed {name} Tail pages: {error:#}")
        });
        held.map_or(Ok(pages), Err)
    }
'''

# Each per-file leg: its label, the previous-release probe test, its marker and
# the environment variable naming its carry folder.
PER_FILE_LEGS = (
    ("Claude", "holds_newer_tail_files", "PREVIOUS_RELEASE_PER_FILE",
     "OTTTO_PER_FILE_CARRY_DIR"),
    ("Codex", "holds_newer_codex_tail_files", "PREVIOUS_RELEASE_CODEX_PER_FILE",
     "OTTTO_CODEX_PER_FILE_CARRY_DIR"),
)

# The one later session fact a skip-capable previous release reads past:
# (fact kind, fact version). On its next checkpoint it drops that page.
SKIPPED_FACT = (6, 1)

# A held file keeps its reduction and every page. Its owner may still update
# its upload-debt record, which writes only these, named in full:
#   * rows of kind `tail.revision` (the revisions);
#   * `tail.frag` rows whose owner is the revisions collection (a revision too
#     long for one row);
#   * inside `tail.head`, the parts in HEAD_DEBT_PARTS.
# Every other row, including every `tail.page.*` row, and every other head part
# (the reduction, its revision, every other membership entry, the
# representation, inventory and job) must stay byte-identical.
HELD_DEBT_ROW_KINDS = ("tail.revision",)
# `Collection::Revisions` in state_v2/tail.rs, and its fragment owner id.
REVISIONS_COLLECTION = 13
REVISION_FRAGMENT_OWNER = REVISIONS_COLLECTION + 2
HEAD_DEBT_PARTS = ("next_revision_id", "debt_summary", "revision_membership")
HEAD_ENVELOPES = (1, 2)
MEMBERSHIP_BYTES = 54
DEBT_SUMMARY_BYTES = 15


def decode_head(value):
    """A Tail head's parts, from its logical bytes (state_v2/tail.rs
    `encode_head`). Anything after the parts byte (inventory, job, write
    generation, reduction) stays one opaque part."""
    data = bytes.fromhex(value)
    at = 0

    def take(n):
        nonlocal at
        if at + n > len(data):
            raise ValueError("short Tail head")
        at += n
        return data[at - n:at]

    parts = {"revision": take(4).hex()}
    membership = {}
    for _ in range(take(1)[0]):
        entry = take(MEMBERSHIP_BYTES)
        if entry[0] in membership:
            raise ValueError("repeated Tail membership entry")
        membership[entry[0]] = entry.hex()
    envelope = take(2)
    if envelope[0] not in HEAD_ENVELOPES:
        raise ValueError("unknown Tail head envelope")
    parts["envelope"] = envelope.hex()
    parts["next_revision_id"] = take(8).hex()
    parts["debt_summary"] = take(DEBT_SUMMARY_BYTES).hex()
    parts["parts"] = take(1).hex()
    parts["rest"] = data[at:].hex()
    parts["revision_membership"] = membership.pop(REVISIONS_COLLECTION, None)
    parts["membership"] = membership
    return parts


def debt_row(row):
    """Whether a row is upload-debt bookkeeping a held file may change."""
    if row["kind"] in HELD_DEBT_ROW_KINDS:
        return True
    if row["kind"] != "tail.frag":
        return False
    # Fragment key: file digest (32), owner id (8), owner position (8).
    key = bytes.fromhex(row["key"])
    return len(key) == 48 and int.from_bytes(key[32:40], "big") == REVISION_FRAGMENT_OWNER


def head_debt_only(old, new):
    """None when two heads differ only in HEAD_DEBT_PARTS, else what differs."""
    if not (old.get("head") and new.get("head")):
        return ["undecoded head value"]
    try:
        old_parts, new_parts = decode_head(old["head"]), decode_head(new["head"])
    except ValueError as error:
        return [str(error)]
    changed = [part for part in old_parts
               if part not in HEAD_DEBT_PARTS and old_parts[part] != new_parts[part]]
    return changed or None


def row_id(row):
    """A stored row's primary key: kind, key and position."""
    return row["kind"], row["key"], row["position"]


def chunk_shape(snapshot):
    """Chunk rows the store reader rejects: a chunk with no owner row, a chunk
    under an inline owner, or an out-of-line owner whose chunk numbers are not
    exactly 0 to its chunk count minus one."""
    owners = {row_id(row): row for row in snapshot["rows"]}
    numbers = {}
    for chunk in snapshot["chunks"]:
        numbers.setdefault(row_id(chunk), []).append(chunk["chunk_no"])
    problems = []
    for at in sorted(set(owners) | set(numbers)):
        owner, found = owners.get(at), sorted(numbers.get(at, []))
        label = f"{at[0]} key={at[1][:16]} position={at[2]}"
        if owner is None:
            problems.append(f"{label}: chunk rows {found} with no owner row")
        elif owner["columns"].get("inline_value") is not None:
            if found:
                problems.append(f"{label}: chunk rows {found} under an inline row")
        elif found != list(range(owner["columns"].get("chunk_count", len(found)))) or not found:
            problems.append(f"{label}: chunk numbers {found} do not match the row")
    return problems


def shape_problems(before, after):
    return [f"{side}: {problem}" for side, snapshot in (("before", before), ("after", after))
            for problem in chunk_shape(snapshot)]


def row_changes(before, after, allow_debt):
    """Stored rows that changed, as text, and how many debt rows changed.
    Compares every `records` row and every physical `value_chunks` row
    (owner, key, position, chunk number and bytes). Without `allow_debt`
    every row must be byte-identical; with it, only the permitted debt rows
    and the chunk rows they own may change."""
    changes = shape_problems(before, after)
    old = {row_id(row): row for row in before["rows"]}
    new = {row_id(row): row for row in after["rows"]}
    debt, permitted = 0, set()
    for at in sorted(set(old) | set(new)):
        a, b = old.get(at), new.get(at)
        if a is not None and b is not None and (a["columns"], a["value"]) == (b["columns"], b["value"]):
            continue
        label = f"{at[0]} key={at[1][:16]} position={at[2]}"
        if allow_debt and debt_row(a or b):
            debt += 1
            permitted.add(at)
            continue
        if allow_debt and at[0] == "tail.head" and a is not None and b is not None:
            changed = head_debt_only(a, b)
            if changed is None:
                debt += 1
                permitted.add(at)
                continue
            changes.append(f"{label}: head parts changed beyond debt: {', '.join(changed)}")
            continue
        if a is None:
            changes.append(f"{label}: added")
        elif b is None:
            changes.append(f"{label}: removed")
        else:
            changes.append(f"{label}: changed ({a['value'][:48]} -> {b['value'][:48]})")

    def chunk_id(chunk):
        return row_id(chunk) + (chunk["chunk_no"],)

    old = {chunk_id(chunk): chunk["chunk"] for chunk in before["chunks"]}
    new = {chunk_id(chunk): chunk["chunk"] for chunk in after["chunks"]}
    for at in sorted(set(old) | set(new)):
        if old.get(at) == new.get(at):
            continue
        if at[:3] in permitted:
            debt += 1
            continue
        state = "added" if at not in old else "removed" if at not in new else "changed"
        changes.append(f"chunk {at[0]} key={at[1][:16]} position={at[2]} chunk_no={at[3]}: {state}")
    return changes, debt


def leb128_pair(value):
    """The first two varints of a session-fact page: its kind and version."""
    data, at, out = bytes.fromhex(value), 0, []
    for _ in range(2):
        number, shift = 0, 0
        while True:
            if at >= len(data) or shift > 63:
                return None
            byte = data[at]
            at += 1
            number |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
        out.append(number)
    return tuple(out)


def skipped_fact(slot, value):
    return int(slot) == SKIPPED_FACT[0] and leb128_pair(value) == SKIPPED_FACT


def check_held(key, entry, read, modes):
    """A held file: never read, and only its upload-debt record may change."""
    problems = []
    if key in read or modes:
        problems.append(f"the previous release read a file it holds ({modes})")
    changes, debt = row_changes(entry["before"], entry["after"], True)
    return problems + changes, {"debt_rows_changed": debt}


def check_kept(entry, modes):
    """A file the previous release reads on: it progresses by a Tail read and
    no Full, drops at most the skipped fact's page, and keeps every other
    session-fact page byte-identical. A file it did not need to read changes
    no more than a held file."""
    before, after = entry["before"], entry["after"]
    problems, counts = [], {"skipped_fact_pages_dropped": 0, "debt_rows_changed": 0}
    old_pages = before["facts"]["pages"]
    new_pages = after["facts"].get("pages")
    if new_pages is None:
        problems.append(f"held after the scan ({after['facts'].get('held')})")
        new_pages = old_pages
    for slot in sorted(set(old_pages) - set(new_pages), key=int):
        if skipped_fact(slot, old_pages[slot]):
            counts["skipped_fact_pages_dropped"] += 1
        else:
            problems.append(f"dropped session-fact page {slot} (kind, version "
                            f"{leb128_pair(old_pages[slot])})")
    for slot in sorted(set(new_pages) - set(old_pages), key=int):
        problems.append(f"added session-fact page {slot}")
    for slot in sorted(set(old_pages) & set(new_pages), key=int):
        if old_pages[slot] != new_pages[slot]:
            problems.append(f"changed session-fact page {slot}")
    if any(mode.startswith("Full") for mode in modes):
        problems.append(f"read in full ({modes})")
    length, sealed = before.get("length"), before.get("sealed_offset")
    grew = length is not None and (sealed is None or length > sealed)
    if grew:
        if not modes or any(mode != "Tail" for mode in modes):
            problems.append(f"grew but was not read by Tail ({modes})")
        progressed = after.get("sealed_offset")
        if progressed is None or (sealed is not None and progressed <= sealed):
            problems.append(f"checkpoint did not progress ({sealed} -> {progressed})")
        problems.extend(shape_problems(before, after))
    else:
        changes, counts["debt_rows_changed"] = row_changes(before, after, True)
        problems.extend(changes)
    return problems, counts


def check_per_file_report(report):
    """Every problem in one leg's report, and its counts."""
    read = set(report["read"])
    modes = {}
    for path, mode in report["acquisitions"]:
        modes.setdefault(path, []).append(mode)
    failures = []
    summary = {"files_held": 0, "files_kept": 0, "files_refused": 0,
               "skipped_fact_pages_dropped": 0, "debt_rows_changed": 0}
    for key, entry in sorted(report["files"].items()):
        name = Path(key).name
        if report["store_refused"]:
            summary["files_refused"] += 1
            problems, _ = row_changes(entry["before"], entry["after"], False)
            counts = {}
        elif "held" in entry["before"]["facts"]:
            summary["files_held"] += 1
            problems, counts = check_held(key, entry, read, modes.get(key, []))
        else:
            summary["files_kept"] += 1
            problems, counts = check_kept(entry, modes.get(key, []))
        for count, n in counts.items():
            summary[count] += n
        failures.extend(f"{name}: {problem}" for problem in problems)
    return failures, summary


# Probe calls whose signature changed in the previous release's own source.
# Each is picked from that source's signature (parameter types, not names),
# never from a version string. Releases up to 0.1.271 take the original
# arguments, so their probes are byte-identical to before; later ones take
# fewer. The probes check and save the same things either way.
BEGIN_PASS_WITH_INDEX = "scanner.begin_pass(source, &manifest.support, &manifest.index_path);"
BEGIN_PASS_SOURCE_ONLY = "scanner.begin_pass(source);"
LOAD_LOCKED_WITH_CUSTODY = "load_locked(&path, false, published(&path).unwrap())"
LOAD_LOCKED_PATH_ONLY = "load_locked(&path)"
FIXTURE = "crates/ottto-service/src/snapshots/e2_pipeline_scan_fixture.rs"
RUNTIME = "crates/ottto-service/src/snapshots/state_v2/runtime.rs"
SNAPSHOTS = "crates/ottto-service/src/snapshots.rs"
SOURCE_LOAD = "crates/ottto-service/src/snapshots/scan_index/load.rs"
BEGIN_PASS_FORMS = (
    (re.compile(r"\bfn begin_pass\(\s*&self,\s*\w+: SnapshotSource,\s*\w+: &Path,"
                r"\s*\w+: &Path,?\s*\)"), BEGIN_PASS_WITH_INDEX),
    (re.compile(r"\bfn begin_pass\(\s*&self,\s*\w+: SnapshotSource,?\s*\)"),
     BEGIN_PASS_SOURCE_ONLY),
)
LOAD_LOCKED_FORMS = (
    (re.compile(r"\bfn load_locked\(\s*\w+: &Path,\s*\w+: bool,\s*\w+: bool,?\s*\)"),
     LOAD_LOCKED_WITH_CUSTODY),
    (re.compile(r"\bfn load_locked\(\s*\w+: &Path,?\s*\)"), LOAD_LOCKED_PATH_ONLY),
)
SOURCE_LOAD_FORMS = (
    (re.compile(r"\bfn load_for_snapshot_source_with_origin\(\s*\w+: &Path,"
                r"\s*\w+: SnapshotSource,\s*\w+: &Path,?\s*\)"),
     '\n            ScanIndex::load_for_snapshot_source_with_origin(&path, source, &root.join("support"))'),
    (re.compile(r"\bfn load_for_snapshot_source_with_origin\(\s*\w+: &Path,"
                r"\s*\w+: SnapshotSource,?\s*\)"),
     " ScanIndex::load_for_snapshot_source_with_origin(&path, source)"),
)

ROLLBACK_OPEN_WRITER = (
    "snapshots::state_v2::runtime::tests::hydrate_parity::write_rollback_open_fixture"
)
ROLLBACK_OPEN_INDEX = (Path("support/snapshots/destinations") / ("a" * 64)
                       / "claude_code-test-scan-index.json")
ROLLBACK_OPEN_TEST = "snapshots::previous_release_rollback_open::opens_purged_claude_store"
ROLLBACK_OPEN_PROBE = r'''
#[cfg(test)]
mod previous_release_rollback_open {
    use super::{ScanIndex, ScanIndexLoadOrigin, SnapshotSource};
    use serde::Deserialize;
    use std::collections::{BTreeMap, BTreeSet};
    use std::{fs, path::PathBuf};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Manifest {
        file_stamps: BTreeMap<String, String>,
        accepted_snapshot_fingerprints: BTreeSet<String>,
    }

    #[test]
    fn opens_purged_claude_store() {
        let root = PathBuf::from(std::env::var_os("OTTTO_ROLLBACK_OPEN_DIR").unwrap());
        let path = root.join("__INDEX_PATH__");
        let manifest: Manifest =
            serde_json::from_slice(&fs::read(root.join("manifest.json")).unwrap()).unwrap();
        assert!(!manifest.file_stamps.is_empty());
        assert!(manifest.file_stamps.values().all(|stamp| !stamp.is_empty()));
        assert!(!manifest.accepted_snapshot_fingerprints.is_empty());
        let source = SnapshotSource::ClaudeCode;
        let loaded =__LOAD__;
        let (index, origin) = loaded.unwrap_or_else(|error| {
            panic!("previous release refused the purged Claude store: {error:#}")
        });
        assert_eq!(origin, ScanIndexLoadOrigin::Loaded);
        assert!(index.v2().persistence_v2.is_some());
        assert!(index.decode_holds.is_empty());
        assert_eq!(super::scan_index_load_drops_for_test(), Default::default());
        assert!(super::scan_index_containment_lines_for_test().is_empty());
        assert!(index.claude_usage_family_witnesses.is_empty());
        assert!(index.claude_usage_authority_quarantine.is_empty());
        let file_stamps: BTreeMap<_, _> = index
            .files
            .iter()
            .map(|(key, entry)| (key.clone(), entry.source_file_fingerprint.clone()))
            .collect();
        assert_eq!(file_stamps, manifest.file_stamps);
        assert_eq!(
            &*index.accepted_snapshot_fingerprints,
            &manifest.accepted_snapshot_fingerprints
        );
        println!("\nROLLBACK_OPEN previous=__PREVIOUS__ refusals=0");
    }
}
'''


# Rust raw, plain and byte string literals, char literals, line and doc
# comments, and the start of a block comment, in the order they must be tried.
RUST_TOKEN = re.compile(r'b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?\'(?:\\.|[^\'\\\n])\'|//[^\n]*|/\*',
                        re.DOTALL)
BLOCK_COMMENT_EDGE = re.compile(r"/\*|\*/")


def code_only(text):
    """Rust source with each comment (nested blocks included) blanked and each
    string or char literal emptied, so quoted or commented-out text never counts."""
    out, pos = [], 0
    while token := RUST_TOKEN.search(text, pos):
        out.append(text[pos:token.start()])
        pos = token.end()
        if token.group().startswith("/*"):
            depth = 1
            while depth and (edge := BLOCK_COMMENT_EDGE.search(text, pos)):
                depth += 1 if edge.group() == "/*" else -1
                pos = edge.end()
            if depth:
                pos = len(text)
        out.append(" " if token.group().startswith("/") else '""')
    out.append(text[pos:])
    return "".join(out)


def api_call(old, relative, forms, name):
    """The call for the one declaration of a known signature in the previous source."""
    path = old / relative
    text = code_only(path.read_text()) if path.is_file() else ""
    counts = [(len(pattern.findall(text)), call) for pattern, call in forms]
    total = sum(n for n, _ in counts)
    if total != 1:
        raise RuntimeError(f"previous-release probe: {name} in {path} has {total} declarations "
                           f"of known signatures ({', '.join(str(n) for n, _ in counts)} by "
                           "form), expected exactly 1")
    return next(call for n, call in counts if n)


def begin_pass_call(old):
    return api_call(old, FIXTURE, BEGIN_PASS_FORMS, "E2ScanFixture::begin_pass")


def load_locked_call(old):
    return api_call(old, RUNTIME, LOAD_LOCKED_FORMS, "state_v2 load_locked")


def progress_probe(old):
    """The store-wide progress probe for the previous release's source."""
    return PROGRESS_PROBE.replace("__LOAD_LOCKED__", load_locked_call(old))


def per_file_probe(old):
    """The probe for the previous release's source, with how it decides a hold."""
    probe = PER_FILE_PROBE.replace("__BEGIN_PASS__", begin_pass_call(old))
    load = old / "crates/ottto-service/src/snapshots/tail_source/load.rs"
    if load.is_file() and re.search(r"\bfn check_fact_tags\b", load.read_text()):
        return probe.replace("__FACT_PAGES__", FACT_PAGES_OWN_DECISION), "check_fact_tags"
    return probe.replace("__FACT_PAGES__", FACT_PAGES_READ), "read_fact_page"


def rollback_open_probe(old, previous):
    load = api_call(old, SOURCE_LOAD, SOURCE_LOAD_FORMS,
                    "ScanIndex::load_for_snapshot_source_with_origin")
    return (ROLLBACK_OPEN_PROBE.replace("__LOAD__", load)
            .replace("__INDEX_PATH__", ROLLBACK_OPEN_INDEX.as_posix())
            .replace("__PREVIOUS__", previous))


CAPABILITY = re.compile(r"\(\s*(\d+),")
LAYOUT = re.compile(r"\(\s*(\d+|[A-Z_]+_LAYOUT),")


def run(args, **kwargs):
    result = subprocess.run(args, check=False, text=True, **kwargs)
    if result.returncode and result.stdout is not None:
        print(result.stdout, flush=True)
    result.check_returncode()
    return result


def cargo_test(tree, name, env, markers, count=1, ignored=False, exact=False, *,
               captured_marker=None):
    output_flag = "--show-output" if captured_marker is not None else "--nocapture"
    args = ["cargo", "test", "-p", "ottto-service", "--lib", "--locked", name,
            "--", output_flag, "--test-threads=1"]
    if ignored:
        args.append("--ignored")
    if exact:
        args.append("--exact")
    result = run(args, cwd=tree, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, flush=True)
    if not re.search(rf"test result: ok\. {count} passed; 0 failed;", result.stdout):
        raise RuntimeError(f"{name}: expected exactly {count} test(s) to run and pass")
    for marker in markers:
        if marker not in result.stdout:
            raise RuntimeError(f"{name}: marker {marker} missing")
    if captured_marker is not None:
        # libtest labels captured output with the exact test name and lists
        # successful tests after those sections.
        _, header, output = result.stdout.partition(f"\n---- {name} stdout ----\n")
        output, footer, _ = output.rpartition("\nsuccesses:\n")
        if not (header and footer and output.splitlines().count(captured_marker) == 1):
            raise RuntimeError(f"{name}: expected one {captured_marker} line in test output")
    return result.stdout


def history_max(text, start, pattern):
    """Highest entry of a `(n, "...")` history array that begins at `start`."""
    body = text.split(start, 1)[1].split("\n];", 1)[0]
    return max(int(n) for n in pattern.findall(body) if n.isdigit())


def barriers(tree):
    state = tree / "crates/ottto-service/src/snapshots/state_v2"
    capability = history_max((state / "sqlite/migrations.rs").read_text(),
                             "WRITER_CAPABILITIES_HISTORY: &[", CAPABILITY)
    catalogue = (state / "catalogue.rs").read_text()
    named = dict(re.findall(r"const ([A-Z_]+_LAYOUT): u32 = (\d+);", catalogue))
    body = catalogue.split("LAYOUTS_HISTORY: &[", 1)[1].split("\n];", 1)[0]
    layouts = [int(named.get(n, n)) for n in LAYOUT.findall(body)
               if n.isdigit() or n in named]
    return capability, max(layouts)


def channel(tree):
    found = re.search(r'^channel = "(.*)"$', (tree / "rust-toolchain.toml").read_text(), re.M)
    if not found:
        raise RuntimeError("no channel in rust-toolchain.toml")
    return found.group(1)


def archive_previous(repo, root, previous):
    if subprocess.run(["git", "cat-file", "-e", previous + "^{commit}"],
                      cwd=repo).returncode:
        run(["git", "fetch", "--no-tags", "origin", previous], cwd=repo)
    old = root / "old"
    old.mkdir()
    archive = root / "old.tar"
    run(["git", "archive", "--format=tar", "--output=" + str(archive), previous], cwd=repo)
    run(["tar", "-xf", str(archive), "-C", str(old)])
    archive.unlink()
    return old


def previous_test_env(repo, old, old_target, env):
    old_channel = channel(old)
    if old_channel != channel(repo):
        run(["rustup", "toolchain", "install", old_channel, "--profile", "minimal"])
    return dict(env, CARGO_TARGET_DIR=str(old_target), RUSTUP_TOOLCHAIN=old_channel)


def rollback_open(repo, root, previous):
    fixture = root / "rollback-store"
    fixture.mkdir(mode=0o700)
    print(f"rollback open: target fixture writer {ROLLBACK_OPEN_WRITER}", flush=True)
    try:
        cargo_test(repo, ROLLBACK_OPEN_WRITER,
                   dict(os.environ, OTTTO_ROLLBACK_OPEN_DIR=str(fixture)),
                   [], ignored=True, exact=True, captured_marker="ROLLBACK_OPEN_FIXTURE_WRITTEN")
    except RuntimeError as error:
        raise RuntimeError("--rollback-open requires the target to provide and run the ignored "
                           f"fixture writer {ROLLBACK_OPEN_WRITER}: {error}") from error
    index_path = fixture / ROLLBACK_OPEN_INDEX
    for path in (index_path, index_path.with_name(index_path.name + ".v2.sqlite"),
                 fixture / "manifest.json"):
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"rollback fixture writer did not leave {path.relative_to(fixture)}")

    # Keep the whole published store and its binding together. The old load
    # may write or recover state in the copy.
    copied = root / "rollback-copy"
    shutil.copytree(fixture, copied)
    old = archive_previous(repo, root, previous)
    snapshots = old / SNAPSHOTS
    snapshots.write_text(snapshots.read_text() + rollback_open_probe(old, previous))
    old_env = previous_test_env(repo, old, root / "old-target",
                                dict(os.environ, OTTTO_ROLLBACK_OPEN_DIR=str(copied)))
    print(f"rollback open: previous {previous} probe {ROLLBACK_OPEN_TEST}", flush=True)
    output = cargo_test(old, ROLLBACK_OPEN_TEST, old_env, [], exact=True)
    receipt = f"ROLLBACK_OPEN previous={previous} refusals=0"
    if output.splitlines().count(receipt) != 1:
        raise RuntimeError(f"rollback open: expected one receipt line: {receipt}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", required=True,
                        help="full SHA of the previous release's source commit")
    parser.add_argument("--tree", default=".", help="the target tree (default: cwd)")
    parser.add_argument("--rollback-open", action="store_true",
                        help="only verify that the previous release opens the target's purged Claude store")
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != "Linux":
        raise SystemExit("CI Linux only; do not execute on a developer machine")
    if not re.fullmatch(r"[0-9a-f]{40}", args.previous):
        raise SystemExit("--previous must be a full commit SHA")
    repo = Path(args.tree).resolve()
    temp = os.environ.get("TMPDIR") or os.environ["RUNNER_TEMP"]
    with tempfile.TemporaryDirectory(prefix="previous-release-carry-", dir=temp) as tmp:
        root = Path(tmp).resolve()
        if args.rollback_open:
            print("rollback open: skipping ordinary carry and running the fixture and open probe",
                  flush=True)
            rollback_open(repo, root, args.previous)
            return
        progress = root / "progress"
        telemetry = root / "telemetry"
        per_file = root / "per-file"
        codex_per_file = root / "per-file-codex"
        for directory in (progress, telemetry, per_file, codex_per_file):
            directory.mkdir(mode=0o700)
        env = dict(os.environ, OTTTO_PROGRESS_CARRY_DIR=str(progress),
                   OTTTO_OTEL_CARRY_ROOT=str(telemetry), OTTTO_PER_FILE_CARRY_DIR=str(per_file),
                   OTTTO_CODEX_PER_FILE_CARRY_DIR=str(codex_per_file))

        # The previous release's source, with only the probes appended.
        old = archive_previous(repo, root, args.previous)
        new_barriers, old_barriers = barriers(repo), barriers(old)
        print(f"writer capability, catalogue layout: previous={old_barriers} "
              f"target={new_barriers}", flush=True)
        store_wide = new_barriers[0] > old_barriers[0]
        checks = []
        if store_wide:
            # 1. The target writes both stores.
            cargo_test(repo, "write_progress_rows_carry_fixture", env,
                       ["PROGRESS_CARRY_FIXTURE_WRITTEN"], ignored=True)
            child = "telemetry_only_oracle_tests::telemetry_only_carry_child"
            for stage in ("write", "checkpoint"):
                cargo_test(repo, child, dict(env, OTTTO_OTEL_CARRY_STAGE=stage), [])
            index_path, _, _ = json.loads((telemetry / "manifest.json").read_text())

            # 2. The previous release refuses both, changing no row.
            runtime = old / "crates/ottto-service/src/snapshots/state_v2/runtime.rs"
            runtime.write_text(runtime.read_text() + progress_probe(old))
            print(f"progress load_locked: {load_locked_call(old)}", flush=True)
            sync = old / "crates/ottto-service/src/snapshot_sync.rs"
            sync.write_text(sync.read_text() + TELEMETRY_PROBE)
        else:
            print("store-wide refusal: not applicable (no writer capability raise)", flush=True)

        cargo_test(repo, "write_per_file_carry_fixture", env,
                   ["PER_FILE_CARRY_FIXTURE_WRITTEN"], ignored=True)
        cargo_test(repo, "write_codex_per_file_carry_fixture", env,
                   ["CODEX_PER_FILE_CARRY_FIXTURE_WRITTEN"], ignored=True)
        tail_source = old / "crates/ottto-service/src/snapshots/tail_source.rs"
        if not tail_source.is_file():
            raise RuntimeError("previous-release per-file probe requires snapshots/tail_source.rs")
        probe, classifier = per_file_probe(old)
        print(f"per-file hold decision: the previous release's {classifier}", flush=True)
        print(f"per-file begin_pass: {begin_pass_call(old)}", flush=True)
        tail_source.write_text(tail_source.read_text() + probe)
        old_target = root / "old-target"
        old_env = previous_test_env(repo, old, old_target, env)
        failed = []
        for label, test, marker, dir_var in PER_FILE_LEGS:
            try:
                output = cargo_test(old, f"previous_release_per_file_probe::{test}", old_env, [])
            except subprocess.CalledProcessError as error:
                # Cargo uses 101 for both compilation errors and test failures.
                print(f"PER_FILE_LEG_FAILED {label} (exit {error.returncode}): see the "
                      "previous-release probe output above. The probe requires ScanIndex, "
                      "E2ScanFixture, and the state_v2 Tail and session-fact readers in "
                      "that source.", flush=True)
                failed.append(label)
                continue
            if not re.search(rf"{marker}_(?:HELD|STORE_REFUSED)\b", output):
                print(f"PER_FILE_LEG_FAILED {label}: no hold or refusal reported", flush=True)
                failed.append(label)
                continue
            report = json.loads((Path(env[dir_var]) / "carry-report.json").read_text())
            problems, summary = check_per_file_report(report)
            print(f"PER_FILE_CHECK {label} " + " ".join(f"{k}={v}" for k, v in summary.items()),
                  flush=True)
            if problems:
                print(f"PER_FILE_LEG_FAILED {label}:\n  " + "\n  ".join(problems), flush=True)
                failed.append(label)
        if failed:
            raise RuntimeError("previous-release per-file probe failed for: " + ", ".join(failed))
        if store_wide:
            cargo_test(old, "previous_release_carry_probe_",
                       dict(old_env, OTTTO_OTEL_CARRY_INDEX=index_path),
                       ["PREVIOUS_RELEASE_PROGRESS_REFUSED", "PREVIOUS_RELEASE_TELEMETRY_REFUSED"],
                       count=2)
        shutil.rmtree(old_target)

        if store_wide:
            # 3. The target reads back exactly what it wrote.
            cargo_test(repo, "verify_progress_rows_carry_reupgrade", env,
                       ["PROGRESS_CARRY_REUPGRADE_VERIFIED"], ignored=True)
            cargo_test(repo, child, dict(env, OTTTO_OTEL_CARRY_STAGE="verify"), [])
            checks.extend(["progress_store_refused_as_newer", "telemetry_store_refused_as_newer",
                           "refused_opens_changed_no_row", "reupgrade_equals_no_downgrade"])
        cargo_test(repo, "verify_per_file_carry_reupgrade", env,
                   ["PER_FILE_CARRY_REUPGRADE_VERIFIED"], ignored=True)
        cargo_test(repo, "verify_codex_per_file_carry_reupgrade", env,
                   ["CODEX_PER_FILE_CARRY_REUPGRADE_VERIFIED"], ignored=True)
        checks.extend(["per_file_hold_debt_only", "per_file_read_on_progress", "per_file_reupgrade",
                       "codex_per_file_hold_debt_only", "codex_per_file_read_on_progress",
                       "codex_per_file_reupgrade"])
        print(json.dumps({
            "status": "VERIFIED",
            "previous": args.previous,
            "barriers": {"previous": old_barriers, "target": new_barriers},
            "checks": checks,
        }))


if __name__ == "__main__":
    main()
