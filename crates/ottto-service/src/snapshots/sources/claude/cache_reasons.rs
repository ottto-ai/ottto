//! Optional Claude cache conditions for rows selected for upload.
use super::context_file_birth::ClaudeOpenedBirth;
use crate::context_counter::CacheChange;
use crate::snapshots::cache_observations::{CacheObservations, Operation};
use crate::snapshots::discovery::candidate_open::open_path_beneath_root;
use crate::snapshots::usage::cache_observations::upload::{
    cache_rows_held, cache_state_within_limits,
};
use crate::snapshots::{
    cache_state_from_patch, claude_index_path_member_ref, claude_request_identity, ScanIndex,
    SnapshotItem, SourceScanResult,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const TOOLS: &str = "claude_tools_changed";
const SYSTEM: &str = "claude_system_changed";
const MESSAGES: &str = "claude_messages_changed";

impl SourceScanResult {
    /// Restore accepted conditions before the ordinary whole-list or delta
    /// decision. Only new rows in the resulting offer can trigger a read.
    pub(crate) fn prepare_claude_cache_rows(
        &mut self,
        index: &ScanIndex,
        roots: &[PathBuf],
        accepted: &BTreeMap<String, Value>,
        prepare: impl Fn(&mut SnapshotItem) -> usize,
    ) {
        let mut remaining = 8 * 1024 * 1024;
        let mut paths = self
            .pending_finalization
            .iter()
            .filter(|p| p.parse_complete && p.parsed_snapshot_count == 1)
            .filter_map(|p| {
                let path = Path::new(&p.index_key);
                let member = claude_index_path_member_ref(path)?;
                let entry = index.files.get(&p.index_key)?;
                let root = roots.iter().find(|r| path.starts_with(r))?;
                (member.subagent_stem.is_none()
                    && entry.source_file_fingerprint == p.source_file_fingerprint)
                    .then_some((member.root, (root, path, entry)))
            })
            .collect::<BTreeMap<_, _>>();
        for item in &mut self.snapshots {
            let Some(patch) = item.cache_observations.as_mut() else {
                continue;
            };
            let prior = accepted.get(&crate::snapshot_sync::cache_session_key(
                &item.source_session_id,
            ));
            let held = cache_rows_held(prior);
            let mut restored = Vec::new();
            let mut carry = BTreeMap::new();
            let mut has_new_rows = false;
            for (position, op) in patch.operations.iter_mut().enumerate() {
                let Operation::Upsert { observation: row } = op else {
                    continue;
                };
                let Some(old) = held.get(&row.event_id) else {
                    has_new_rows = true;
                    continue;
                };
                let Some(code) = [TOOLS, SYSTEM, MESSAGES]
                    .into_iter()
                    .find(|c| old.supporting_conditions.iter().any(|s| s == c))
                else {
                    continue;
                };
                if old.affected_request_ref != row.affected_request_ref {
                    continue;
                }
                row.supporting_conditions.push(code.into());
                // Preserve unchanged rows exactly. On a completion the reason
                // must yield to the new request if space is tight.
                if row.as_ref() == old {
                    restored.push(position);
                } else {
                    row.supporting_conditions.pop();
                    carry.insert(row.event_id.clone(), code);
                }
            }
            if !has_new_rows && carry.is_empty() && restored.is_empty() {
                continue;
            }
            let mut offer = item.clone();
            let cap = prepare(&mut offer);
            // A short list goes whole. A growing body may have used the
            // space previously available for its accepted conditions.
            if !restored.is_empty() && claude_request_identity::item_bytes(&offer) > cap {
                let patch = item.cache_observations.as_mut().unwrap();
                for position in restored {
                    if let Operation::Upsert { observation } = &mut patch.operations[position] {
                        observation.supporting_conditions.pop();
                    }
                }
                continue;
            }
            let Some(wire) = offer.cache_observations.as_mut().filter(|_| cap > 0) else {
                continue;
            };
            let mut wanted = Reasons::new();
            for op in &wire.operations {
                let Operation::Upsert { observation: row } = op else {
                    continue;
                };
                if let Some(code) = carry.get(&row.event_id) {
                    wanted.insert(row.affected_request_ref.clone(), Some(*code));
                } else if !held.contains_key(&row.event_id) {
                    wanted.insert(row.affected_request_ref.clone(), None);
                }
            }
            if wanted.values().any(Option::is_none) {
                if let Some((root, path, entry)) = paths
                    .remove(item.source_session_id.as_str())
                    .filter(|(_, _, entry)| {
                        item.source_file_fingerprint.as_ref()
                            == Some(&entry.source_file_fingerprint)
                    })
                {
                    read_reasons(
                        root,
                        path,
                        entry.size_bytes,
                        item.claude_file_birth.opened(),
                        &mut remaining,
                        &mut wanted,
                    );
                }
            }
            if wanted.values().all(Option::is_none) {
                continue;
            }
            let add = |patch: &mut CacheObservations| {
                for op in &mut patch.operations {
                    if let Operation::Upsert { observation } = op {
                        if let Some(Some(code)) = wanted.get(&observation.affected_request_ref) {
                            observation.supporting_conditions.push((*code).into());
                        }
                    }
                }
            };
            add(wire);
            if wire.within_patch_bytes()
                && cache_state_from_patch(prior, wire)
                    .is_some_and(|state| cache_state_within_limits(&state))
                && claude_request_identity::item_bytes(&offer) <= cap
            {
                add(item.cache_observations.as_mut().unwrap());
            }
        }
    }
}

type Reasons = BTreeMap<String, Option<&'static str>>;

#[derive(Deserialize)]
struct Reply<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(rename = "requestId", alias = "request_id")]
    request: &'a str,
    #[serde(rename = "sessionId")]
    session: &'a str,
    message: Message,
}

#[derive(Deserialize)]
struct Message {
    diagnostics: Diagnostics,
}

#[derive(Deserialize)]
struct Diagnostics {
    cache_miss_reason: Reason,
}

#[derive(Deserialize)]
struct Reason {
    #[serde(deserialize_with = "change_type")]
    r#type: CacheChange,
}

fn change_type<'de, D: serde::Deserializer<'de>>(d: D) -> Result<CacheChange, D::Error> {
    CacheChange::deserialize(serde::de::value::StrDeserializer::new(<&str>::deserialize(
        d,
    )?))
}

fn read_reasons(
    root: &Path,
    path: &Path,
    end: u64,
    opened: ClaudeOpenedBirth,
    remaining: &mut u64,
    wanted: &mut Reasons,
) -> Option<()> {
    let size = end.min(2 * 1024 * 1024);
    if size > *remaining || opened.inode == 0 || opened.birth == 0 {
        return None;
    }
    #[cfg(test)]
    crate::snapshots::transcript_io_allowed().ok()?;
    let mut file = open_path_beneath_root(root, path).ok()?;
    let stable = |file: &std::fs::File| {
        file.metadata().is_ok_and(|m| {
            m.is_file()
                && m.len() >= end
                && ClaudeOpenedBirth::from_metadata(&m)
                    == ClaudeOpenedBirth {
                        size: m.len(),
                        ..opened
                    }
        })
    };
    if !stable(&file) {
        return None;
    }
    // The writer may already have appended the next reply.
    file.seek(SeekFrom::Start(end - size)).ok()?;
    *remaining -= size;
    let mut bytes = vec![0; size as usize];
    file.read_exact(&mut bytes).ok()?;
    if !stable(&file) {
        return None;
    }
    // Discard a split line before decoding, even if the cut bisects UTF-8.
    let mut lines = bytes.split(|b| *b == b'\n');
    if size < end {
        lines.next();
    }
    for line in lines
        .filter_map(|s| std::str::from_utf8(s).ok())
        .filter(|s| s.contains("cache_miss_reason"))
    {
        let Ok(reply) = serde_json::from_str::<Reply<'_>>(line) else {
            continue;
        };
        if reply.kind != "assistant" || path.file_stem()?.to_str()? != reply.session {
            continue;
        }
        let Some(slot) = wanted.get_mut(reply.request.trim()) else {
            continue;
        };
        slot.get_or_insert(match reply.message.diagnostics.cache_miss_reason.r#type {
            CacheChange::Tools => TOOLS,
            CacheChange::System => SYSTEM,
            CacheChange::Messages => MESSAGES,
            CacheChange::Model | CacheChange::AfterCompaction => continue,
        });
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// [behaviour] Read the scanned tail once, excluding the cut record and later growth.
    #[test]
    fn claude_cache_reason_large_growing_file() {
        let dir = crate::test_scratch::ScratchDir::new("cache-tail");
        let root = dir.as_ref().canonicalize().unwrap();
        let path = root.join("root.jsonl");
        let mut file = std::fs::File::create(&path).unwrap();
        let line = |request| {
            format!(
                "{}\n",
                serde_json::json!({"type":"assistant","sessionId":"root","requestId":request,
                "message":{"diagnostics":{"cache_miss_reason":{"type":"system_changed"}}}})
            )
        };
        let end = 10 * 1024 * 1024;
        file.write_all(line("old").as_bytes()).unwrap();
        file.seek(SeekFrom::Start(end - 2 * 1024 * 1024)).unwrap();
        file.write_all(line("cut").as_bytes()).unwrap();
        let inside = format!("\n{}", line("inside"));
        file.seek(SeekFrom::Start(end - inside.len() as u64))
            .unwrap();
        file.write_all(inside.as_bytes()).unwrap();
        let opened = ClaudeOpenedBirth::from_metadata(&file.metadata().unwrap());
        file.write_all(line("later").as_bytes()).unwrap();
        let mut wanted = ["old", "cut", "inside", "later"]
            .map(|id| (id.to_owned(), None))
            .into_iter()
            .collect();
        let mut remaining = 8 * 1024 * 1024;
        read_reasons(&root, &path, end, opened, &mut remaining, &mut wanted).unwrap();
        assert_eq!(remaining, 6 * 1024 * 1024);
        assert_eq!(wanted["inside"], Some(SYSTEM));
        for id in ["old", "cut", "later"] {
            assert_eq!(wanted[id], None);
        }
        let mut exhausted = 0;
        assert!(read_reasons(&root, &path, end, opened, &mut exhausted, &mut wanted).is_none());
        file.set_len(end - 1).unwrap();
        assert!(read_reasons(&root, &path, end, opened, &mut remaining, &mut wanted).is_none());
    }
}
