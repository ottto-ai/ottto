//! Optional Claude cache conditions for rows selected for upload.
use super::context_file_birth::ClaudeOpenedBirth;
use crate::context_counter::CacheChange;
use crate::snapshots::cache_observations::Operation;
use crate::snapshots::discovery::candidate_open::open_path_beneath_root;
use crate::snapshots::usage::cache_observations::upload::cache_state_within_limits;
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

pub(in crate::snapshots) fn condition(value: &str) -> Option<&'static str> {
    [TOOLS, SYSTEM, MESSAGES]
        .into_iter()
        .find(|code| *code == value)
}

impl SourceScanResult {
    /// Freeze the projection once, before both no-op selection and upload.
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
            .map(|p| (p.source_file_fingerprint.as_str(), p.index_key.as_str()))
            .collect::<BTreeMap<_, _>>();
        for item in &mut self.snapshots {
            if item.claude_file_birth_verdict.is_none() || item.cache_observations.is_none() {
                continue;
            }
            let item_cap = prepare(item);
            if item.cache_observations_state.is_none() {
                continue;
            }
            let prior = accepted.get(&crate::snapshot_sync::cache_session_key(
                &item.source_session_id,
            ));
            enrich(item, prior, item_cap, |item, wanted| {
                let revision = item.source_file_fingerprint.as_deref()?;
                let key = paths.remove(revision)?;
                let entry = index
                    .files
                    .get(key)
                    .filter(|e| e.source_file_fingerprint == revision)?;
                let path = Path::new(key);
                let member = claude_index_path_member_ref(path)?;
                if member.subagent_stem.is_some() || member.root != item.source_session_id {
                    return None;
                }
                let root = roots.iter().find(|root| path.starts_with(root))?;
                read_reasons(
                    root,
                    path,
                    entry.size_bytes,
                    item.claude_file_birth.opened(),
                    &mut remaining,
                    wanted,
                )
            });
        }
    }
}

type Reasons<'a> = BTreeMap<&'a str, (&'a str, Option<&'static str>)>;

fn enrich(
    item: &mut SnapshotItem,
    prior: Option<&Value>,
    item_cap: usize,
    read: impl FnOnce(&SnapshotItem, &mut Reasons<'_>) -> Option<()>,
) {
    let Some(patch) = item.cache_observations.as_ref() else {
        return;
    };
    let mut wanted = patch
        .operations
        .iter()
        .filter_map(|op| match op {
            Operation::Upsert { observation } => Some((
                observation.affected_request_ref.as_str(),
                (observation.event_id.as_str(), None),
            )),
            Operation::Retract { .. } => None,
        })
        .collect::<Reasons<'_>>();
    // A completion replaces the entire waiting row. Its first accepted
    // reason is authoritative even if the file is no longer available.
    if wanted.is_empty() {
        return;
    }
    for row in prior
        .and_then(|p| p["observations"].as_array())
        .into_iter()
        .flatten()
    {
        if let Some((_, slot)) = row["affected_request_ref"]
            .as_str()
            .and_then(|id| wanted.get_mut(id))
            .filter(|(event, _)| row["event_id"].as_str() == Some(*event))
        {
            *slot = row["supporting_conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find_map(condition);
        }
    }
    if wanted.values().any(|(_, code)| code.is_none()) {
        read(item, &mut wanted);
    }
    if wanted.values().all(|(_, code)| code.is_none()) {
        return;
    }
    let mut enriched = patch.clone();
    for op in &mut enriched.operations {
        if let Operation::Upsert { observation } = op {
            if let Some(code) = wanted[observation.affected_request_ref.as_str()].1 {
                observation.supporting_conditions.push(code.into());
            }
        }
    }
    // Leave space for the replacement flag on a complete patch from empty.
    enriched.full_replacement = prior.is_none() && enriched.coverage == "complete";
    let fits = enriched.within_patch_bytes();
    enriched.full_replacement = false;
    if !fits {
        return;
    }
    let Some(state) = cache_state_from_patch(prior, &enriched).filter(cache_state_within_limits)
    else {
        return;
    };
    let original = item.cache_observations.replace(enriched);
    if claude_request_identity::item_bytes(item) <= item_cap {
        item.cache_observations_state = Some(state);
    } else {
        item.cache_observations = original;
    }
}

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
    let kind = <&str>::deserialize(d)?;
    CacheChange::deserialize(serde::de::value::StrDeserializer::new(kind))
}

fn read_reasons(
    root: &Path,
    path: &Path,
    end: u64,
    opened: ClaudeOpenedBirth,
    remaining: &mut u64,
    wanted: &mut Reasons<'_>,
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
        let Some((_, slot)) = wanted.get_mut(reply.request.trim()) else {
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
            .map(|id| (id, (id, None)))
            .into_iter()
            .collect();
        let mut remaining = 8 * 1024 * 1024;
        read_reasons(&root, &path, end, opened, &mut remaining, &mut wanted).unwrap();
        assert_eq!(remaining, 6 * 1024 * 1024);
        assert_eq!(wanted["inside"].1, Some(SYSTEM));
        for id in ["old", "cut", "later"] {
            assert_eq!(wanted[id].1, None);
        }
        file.set_len(end - 1).unwrap();
        assert!(read_reasons(&root, &path, end, opened, &mut remaining, &mut wanted).is_none());
    }
}
