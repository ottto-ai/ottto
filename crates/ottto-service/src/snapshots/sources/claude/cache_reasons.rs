//! Optional Claude cache conditions for rows selected for upload.
use super::context_file_birth::ClaudeOpenedBirth;
use crate::context_counter::CacheChange;
use crate::snapshots::cache_observations::Operation;
use crate::snapshots::discovery::candidate_open::open_path_beneath_root;
use crate::snapshots::usage::cache_observations::upload::cache_state_within_limits;
use crate::snapshots::{
    cache_state_from_patch, claude_index_path_member_ref, claude_request_identity, ScanIndex,
    ScanIndexEntry, SnapshotItem, SourceScanResult,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;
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
    /// There is no line offset per reply. A suffix could miss the first
    /// reason, so only read whole files within this page's shared allowance.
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
                    entry,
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
    entry: &ScanIndexEntry,
    opened: ClaudeOpenedBirth,
    remaining: &mut u64,
    wanted: &mut Reasons<'_>,
) -> Option<()> {
    let size = entry.size_bytes;
    if size > *remaining || opened.inode == 0 {
        return None;
    }
    #[cfg(test)]
    crate::snapshots::transcript_io_allowed().ok()?;
    let mut file = open_path_beneath_root(root, path).ok()?;
    let stable = |file: &std::fs::File| {
        file.metadata().is_ok_and(|m| {
            m.is_file()
                && entry.same_listing_stamp_as(&m)
                && ClaudeOpenedBirth::from_metadata(&m) == opened
        })
    };
    if !stable(&file) {
        return None;
    }
    *remaining -= size;
    let mut bytes = vec![0; size as usize];
    file.read_exact(&mut bytes).ok()?;
    if !stable(&file) {
        return None;
    }
    for line in std::str::from_utf8(&bytes)
        .ok()?
        .lines()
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
