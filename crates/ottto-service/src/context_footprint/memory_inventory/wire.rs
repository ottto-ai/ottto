//! The `agent_memory_inventory.v1` upload body, its fixed-order 1 MiB budget
//! fill and the digest the upload record compares.

use anyhow::{anyhow, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const SCHEMA: &str = "agent_memory_inventory.v1";
/// One serialized budget per upload.
pub(super) const BODY_BUDGET_BYTES: usize = 1024 * 1024;
/// The receiver's bound on listed notes per store; `note_count` stays exact.
pub(super) const MAX_NOTE_ROWS_PER_STORE: usize = 2_000;
/// `MEMORY.md` counts of the whole file, from the measure `/context` uploads
/// use; [`super::load_rule::LOAD_RULE`] names the counts as loaded.
pub(super) const LIMIT_RULE: &str = "context-footprint-measure.v1";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(super) struct Inventory {
    pub(super) schema: &'static str,
    pub(super) scanned_at: String,
    pub(super) collector_version: String,
    pub(super) machine_id: String,
    pub(super) names_withheld: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) t3_idle_compaction: Option<BTreeSet<&'static str>>,
    pub(super) coverage: Coverage,
    pub(super) config_roots: Vec<RootRow>,
    pub(super) stores: Vec<StoreRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(super) struct Coverage {
    pub(super) config_roots_found: usize,
    pub(super) config_roots_scanned: usize,
    pub(super) skipped: Vec<Skipped>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(super) struct Skipped {
    pub(super) root_id: String,
    /// Home-relative while names are on; null outside home or with names off.
    pub(super) path: Option<String>,
    pub(super) reason: SkipReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SkipReason {
    Unreadable,
    NotPermitted,
    NotLocal,
    Missing,
    TooManyEntries,
    TooManyStores,
    UnsupportedPath,
}

pub(super) use crate::snapshot_roots::folders::Kind as RootKind;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(super) struct RootRow {
    pub(super) root_id: String,
    pub(super) kind: RootKind,
    pub(super) path: Option<String>,
    pub(super) outside_home: bool,
    pub(super) account_identifier_hash: Option<String>,
    pub(super) organization_identifier_hash: Option<String>,
    pub(super) auto_memory: AutoMemory,
    /// Both settings rows are omitted together when the hint is off, the
    /// folder was skipped or any settings file could not be read. Retried
    /// until accepted, with unchanged content sent weekly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) auto_compact: Option<AutoCompactRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) runtime_defaults: Option<RuntimeDefaultsRow>,
    /// With the same hint, UTC day of the newest project folder change,
    /// an approximate last session start (resuming does not move it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) last_session_day: Option<String>,
    #[serde(flatten)]
    pub(super) facts: FolderFacts,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub(super) struct FolderFacts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) claude_mode: Option<crate::instruction_inventory::ClaudeInstructionMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) personal_skills: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) personal_agents: Option<usize>,
}

/// Nulls are sent: a null window means Claude Code's default applies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(super) struct AutoCompactRow {
    pub(super) window_tokens: Option<u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) window_tokens_by_model: BTreeMap<String, u64>,
    pub(super) enabled: Option<bool>,
    pub(super) source: Option<String>,
}

/// A measured folder sends nulls for unset or filtered values and omits an
/// empty map. Unset Fast is null here, while agent status reports its default (off).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(super) struct RuntimeDefaultsRow {
    pub(super) model: Option<String>,
    pub(super) reasoning_effort: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) reasoning_effort_by_model: BTreeMap<String, String>,
    pub(super) fast_mode_enabled: Option<bool>,
    pub(super) idle_compaction_enabled: Option<bool>,
    pub(super) precompute_compaction_enabled: Option<bool>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub(super) struct AutoMemory {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) source: Option<AutoMemorySource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AutoMemorySource {
    Default,
    UserSettings,
    Managed,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(super) struct StoreRow {
    pub(super) store_id: String,
    pub(super) root_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) repository: Option<RepositoryRow>,
    pub(super) note_count: u64,
    pub(super) total_bytes: u64,
    pub(super) index: IndexRow,
    pub(super) notes: Vec<NoteRow>,
    pub(super) notes_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) notes_withheld: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct RepositoryRow {
    /// The git common-dir `repository_hash` footprint and session uploads carry.
    pub(super) workspace_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) display_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(super) struct IndexRow {
    pub(super) present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) lines: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) chars_utf16: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) loaded_lines: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) truncated_by_limit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) limit_rule: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) modified_day: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum NoteType {
    User,
    Feedback,
    Project,
    Reference,
}

impl NoteType {
    pub(super) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user" => Some(Self::User),
            "feedback" => Some(Self::Feedback),
            "project" => Some(Self::Project),
            "reference" => Some(Self::Reference),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct NoteRow {
    pub(super) file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) description: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub(super) note_type: Option<NoteType>,
    pub(super) bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) modified_day: Option<String>,
    pub(super) linked_from_index: bool,
}

/// Adds note rows in a fixed order (stores in body order, each store's rows
/// as `list` offers them) until the next row would push the serialized body
/// past `budget`, or a store holds [`MAX_NOTE_ROWS_PER_STORE`] rows or as
/// many rows as its `note_count`. `list(i, take)` offers `body.stores[i]`'s
/// rows: None when it lists none by design (names off), else whether it left
/// some out. Rows are produced only while they fit, so nothing past the
/// budget is read. A listed store with fewer rows than notes is marked
/// `notes_truncated`. Fails only when the summaries alone exceed the budget.
pub(super) fn fill_notes(
    body: &mut Inventory,
    budget: usize,
    mut list: impl FnMut(usize, &mut dyn FnMut(NoteRow) -> bool) -> Option<bool>,
) -> Result<()> {
    let mut size = encoded_len(body)?;
    if size > budget {
        return Err(anyhow!(
            "memory inventory summaries exceed the upload budget"
        ));
    }
    let mut full = false;
    for (position, store) in body.stores.iter_mut().enumerate() {
        let cap =
            MAX_NOTE_ROWS_PER_STORE.min(usize::try_from(store.note_count).unwrap_or(usize::MAX));
        let listed = if full {
            Some(false)
        } else {
            list(position, &mut |row| {
                if store.notes.len() >= cap {
                    return false;
                }
                let added = encoded_len(&row)
                    .unwrap_or(usize::MAX)
                    .saturating_add(usize::from(!store.notes.is_empty()));
                if size.saturating_add(added) > budget {
                    full = true;
                    return false;
                }
                size += added;
                store.notes.push(row);
                true
            })
        };
        if let Some(left_out) = listed {
            store.notes_truncated = left_out || (store.notes.len() as u64) < store.note_count;
        }
    }
    Ok(())
}

pub(super) fn encoded_len(value: &impl Serialize) -> Result<usize> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value)
        .map_err(|error| anyhow!("encode memory inventory: {error}"))?;
    Ok(counter.0)
}

struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// SHA-256 of the body as sent, without `scanned_at`: an unchanged scan has
/// an unchanged digest. Streamed: no second copy of the body is built.
pub(super) fn digest(body: &mut Inventory) -> Result<String> {
    let scanned_at = std::mem::take(&mut body.scanned_at);
    let mut hasher = HashWriter(Sha256::new());
    let written = serde_json::to_writer(&mut hasher, &*body);
    body.scanned_at = scanned_at;
    written.map_err(|error| anyhow!("encode memory inventory: {error}"))?;
    Ok(format!("{:x}", hasher.0.finalize()))
}

/// The body as sent, in one exactly sized buffer.
pub(super) fn encode(body: &Inventory) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(encoded_len(body)?);
    serde_json::to_writer(&mut bytes, body)
        .map_err(|error| anyhow!("encode memory inventory: {error}"))?;
    Ok(bytes)
}

struct HashWriter(Sha256);

impl std::io::Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
