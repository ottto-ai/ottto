//! Per-server evidence from the owned transcript. Only the upload policy turns
//! these local rows into readable labels or groups.

mod notices;
use notices::Notice;

use super::codex_full_tools::{OpeningTools, Reconcile};
use super::codex_tokens::{CodexStartTokens, Outcome, Provisional};
use super::{mcp_roster, str_at, units, SessionStartState, SnapshotSessionStart};
use crate::composition_kinds::split_mcp_name;
use crate::durable_tail_codec::{Corrupt, Dec, Durable, Enc, Refuse, Shape};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::ops::Range;

const MAX_ROWS: usize = 256;
const MAX_HASHES: usize = 4096;
const MAX_LABEL_CHARS: usize = 128;
const MAX_NAMED_ROWS: usize = 128;
pub(in crate::snapshots) const MCP_SERVER_TOKENS_VERSION: u64 = 2;
pub(in crate::snapshots) const MCP_SERVER_FULL_TOKENS_VERSION: u64 = 3;
pub(in crate::snapshots) const MCP_SERVER_OPEN_TOKENS_VERSION: u64 = 4;

pub(in crate::snapshots) const MCP_SERVER_NOTICES_VERSION: u64 = 5;

/// One decision for the roster tag and its body.
#[derive(Clone, Copy)]
pub(in crate::snapshots) enum McpRosterFact {
    V1,
    V2,
    V3([u8; 32]),
    V4([u8; 32]),
    V5,
}

impl McpRosterFact {
    pub(in crate::snapshots) fn version(self) -> u64 {
        match self {
            Self::V1 => 1,
            Self::V2 => MCP_SERVER_TOKENS_VERSION,
            Self::V3(_) => MCP_SERVER_FULL_TOKENS_VERSION,
            Self::V4(_) => MCP_SERVER_OPEN_TOKENS_VERSION,
            Self::V5 => MCP_SERVER_NOTICES_VERSION,
        }
    }
}

pub(crate) const METHOD: &str = "mcp_servers_v1";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct McpServerRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) group: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) servers: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) plugin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) origin: Option<&'static str>,
    #[serde(flatten)]
    pub(crate) metrics: Metrics,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Metrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    full_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    full_chars: Option<u64>,
    /// Codex opening namespace tokens, present only after whole-input reconciliation.
    #[serde(skip_serializing_if = "Option::is_none")]
    full_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_chars: Option<u64>,
    /// Codex: the start's `o200k_base` tokens wholly inside the namespace
    /// line `deferred_chars` counts, from the one count of the sealed
    /// deferred block. Kept only beside that line and a start sent with its
    /// token group.
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    late_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions_chars: Option<u64>,
    #[serde(flatten)]
    notice: Notice,
}

impl Metrics {
    /// The six fields a version 1 roster fact stores (not `deferred_tokens`).
    fn fields(&self) -> [Option<u64>; 6] {
        let Self {
            full_count,
            full_chars,
            full_tokens: _,
            deferred_count,
            deferred_chars,
            deferred_tokens: _,
            late_count,
            instructions_chars,
            notice: _,
        } = *self;
        [
            full_count,
            full_chars,
            deferred_count,
            deferred_chars,
            late_count,
            instructions_chars,
        ]
    }

    fn from_fields(
        [full_count, full_chars, deferred_count, deferred_chars, late_count, instructions_chars]: [Option<u64>; 6],
    ) -> Self {
        Self {
            full_count,
            full_chars,
            full_tokens: None,
            deferred_count,
            deferred_chars,
            deferred_tokens: None,
            late_count,
            instructions_chars,
            notice: Notice::default(),
        }
    }

    /// Whether `deferred_tokens` is known wherever there is a namespace
    /// line: present, or there is no line.
    fn tokens_known(&self) -> bool {
        self.deferred_tokens.is_some() || self.deferred_chars.unwrap_or(0) == 0
    }

    /// Counts outside the receiver's exact integer and row bounds are unknown.
    fn valid_full_tokens(&self) -> Option<u64> {
        self.full_tokens.filter(|&tokens| {
            tokens <= i32::MAX as u64
                && (tokens == 0 || self.full_count.unwrap_or(0) > 0)
                && self
                    .full_chars
                    .is_some_and(|chars| tokens <= chars.saturating_mul(3))
        })
    }

    fn validate_full_tokens(&mut self) {
        self.full_tokens = self.valid_full_tokens();
    }

    fn score(&self) -> (u64, u64) {
        (
            self.full_chars
                .unwrap_or(0)
                .saturating_add(self.deferred_chars.unwrap_or(0))
                .saturating_add(self.instructions_chars.unwrap_or(0))
                .saturating_add(self.notice.notice_chars.unwrap_or(0)),
            self.late_count.unwrap_or(0),
        )
    }

    fn add(&mut self, other: &Self) {
        let left = self.fields();
        let right = other.fields();
        // A sum that would leave out a line's unknown tokens is unknown.
        let tokens = if self.tokens_known() && other.tokens_known() {
            sum(self.deferred_tokens, other.deferred_tokens)
        } else {
            None
        };
        let full_tokens = if (self.full_chars.unwrap_or(0) == 0 || self.full_tokens.is_some())
            && (other.full_chars.unwrap_or(0) == 0 || other.full_tokens.is_some())
        {
            sum(self.full_tokens, other.full_tokens)
        } else {
            None
        };
        let notice = self.notice.grouped(other.notice);
        *self = Self::from_fields(std::array::from_fn(|i| sum(left[i], right[i])));
        self.notice = notice;
        self.deferred_tokens = tokens;
        self.full_tokens = full_tokens;
    }
}

fn sum(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        (a, b) => a.or(b),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalRow {
    name: String,
    metrics: Metrics,
}

impl LocalRow {
    /// The tool section lists deferred namespaces only. A row it drops keeps
    /// only what request 1 sent in full, and is kept only if it has that.
    fn keep_full_only(&mut self) -> bool {
        let Metrics {
            full_count,
            full_chars,
            full_tokens,
            ..
        } = self.metrics;
        self.metrics = Metrics {
            full_count,
            full_chars,
            full_tokens,
            ..Metrics::default()
        };
        full_count.is_some()
    }

    fn display_label(&self) -> bool {
        self.metrics.notice.present() || self.instruction_only()
    }

    /// Only an instruction attachment named this row, so a tool segment's
    /// spelling may still replace its display name.
    fn instruction_only(&self) -> bool {
        let m = &self.metrics;
        m.full_count.is_none()
            && m.deferred_count.is_none()
            && m.deferred_chars.is_none()
            && m.late_count.is_none()
    }
}

/// A namespace line a row's `deferred_chars` took on one transcript line:
/// its deferred block, the line's byte range in that block, and the row.
pub(super) struct NamespaceLine<'v> {
    pub(super) block: &'v str,
    pub(super) span: Range<usize>,
    pub(super) row: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalRosterRows {
    rows: Vec<LocalRow>,
    /// Set only by `into_rows`: request 1 was measured with no MCP content,
    /// the roster read its tool list and never saturated, so no rows means
    /// no MCP server at start.
    complete: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct McpRoster {
    rows: LocalRosterRows,
    hashes: Vec<u64>,
    staged: Option<StagedShape>,
    names_saturated: bool,
    world_tools: bool,
    /// Digest of the stored fact this roster was decoded from, never stored
    /// itself. A roster built from byte zero has none.
    stored: Option<u64>,
    /// Carries counted request evidence until the seal, including across v4 restore.
    opening_tools: Option<OpeningTools>,
    full_tokens_proven: bool,
    /// Discarded after all fact pages have loaded and the opening is known.
    pending_full_tokens_binding: Option<[u8; 32]>,
    // Rendered connecting and authentication blocks awaiting request 1.
    notice_blobs: [Option<(super::ClaudeRequestKey, u64)>; 2],
}

impl PartialEq for McpRoster {
    fn eq(&self, other: &Self) -> bool {
        (&self.rows, &self.hashes, &self.staged) == (&other.rows, &other.hashes, &other.staged)
            && self.notice_blobs == other.notice_blobs
            && (self.names_saturated, self.world_tools)
                == (other.names_saturated, other.world_tools)
    }
}
impl Eq for McpRoster {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct StagedShape {
    rows: Vec<StagedRow>,
    names: Vec<StagedName>,
    /// Distinct request-1 servers that found no staging slot.
    servers_over: u64,
    names_saturated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StagedRow {
    name: String,
    count: u64,
    chars: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StagedName {
    hash: u64,
    row: usize,
    chars: u64,
}

crate::heap_layout_bound::fields!(McpServerRow; server, group, servers, plugin, origin, metrics);
crate::heap_layout_bound::fields!(McpRoster; rows, hashes, staged, names_saturated, world_tools, stored, opening_tools, full_tokens_proven, pending_full_tokens_binding, notice_blobs);
crate::heap_layout_bound::fields!(StagedShape; rows, names, servers_over, names_saturated);
crate::heap_layout_bound::fields!(StagedRow; name, count, chars);
crate::heap_layout_bound::fields!(LocalRow; name, metrics);
crate::heap_layout_bound::fields!(LocalRosterRows; rows, complete);
crate::heap_layout_bound::no_heap!(true; Metrics { full_count, full_chars, full_tokens, deferred_count, deferred_chars, deferred_tokens, late_count, instructions_chars, notice });
crate::heap_layout_bound::no_heap!(true; StagedName { hash, row, chars });

fn hash64(domain: &[u8], bytes: &[u8]) -> u64 {
    let raw = Sha256::new()
        .chain_update(domain)
        .chain_update(bytes)
        .finalize();
    u64::from_le_bytes(raw[..8].try_into().expect("eight-byte prefix"))
}

fn name_hash(name: &str) -> u64 {
    hash64(b"mcp-roster-name\0", name.as_bytes())
}

fn local_name(name: &str) -> Cow<'_, str> {
    if name.chars().take(MAX_LABEL_CHARS + 1).count() <= MAX_LABEL_CHARS {
        return Cow::Borrowed(name);
    }
    // Keep distinct oversized labels in a bounded local identity. The marker
    // cannot pass the upload label filter.
    Cow::Owned(format!("\0{:016x}", name_hash(name)))
}

/// The server's name fold for ASCII. A non-ASCII character is a separator,
/// so a heading whose case fold is ASCII only on the server keeps its own row.
fn normalized(name: &str) -> String {
    let mut key = String::new();
    let mut separator = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if separator && !key.is_empty() {
                key.push('_');
            }
            key.push(ch.to_ascii_lowercase());
            separator = false;
        } else {
            separator = true;
        }
    }
    key
}

fn row_position(rows: &[LocalRow], name: &str, instruction: bool) -> Option<usize> {
    rows.iter().position(|row| row.name == name).or_else(|| {
        if name.starts_with('\0') || !instruction && !rows.iter().any(LocalRow::display_label) {
            return None;
        }
        let key = normalized(name);
        if key.is_empty() {
            return None;
        }
        rows.iter().position(|row| {
            (instruction || row.display_label())
                && !row.name.starts_with('\0')
                && normalized(&row.name) == key
        })
    })
}

thread_local! {
    /// The MCP tool-name catalog's capture: installed only around one
    /// catalog replay on the replaying thread ([`with_catalog_sink`]), `None`
    /// everywhere else, so a scan keeps no name.
    static CATALOG_SINK: RefCell<Option<CatalogSink>> = const { RefCell::new(None) };
}

/// The opening's deferred names as this roster counts them: each name
/// `note_claude_tool` adds to a row's `deferred_*`, less each one
/// `finish_shape` takes off again. Entries are (name hash, row, full name);
/// a name too long to store is kept as `None` without copying it. Names a
/// request listed in full while its shape went unmeasured are `unresolved`:
/// nothing proves they were deferred. An unmeasured shape whose staging
/// left names or servers out makes every row unresolved.
#[derive(Debug, Default)]
pub(super) struct CatalogSink {
    names: Vec<(u64, usize, Option<String>)>,
    unresolved: Vec<u64>,
    all_unresolved: bool,
}

/// Runs `f` with a fresh catalog sink on this thread and returns what the
/// rosters `f` drives on this thread captured. The sink is removed on every
/// exit, unwinding included.
pub(super) fn with_catalog_sink<T>(f: impl FnOnce() -> T) -> (T, CatalogSink) {
    struct Remove;
    impl Drop for Remove {
        fn drop(&mut self) {
            CATALOG_SINK.with(|sink| sink.borrow_mut().take());
        }
    }
    CATALOG_SINK.with(|sink| *sink.borrow_mut() = Some(CatalogSink::default()));
    let remove = Remove;
    let value = f();
    let sink = CATALOG_SINK
        .with(|sink| sink.borrow_mut().take())
        .unwrap_or_default();
    drop(remove);
    (value, sink)
}

fn catalog_note(hash: u64, row: usize, name: &str) {
    CATALOG_SINK.with(|sink| {
        if let Some(sink) = sink.borrow_mut().as_mut() {
            let kept = (name.len() <= MAX_CATALOG_NAME_CHARS * 4).then(|| name.to_owned());
            sink.names.push((hash, row, kept));
        }
    });
}

/// Whether a catalog replay is capturing on this thread (never during a
/// scan).
fn catalog_active() -> bool {
    CATALOG_SINK.with(|sink| sink.borrow().is_some())
}

fn catalog_all_unresolved() {
    CATALOG_SINK.with(|sink| {
        if let Some(sink) = sink.borrow_mut().as_mut() {
            sink.all_unresolved = true;
        }
    });
}

fn catalog_unresolved(hash: u64) {
    CATALOG_SINK.with(|sink| {
        if let Some(sink) = sink.borrow_mut().as_mut() {
            sink.unresolved.push(hash);
        }
    });
}

fn catalog_remove(hash: u64) {
    CATALOG_SINK.with(|sink| {
        if let Some(sink) = sink.borrow_mut().as_mut() {
            sink.names.retain(|(entry, _, _)| *entry != hash);
        }
    });
}

/// One roster row's catalog list: the row's label and its opening deferred
/// full names, distinct and in byte order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatalogList {
    pub(crate) server_name: String,
    pub(crate) tool_names: Vec<String>,
    pub(crate) deferred_chars: u64,
}

/// Why a row's names are not a catalog list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogSkip {
    /// The names disagree with the row's `deferred_count`/`deferred_chars`.
    Mismatch,
    /// The row's label is not a readable start-row label.
    Unnamed,
    /// A name fails the label rules; the whole list is withheld.
    Withheld,
    /// A name the opening request also listed in full, in a shape that went
    /// unmeasured: it may not have been deferred.
    Unresolved,
}

/// Longest catalog server label, in characters.
const MAX_CATALOG_LABEL_CHARS: usize = MAX_LABEL_CHARS;
/// Longest full tool name the receiver stores, in characters.
const MAX_CATALOG_NAME_CHARS: usize = 512;

fn catalog_server_named(label: &str) -> bool {
    label.chars().count() <= MAX_CATALOG_LABEL_CHARS
        && !label.contains(['/', '\\'])
        && is_named(label)
}

/// The receiver's full-name rule: at most 512 characters, with a readable
/// tool segment and without the shape of a key.
fn catalog_name_named(name: &str) -> bool {
    name.chars().count() <= MAX_CATALOG_NAME_CHARS
        && !crate::key_shapes::holds_key(name)
        && split_mcp_name(name).is_some_and(|(_, tool)| is_named(tool))
}

fn add_to(value: &mut Option<u64>, n: u64) {
    let sum = value.get_or_insert(0);
    *sum = sum.saturating_add(n);
}

impl McpRoster {
    fn saturate(&mut self) {
        if !self.names_saturated {
            self.names_saturated = true;
            crate::local_resource_diagnostics::pass_outcomes(|counts| {
                counts.mcp_roster_saturated += 1
            });
        }
    }

    fn digest(&self) -> Option<u64> {
        let bytes = Enc::count_write(usize::MAX, |e| self.put_fact(e)).ok()?;
        Some(hash64(b"mcp-roster-fact\0", &bytes))
    }

    /// Whether a row holds `deferred_tokens`: its fact is then version 2.
    fn has_tokens(&self) -> bool {
        self.rows
            .rows
            .iter()
            .any(|row| row.metrics.deferred_tokens.is_some())
    }

    fn put_deferred_tokens(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        for row in &self.rows.rows {
            e.varint(
                row.metrics
                    .deferred_tokens
                    .map_or(0, |n| n.saturating_add(1)),
            )?;
        }
        Ok(())
    }

    fn take_deferred_tokens(&mut self, d: &mut Dec<'_>) -> Result<(), Corrupt> {
        for row in &mut self.rows.rows {
            let tokens = d.varint()?.checked_sub(1);
            if tokens.is_some() && row.metrics.deferred_chars.unwrap_or(0) == 0 {
                return Err(Corrupt);
            }
            row.metrics.deferred_tokens = tokens;
        }
        Ok(())
    }

    /// The v1 roster with optional v2 token or v5 notice section. The roster
    /// digest continues to cover this projection, independent of v3 proof.
    fn put_fact(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        self.put(e)?;
        if self.has_tokens() {
            self.put_deferred_tokens(e)?;
        } else if self.has_notices() {
            self.put_notices(e)?;
        }
        Ok(())
    }

    fn take_fact(d: &mut Dec<'_>, tokens: bool) -> Result<Self, Corrupt> {
        let mut roster = Self::take(d)?;
        if tokens {
            roster.take_deferred_tokens(d)?;
            if !roster.has_tokens() {
                return Err(Corrupt);
            }
            roster.stored = roster.digest();
        }
        Ok(roster)
    }

    fn has_full_tokens(&self) -> bool {
        self.rows
            .rows
            .iter()
            .any(|row| row.metrics.valid_full_tokens().is_some())
    }

    /// Both forms write the base roster and deferred slots. V3 then
    /// writes a true proof bit, v4 writes the opening's two counts.
    /// Both end with the binding and one full slot per row.
    fn put_full_fact(
        &self,
        e: &mut Enc<'_>,
        binding: &[u8; 32],
        opening: Option<&OpeningTools>,
    ) -> Result<(), Refuse> {
        self.put(e)?;
        self.put_deferred_tokens(e)?;
        if let Some(tools) = opening {
            tools.put_count(e)?;
        } else {
            self.full_tokens_proven.put(e)?;
        }
        e.raw(binding)?;
        for row in &self.rows.rows {
            e.varint(row.metrics.valid_full_tokens().map_or(0, |n| n + 1))?;
        }
        Ok(())
    }

    fn take_full_fact(d: &mut Dec<'_>, pending: bool) -> Result<Self, Corrupt> {
        let mut roster = Self::take(d)?;
        roster.take_deferred_tokens(d)?;
        if pending {
            roster.opening_tools = Some(OpeningTools::take_count(d)?);
        } else if !bool::take(d)? {
            return Err(Corrupt);
        }
        roster.pending_full_tokens_binding = Some(d.raw(32)?.try_into().map_err(|_| Corrupt)?);
        let mut has_full_tokens = false;
        for row in &mut roster.rows.rows {
            let tokens = d.varint()?.checked_sub(1);
            row.metrics.full_tokens = tokens;
            if row.metrics.valid_full_tokens() != tokens {
                return Err(Corrupt);
            }
            has_full_tokens |= tokens.is_some();
        }
        if has_full_tokens
            != roster
                .opening_tools
                .as_ref()
                .is_none_or(OpeningTools::counted)
        {
            return Err(Corrupt);
        }
        roster.stored = roster.digest();
        Ok(roster)
    }

    pub(super) fn require_full_tokens_binding(&mut self, bindable: bool) {
        self.full_tokens_proven &= bindable;
    }

    /// The row's index. A tool spelling replaces an instruction display name.
    fn row(&mut self, name: &str, instruction: bool) -> Option<usize> {
        if let Some(index) = row_position(&self.rows.rows, name, instruction) {
            let row = &mut self.rows.rows[index];
            if !instruction && row.instruction_only() && !row.metrics.notice.present() {
                row.name = name.to_owned();
            }
            return Some(index);
        }
        if self.rows.rows.len() == MAX_ROWS {
            self.saturate();
            return None;
        }
        self.rows.rows.push(LocalRow {
            name: name.to_owned(),
            metrics: Metrics::default(),
        });
        Some(self.rows.rows.len() - 1)
    }

    pub(super) fn observe_claude(&mut self, attachment: &Value, opening: bool) {
        let names = attachment
            .get("addedNames")
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        match str_at(attachment, "type") {
            Some("deferred_tools_delta") => {
                self.observe_notices(attachment, opening);
                for name in names.filter_map(Value::as_str) {
                    self.note_claude_tool(name, opening);
                }
            }
            Some("mcp_instructions_delta") if opening => {
                let Some(blocks) = attachment.get("addedBlocks").and_then(Value::as_array) else {
                    return;
                };
                for (name, block) in names
                    .zip(blocks)
                    .filter_map(|(name, block)| Some((name.as_str()?, block.as_str()?)))
                {
                    if let Some(index) = self.row(&local_name(name), true) {
                        let metrics = &mut self.rows.rows[index].metrics;
                        metrics.instructions_chars.get_or_insert(units(block));
                    }
                }
            }
            _ => {}
        }
    }

    fn note_claude_tool(&mut self, name: &str, opening: bool) {
        let Some((server, tool)) = split_mcp_name(name) else {
            return;
        };
        if server.is_empty() || tool.is_empty() {
            return;
        }
        let hash = name_hash(name);
        let Err(position) = self.hashes.binary_search(&hash) else {
            return;
        };
        // Once membership overflows, further counts would be undercounts.
        let staged_names = self.staged.as_ref().map_or(0, |staged| staged.names.len());
        if self.hashes.len() + staged_names >= MAX_HASHES {
            self.saturate();
            return;
        }
        let Some(index) = self.row(&local_name(server), false) else {
            return;
        };
        let metrics = &mut self.rows.rows[index].metrics;
        if opening {
            add_to(&mut metrics.deferred_count, 1);
            add_to(&mut metrics.deferred_chars, units(name));
            catalog_note(hash, index, name);
        } else {
            add_to(&mut metrics.late_count, 1);
        }
        self.hashes.insert(position, hash);
    }

    pub(super) fn begin_shape(&mut self) {
        self.staged = Some(StagedShape::default());
    }

    /// False when the tool's server is new and every staging slot is taken.
    pub(super) fn stage_full(&mut self, name: &str, server: &str, chars: u64) -> bool {
        let Some(staged) = &mut self.staged else {
            return true;
        };
        let key = local_name(server);
        let row = match staged.rows.iter().position(|row| row.name == key.as_ref()) {
            Some(index) => index,
            None if staged.rows.len() == MAX_ROWS => return false,
            None => {
                staged.rows.push(StagedRow {
                    name: key.into_owned(),
                    count: 0,
                    chars: 0,
                });
                staged.rows.len() - 1
            }
        };
        staged.rows[row].count += 1;
        staged.rows[row].chars += chars;
        let hash = name_hash(name);
        if let Err(index) = staged.names.binary_search_by_key(&hash, |entry| entry.hash) {
            if self.hashes.len() + staged.names.len() >= MAX_HASHES {
                staged.names_saturated = true;
            } else {
                staged.names.insert(
                    index,
                    StagedName {
                        hash,
                        row,
                        chars: units(name),
                    },
                );
            }
        }
        true
    }

    /// Records the distinct servers `stage_full` refused in this shape.
    pub(super) fn end_shape(&mut self, servers_over: usize) {
        if let Some(staged) = &mut self.staged {
            staged.servers_over = servers_over as u64;
        }
    }

    pub(super) fn finish_shape(&mut self, measured: bool) {
        if self.notice_blobs.iter().any(Option::is_some) {
            self.notice_blobs = [None; 2];
        }
        let Some(staged) = self.staged.take() else {
            return;
        };
        if !measured {
            // The counts keep these names; the catalog withholds their rows.
            if catalog_active() {
                if staged.names_saturated || staged.servers_over > 0 {
                    catalog_all_unresolved();
                }
                for entry in &staged.names {
                    catalog_unresolved(entry.hash);
                }
            }
            return;
        }
        if staged.names_saturated {
            self.saturate();
        }
        let mut servers_over = staged.servers_over;
        let mut admitted = Vec::with_capacity(staged.rows.len());
        for full in staged.rows {
            let index = self.row(&full.name, false);
            match index {
                Some(i) => {
                    let metrics = &mut self.rows.rows[i].metrics;
                    metrics.full_count = Some(full.count);
                    metrics.full_chars = Some(full.chars);
                }
                None => servers_over += 1,
            }
            admitted.push(index);
        }
        if servers_over > 0 {
            self.saturate();
            crate::local_resource_diagnostics::pass_outcomes(|counts| {
                counts.mcp_request_one_servers_over_limit += servers_over
            });
        }
        for entry in staged.names {
            match self.hashes.binary_search(&entry.hash) {
                Ok(_) => {
                    if let Some(i) = admitted[entry.row] {
                        let metrics = &mut self.rows.rows[i].metrics;
                        if let Some(count) = &mut metrics.deferred_count {
                            *count = count.saturating_sub(1);
                        }
                        if let Some(chars) = &mut metrics.deferred_chars {
                            *chars = chars.saturating_sub(entry.chars);
                        }
                        catalog_remove(entry.hash);
                    }
                }
                Err(i) if self.hashes.len() < MAX_HASHES => self.hashes.insert(i, entry.hash),
                Err(_) => self.saturate(),
            }
        }
    }

    /// One Codex line. Returns the namespace lines whose units a row's
    /// `deferred_chars` took on this line, at most one per row, for the
    /// start's token count to fill that row's `deferred_tokens`.
    pub(super) fn observe_codex<'v>(
        &mut self,
        value: &'v Value,
        opening: bool,
        raw: Option<&str>,
        open: Option<&mut Provisional>,
    ) -> Vec<NamespaceLine<'v>> {
        use crate::codex_prelude_footprint::{
            classify_response_item, labeled_message, labeled_text, BlockKind, ResponseItem,
        };

        let mut lines = Vec::new();
        let Some(payload) = value.get("payload") else {
            return lines;
        };
        match str_at(value, "type") {
            Some("world_state") => self.codex_world(payload, opening),
            Some("response_item")
                if classify_response_item(payload) == ResponseItem::InputMessage =>
            {
                if opening {
                    if let Some(tools) = &mut self.opening_tools {
                        tools.note_message();
                    }
                }
                if let Some((blocks, kinds)) = labeled_message(payload) {
                    for (block, kind) in blocks.iter().zip(kinds) {
                        if let Some((BlockKind::DeferredTools, text)) = labeled_text(block, kind) {
                            self.codex_block(text, opening, &mut lines);
                        }
                    }
                }
            }
            Some("response_item")
                if opening && classify_response_item(payload) == ResponseItem::AdditionalTools =>
            {
                self.codex_full(payload, raw);
                if let Some(open) = open {
                    open.tools_digest = self
                        .opening_tools
                        .as_ref()
                        .filter(|tools| tools.counted())
                        .and(raw)
                        .map(|line| Sha256::digest(line.as_bytes()).into());
                }
            }
            _ => {}
        }
        lines
    }

    /// Request 1's tools sent in full (`additional_tools`): each MCP
    /// namespace's tool count and the units of its definition, counted as
    /// the start's tools part counts it.
    fn codex_full(&mut self, payload: &Value, raw: Option<&str>) {
        let Some(namespaces) = payload.get("tools").and_then(Value::as_array) else {
            self.invalidate_codex_tools();
            return;
        };
        let mcp_count = namespaces
            .iter()
            .filter(|namespace| {
                str_at(namespace, "type") == Some("namespace")
                    && str_at(namespace, "name").is_some_and(|name| name.starts_with("mcp__"))
            })
            .count();
        if mcp_count == 0 {
            self.invalidate_codex_tools();
            return;
        }
        let counts = self
            .opening_tools
            .as_mut()
            .and_then(|tools| tools.count(raw?, namespaces.len(), mcp_count));
        if counts.is_none() && self.opening_tools.is_some() {
            crate::local_resource_diagnostics::pass_outcomes(|counts| {
                counts.codex_mcp_full_tokens_unavailable += 1;
            });
            self.invalidate_codex_tools();
        }
        for (offset, namespace) in namespaces.iter().enumerate() {
            let name = str_at(namespace, "name").unwrap_or("");
            if str_at(namespace, "type") != Some("namespace") || !name.starts_with("mcp__") {
                continue;
            }
            let count = namespace
                .get("tools")
                .and_then(Value::as_array)
                .map_or(0, Vec::len) as u64;
            let Some(index) = self.row(&local_name(name), false) else {
                continue;
            };
            let metrics = &mut self.rows.rows[index].metrics;
            add_to(&mut metrics.full_count, count);
            add_to(&mut metrics.full_chars, super::json_units(namespace));
            if let Some(counts) = &counts {
                add_to(&mut metrics.full_tokens, counts[offset]);
            }
        }
    }

    pub(super) fn begin_codex_tools(&mut self) {
        self.opening_tools = Some(OpeningTools::default());
    }

    pub(super) fn invalidate_codex_tools(&mut self) {
        self.opening_tools = None;
        self.full_tokens_proven = false;
        for row in &mut self.rows.rows {
            row.metrics.full_tokens = None;
        }
    }

    pub(super) fn prove_codex_tools(
        &mut self,
        parts: [u64; super::codex_tokens::TOKEN_PARTS],
        metadata_system: bool,
        first_turn: u64,
    ) {
        let Some(tools) = self.opening_tools.take().filter(OpeningTools::counted) else {
            return;
        };
        let outcome = tools.reconciles(parts, metadata_system, first_turn);
        self.full_tokens_proven = outcome != Reconcile::Missed;
        crate::local_resource_diagnostics::pass_outcomes(|counts| match outcome {
            Reconcile::Exact => counts.codex_mcp_full_tokens_reconciled += 1,
            Reconcile::Banded => counts.codex_mcp_full_tokens_banded += 1,
            Reconcile::Missed => counts.codex_mcp_full_tokens_drift += 1,
        });
        if !self.full_tokens_proven {
            self.invalidate_codex_tools();
        }
    }

    fn codex_world(&mut self, payload: &Value, opening: bool) {
        let Some(state) = payload.get("state").and_then(Value::as_object) else {
            return;
        };
        let full = payload
            .get("full")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tools = state.get("tools");
        let map = tools.and_then(Value::as_object);
        let whole_section_removed =
            tools.is_some_and(Value::is_null) || (full && tools.is_none() && self.world_tools);
        if map.is_none() && !whole_section_removed {
            return;
        }
        if !self.world_tools || opening && (full || map.is_none()) {
            self.rows.rows.retain_mut(|row| {
                let listed = opening
                    && map.is_some_and(|map| {
                        map.iter().any(|(name, description)| {
                            description.is_string() && row.name == local_name(name).as_ref()
                        })
                    });
                listed || row.keep_full_only()
            });
        }
        self.world_tools = true;
        let Some(map) = map else {
            return;
        };
        // Removals first: a valid patch never needs more slots than its result.
        for (name, description) in map {
            if opening && name.starts_with("mcp__") && description.is_null() {
                let name = local_name(name);
                self.rows
                    .rows
                    .retain_mut(|row| row.name != name.as_ref() || row.keep_full_only());
            }
        }
        for (name, description) in map {
            if name.starts_with("mcp__") && description.is_string() {
                self.codex_namespace(name, None, opening);
            }
        }
    }

    /// `lines` gets the line each row's `deferred_chars` takes here (a later
    /// line of the same row replaces an earlier one).
    fn codex_block<'v>(
        &mut self,
        text: &'v str,
        opening: bool,
        lines: &mut Vec<NamespaceLine<'v>>,
    ) {
        let mut removed = false;
        for line in text.lines() {
            if line.starts_with("Removed deferred tool namespaces:") {
                removed = true;
            } else if line.starts_with("Added deferred tool namespaces:")
                || line.starts_with("Deferred tool namespaces:")
                || line.starts_with("Deferred namespaces")
            {
                removed = false;
            } else if !removed {
                let Some(row) = line
                    .strip_prefix("- ")
                    .filter(|row| row.starts_with("mcp__"))
                else {
                    continue;
                };
                let name = row.split_once(':').map_or(row, |(name, _)| name).trim_end();
                if !self.world_tools || opening && self.listed(name) {
                    if let Some(index) = self.codex_namespace(name, Some(units(line)), opening) {
                        // `line` is a subslice of `text`.
                        let start = line.as_ptr() as usize - text.as_ptr() as usize;
                        let line = NamespaceLine {
                            block: text,
                            span: start..start + line.len(),
                            row: index,
                        };
                        match lines.iter_mut().find(|seen| seen.row == index) {
                            Some(seen) => *seen = line,
                            None => lines.push(line),
                        }
                    }
                }
            }
        }
    }

    /// Whether the opening's tool section listed `name`: its row holds
    /// deferred evidence. A row sent in full only is not listed.
    fn listed(&self, name: &str) -> bool {
        let name = local_name(name);
        self.rows
            .rows
            .iter()
            .any(|row| row.name == name.as_ref() && row.metrics.deferred_chars.is_some())
    }

    /// The row whose `deferred_chars` took `chars`, a namespace line's
    /// units: its `deferred_tokens` waits for the start's count of that line.
    fn codex_namespace(&mut self, name: &str, chars: Option<u64>, opening: bool) -> Option<usize> {
        let name = local_name(name);
        let existing = self.rows.rows.iter().any(|row| row.name == name.as_ref());
        let world_tools = self.world_tools;
        let index = self.row(&name, false)?;
        let metrics = &mut self.rows.rows[index].metrics;
        if !opening {
            if !existing {
                metrics.late_count = Some(1);
            }
            return None;
        }
        if metrics.deferred_chars.is_some() && !world_tools {
            return None;
        }
        match chars {
            Some(chars) => {
                metrics.deferred_chars = Some(chars);
                metrics.deferred_tokens = None;
                Some(index)
            }
            // A name with no line keeps the line, and tokens, it had.
            None => {
                metrics.deferred_chars.get_or_insert(0);
                None
            }
        }
    }

    /// The start's count of the namespace line a row's `deferred_chars` took.
    pub(super) fn set_line_tokens(&mut self, row: usize, tokens: u64) {
        let row = self.rows.rows.get_mut(row);
        if let Some(row) = row.filter(|row| row.metrics.deferred_chars.unwrap_or(0) > 0) {
            row.metrics.deferred_tokens = Some(tokens);
        }
    }

    /// The start sealed without its token group: no row's tokens are sent,
    /// so none are kept.
    pub(super) fn clear_line_tokens(&mut self) {
        for row in &mut self.rows.rows {
            row.metrics.deferred_tokens = None;
        }
    }

    /// The catalog lists `sink` captured, by row in row order; `None` when the
    /// roster saturated (no row's count is exact). Each list is checked
    /// against its row's `deferred_count` and `deferred_chars`.
    pub(super) fn catalog_lists(
        &self,
        sink: CatalogSink,
    ) -> Option<Vec<Result<CatalogList, CatalogSkip>>> {
        if self.names_saturated {
            return None;
        }
        let mut by_row: BTreeMap<usize, Vec<(u64, Option<String>)>> = BTreeMap::new();
        for (hash, row, name) in sink.names {
            by_row.entry(row).or_default().push((hash, name));
        }
        Some(
            by_row
                .into_iter()
                .map(|(row, names)| {
                    if sink.all_unresolved
                        || names.iter().any(|(hash, _)| sink.unresolved.contains(hash))
                    {
                        return Err(CatalogSkip::Unresolved);
                    }
                    let mut tool_names = names
                        .into_iter()
                        .map(|(_, name)| name)
                        .collect::<Option<Vec<String>>>()
                        .ok_or(CatalogSkip::Withheld)?;
                    tool_names.sort_unstable();
                    tool_names.dedup();
                    let row = self.rows.rows.get(row).ok_or(CatalogSkip::Mismatch)?;
                    let deferred_chars = tool_names
                        .iter()
                        .map(String::as_str)
                        .map(units)
                        .fold(0u64, u64::saturating_add);
                    if row.metrics.deferred_count != Some(tool_names.len() as u64)
                        || row.metrics.deferred_chars != Some(deferred_chars)
                    {
                        return Err(CatalogSkip::Mismatch);
                    }
                    if !catalog_server_named(&row.name) {
                        return Err(CatalogSkip::Unnamed);
                    }
                    if !tool_names.iter().all(|name| catalog_name_named(name)) {
                        return Err(CatalogSkip::Withheld);
                    }
                    Ok(CatalogList {
                        server_name: row.name.clone(),
                        tool_names,
                        deferred_chars,
                    })
                })
                .collect(),
        )
    }

    /// The local rows, and whether they differ from the stored fact this
    /// roster was decoded from. A roster read from byte zero has no stored
    /// fact to compare, so it reports no change. The rows are complete when
    /// request 1's measured parts hold no MCP names or instructions and the
    /// roster read its tool list: the measured shape (Claude) or a
    /// world-state tool section (Codex). `mcp_names_tokens` is the
    /// `start_tokens_mcp_names` the start sends: without it no row sends
    /// `deferred_tokens`.
    pub(super) fn into_rows(
        self,
        full_measured: bool,
        instructions_total: Option<u64>,
        names_total: Option<u64>,
        mcp_names_tokens: Option<u64>,
    ) -> (LocalRosterRows, bool) {
        let changed = !self.rows.rows.is_empty()
            && self
                .stored
                .is_some_and(|stored| self.digest() != Some(stored));
        let Self {
            mut rows,
            names_saturated,
            world_tools,
            full_tokens_proven,
            ..
        } = self;
        rows.complete = !names_saturated
            && names_total == Some(0)
            && instructions_total == Some(0)
            && (full_measured || world_tools);
        let attributed = rows
            .rows
            .iter()
            .filter_map(|row| row.metrics.instructions_chars)
            .reduce(u64::saturating_add);
        // The attachments can precede an abandoned opening. When the
        // request's measured section is smaller, the per-server attribution
        // is unproven. A missing request alone does not disprove the deltas.
        let conflict = attributed
            .zip(instructions_total)
            .is_some_and(|(sum, total)| sum > total);
        // A zero is measured only when instruction records were seen or the
        // section itself is empty.
        let instructions_known = attributed.is_some() || instructions_total == Some(0);
        for row in &mut rows.rows {
            let metrics = &mut row.metrics;
            // Keep the original notice label as a lookup alias through Tail.
            // Only an opening tool resolves the displayed opening state.
            if metrics.full_count.unwrap_or(0) > 0 || metrics.deferred_count.unwrap_or(0) > 0 {
                metrics.notice.loaded();
            }
            if full_measured {
                // Past a roster limit a full tool may have been dropped, so a
                // row without full metrics is unknown there, not 0.
                if !names_saturated {
                    metrics.full_count.get_or_insert(0);
                    metrics.full_chars.get_or_insert(0);
                }
                if instructions_known {
                    metrics.instructions_chars.get_or_insert(0);
                }
            }
            if conflict {
                metrics.instructions_chars = None;
            }
            if names_saturated {
                metrics.deferred_count = None;
                metrics.late_count = None;
            }
            if !full_tokens_proven || mcp_names_tokens.is_none() {
                metrics.full_tokens = None;
            }
            metrics.validate_full_tokens();
            if mcp_names_tokens.is_none() || metrics.deferred_chars.unwrap_or(0) == 0 {
                metrics.deferred_tokens = None;
            }
        }
        // Each row's tokens are a disjoint part of the block's count; a sum
        // over it is not that count's, so none is sent.
        let token_sum = rows
            .rows
            .iter()
            .filter_map(|row| row.metrics.deferred_tokens)
            .try_fold(0u64, u64::checked_add);
        if mcp_names_tokens.is_some_and(|total| token_sum.is_none_or(|sum| sum > total)) {
            for row in &mut rows.rows {
                row.metrics.deferred_tokens = None;
            }
        }
        (rows, changed)
    }
}

fn is_named(name: &str) -> bool {
    if name.is_empty()
        || name.trim() != name
        || name
            .chars()
            .any(|ch| ch.is_control() || (ch.is_whitespace() && ch != ' '))
        || crate::context_footprint::safe_mcp_identity(name).is_none()
    {
        return false;
    }
    static OPAQUE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let opaque = OPAQUE.get_or_init(|| regex::Regex::new(
        r"(?i)[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[a-f0-9]{8}(?:_[a-f0-9]{4}){3}_[a-f0-9]{12}"
    ).expect("valid opaque label pattern"));
    static NONPRINTING: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let nonprinting = NONPRINTING.get_or_init(|| {
        regex::Regex::new(r"[\p{C}\p{Z}&&[^ ]]").expect("valid printable label pattern")
    });
    !nonprinting.is_match(name)
        && !opaque.is_match(name)
        && !name
            .split(|ch: char| !ch.is_ascii_hexdigit())
            .any(|run| run.len() >= 12 && run.bytes().any(|byte| byte.is_ascii_digit()))
}

impl LocalRosterRows {
    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(crate) fn into_wire(self) -> Vec<McpServerRow> {
        let mut named = Vec::new();
        let mut unnamed = McpServerRow {
            group: Some("unnamed"),
            ..Default::default()
        };
        let mut other = McpServerRow {
            group: Some("other"),
            ..Default::default()
        };
        for row in self.rows {
            if is_named(&row.name) {
                named.push(McpServerRow {
                    plugin: row
                        .name
                        .strip_prefix("plugin:")
                        .and_then(crate::mcp_inventory::plugin_origin::plugin_name)
                        .filter(|name| is_named(name)),
                    server: Some(row.name),
                    metrics: row.metrics,
                    ..Default::default()
                });
            } else {
                add_to(&mut unnamed.servers, 1);
                unnamed.metrics.add(&row.metrics);
            }
        }
        named.sort_unstable_by(|a, b| {
            (Reverse(a.metrics.score()), &a.server).cmp(&(Reverse(b.metrics.score()), &b.server))
        });
        for row in named.drain(MAX_NAMED_ROWS.min(named.len())..) {
            add_to(&mut other.servers, 1);
            other.metrics.add(&row.metrics);
        }
        unnamed.metrics.validate_full_tokens();
        other.metrics.validate_full_tokens();
        named.extend(
            [unnamed, other]
                .into_iter()
                .filter(|row| row.servers.is_some()),
        );
        named
    }
}

// Presence and count share a varint, so each row holds six metric varints.
impl Durable for Metrics {
    fn put(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        for field in self.fields() {
            e.varint(field.map_or(0, |n| n.saturating_add(1)))?;
        }
        Ok(())
    }
    fn take(d: &mut Dec<'_>) -> Result<Self, Corrupt> {
        let mut fields = [None; 6];
        for field in &mut fields {
            *field = d.varint()?.checked_sub(1);
        }
        Ok(Self::from_fields(fields))
    }
    fn shape(s: &mut Shape) {
        s.push("mcp-metrics:6varint");
    }
}

crate::durable_tail_codec::durable_struct!(LocalRow {
    L name: String,
    N metrics: Metrics,
});
crate::durable_tail_codec::durable_struct!(StagedRow {
    L name: String,
    N count: u64,
    N chars: u64,
});
crate::durable_tail_codec::durable_struct!(StagedShape {
    N rows: Vec<StagedRow>,
    N names: Vec<StagedName>,
    N servers_over: u64,
    N names_saturated: bool,
});

impl Durable for StagedName {
    fn put(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        e.raw(&self.hash.to_le_bytes())?;
        self.row.put(e)?;
        self.chars.put(e)
    }
    fn take(d: &mut Dec<'_>) -> Result<Self, Corrupt> {
        Ok(Self {
            hash: u64::from_le_bytes(d.raw(8)?.try_into().map_err(|_| Corrupt)?),
            row: usize::take(d)?,
            chars: u64::take(d)?,
        })
    }
    fn shape(s: &mut Shape) {
        s.push("mcp-staged-name:8bytes;varint;varint");
    }
}

impl Durable for McpRoster {
    fn put(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        self.rows.rows.put(e)?;
        self.hashes.len().put(e)?;
        for hash in &self.hashes {
            e.raw(&hash.to_le_bytes())?;
        }
        self.staged.put(e)?;
        self.names_saturated.put(e)?;
        self.world_tools.put(e)
    }

    fn take(d: &mut Dec<'_>) -> Result<Self, Corrupt> {
        let rows = Vec::<LocalRow>::take(d)?;
        let count = usize::take(d)?;
        if rows.len() > MAX_ROWS
            || count > MAX_HASHES
            || rows
                .iter()
                .any(|row| row.name.chars().count() > MAX_LABEL_CHARS)
        {
            return Err(Corrupt);
        }
        let hashes = (0..count)
            .map(|_| {
                d.raw(8)?
                    .try_into()
                    .map(u64::from_le_bytes)
                    .map_err(|_| Corrupt)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !hashes.windows(2).all(|window| window[0] < window[1]) {
            return Err(Corrupt);
        }
        let staged = <Option<StagedShape> as Durable>::take(d)?;
        if staged.as_ref().is_some_and(|staged| {
            staged.rows.len() > MAX_ROWS
                || staged
                    .rows
                    .iter()
                    .any(|row| row.name.chars().count() > MAX_LABEL_CHARS)
                || staged.names.len() + count > MAX_HASHES
                || staged
                    .names
                    .iter()
                    .any(|entry| entry.row >= staged.rows.len())
        }) {
            return Err(Corrupt);
        }
        let mut roster = Self {
            rows: LocalRosterRows {
                rows,
                complete: false,
            },
            hashes,
            staged,
            names_saturated: bool::take(d)?,
            world_tools: bool::take(d)?,
            stored: None,
            opening_tools: None,
            full_tokens_proven: false,
            pending_full_tokens_binding: None,
            notice_blobs: [None; 2],
        };
        roster.stored = roster.digest();
        Ok(roster)
    }

    fn shape(s: &mut Shape) {
        s.push("mcp-roster-v1");
    }
}

impl SessionStartState {
    pub(in crate::snapshots) fn has_tool(&self, name: &str) -> bool {
        self.mcp_roster.as_ref().is_some_and(|roster| {
            !roster.names_saturated && roster.hashes.binary_search(&name_hash(name)).is_ok()
        })
    }

    pub(in crate::snapshots) fn has_opening_namespace(&self, name: &str) -> bool {
        self.mcp_roster.as_ref().is_some_and(|roster| {
            roster.world_tools && !roster.names_saturated && roster.listed(name)
        })
    }

    pub(in crate::snapshots) fn enable_mcp_roster(&mut self) {
        self.mcp_roster = Some(Box::default());
    }

    pub(in crate::snapshots) fn has_mcp_roster(&self) -> bool {
        self.mcp_roster.is_some()
    }

    /// Whether the roster fact is version 2: a row holds `deferred_tokens`.
    pub(in crate::snapshots) fn has_mcp_roster_tokens(&self) -> bool {
        self.mcp_roster
            .as_deref()
            .is_some_and(McpRoster::has_tokens)
    }

    /// Bind the per-row proof to the same sealed opening the request used.
    /// The digest is recomputed from the sealed state and the prelude identity.
    fn mcp_full_tokens_binding(&self) -> Option<[u8; 32]> {
        let CodexStartTokens::Sealed(sealed) = self.codex_tokens else {
            return None;
        };
        let Outcome::Group(parts) = sealed.outcome else {
            return None;
        };
        if self.codex_sealed_start.is_some() || sealed.breakdown.is_none() {
            return None;
        }
        let proof = sealed.proof;
        let mut hash = Sha256::new();
        hash.update(b"ottto-codex-mcp-full-tokens-v3\0");
        hash.update(self.codex_opening_identity()?.to_le_bytes());
        hash.update(proof.response);
        hash.update(proof.first_turn.to_le_bytes());
        hash.update(proof.blocks.to_le_bytes());
        hash.update([proof.route]);
        for value in proof.chars.into_iter().chain(parts) {
            hash.update(value.to_le_bytes());
        }
        Some(hash.finalize().into())
    }

    /// The prelude writes the observed tool digest only with a v4 roster.
    pub(super) fn durable_codex_tools_digest(&self) -> Option<[u8; 32]> {
        let CodexStartTokens::Open(open) = self.codex_tokens else {
            return None;
        };
        let roster = self.mcp_roster.as_deref()?;
        if !open.counting || open.meter_failed || !roster.has_full_tokens() {
            return None;
        }
        roster
            .opening_tools
            .as_ref()
            .filter(|tools| tools.counted())?;
        self.codex_opening_identity()?;
        open.tools_digest
    }

    fn mcp_open_tokens_binding(&self) -> Option<[u8; 32]> {
        let CodexStartTokens::Open(open) = self.codex_tokens else {
            return None;
        };
        if !open.counting || open.meter_failed {
            return None;
        }
        let roster = self.mcp_roster.as_deref()?;
        let identity = self.codex_opening_identity()?;
        let mut hash = Sha256::new();
        if roster.opening_tools.as_ref()?.counted() {
            hash.update(b"ottto-codex-mcp-open-tokens-v4\0");
            hash.update(identity.to_le_bytes());
            hash.update(self.durable_codex_tools_digest()?);
        } else {
            if self.codex_tools_logged
                || open.input_closed
                || open.tools_digest.is_some()
                || roster.has_full_tokens()
            {
                return None;
            }
            hash.update(b"ottto-codex-mcp-unlisted-tokens-v4\0");
            hash.update(identity.to_le_bytes());
        }
        hash.update(open.blocks.to_le_bytes());
        if let Some(metadata) = open.metadata {
            hash.update(metadata.digest);
        }
        Some(hash.finalize().into())
    }

    pub(in crate::snapshots) fn mcp_roster_fact(&self) -> McpRosterFact {
        if self
            .mcp_roster
            .as_deref()
            .is_some_and(|roster| roster.full_tokens_proven && roster.has_full_tokens())
            && let Some(binding) = self.mcp_full_tokens_binding()
        {
            McpRosterFact::V3(binding)
        } else if let Some(binding) = self.mcp_open_tokens_binding() {
            McpRosterFact::V4(binding)
        } else if self
            .mcp_roster
            .as_deref()
            .is_some_and(McpRoster::has_notices)
        {
            McpRosterFact::V5
        } else if self.has_mcp_roster_tokens() {
            McpRosterFact::V2
        } else {
            McpRosterFact::V1
        }
    }

    pub(in crate::snapshots) fn put_mcp_roster(
        &self,
        e: &mut Enc<'_>,
        fact: McpRosterFact,
    ) -> Result<(), Refuse> {
        let roster = self
            .mcp_roster
            .as_deref()
            .ok_or(Refuse::NonEmpty("SessionStartState.mcp_roster"))?;
        match fact {
            McpRosterFact::V1 => roster.put(e),
            McpRosterFact::V5 => {
                if roster.has_tokens() {
                    return Err(Refuse::NonEmpty("McpRoster.deferred_tokens"));
                }
                roster.put_fact(e)
            }
            McpRosterFact::V2 => {
                roster.put(e)?;
                roster.put_deferred_tokens(e)
            }
            McpRosterFact::V3(binding) => roster.put_full_fact(e, &binding, None),
            McpRosterFact::V4(binding) => {
                let tools = roster
                    .opening_tools
                    .as_ref()
                    .ok_or(Refuse::NonEmpty("McpRoster.opening_tools"))?;
                roster.put_full_fact(e, &binding, Some(tools))
            }
        }
    }

    /// Validate v3/v4 against the matching state after all fact pages load.
    pub(in crate::snapshots) fn validate_restored_mcp_full_tokens(&mut self) {
        let Some(roster) = &mut self.mcp_roster else {
            return;
        };
        let Some(binding) = roster.pending_full_tokens_binding.take() else {
            return;
        };
        let pending = roster.opening_tools.is_some();
        let expected = if pending {
            self.mcp_open_tokens_binding()
        } else {
            self.mcp_full_tokens_binding()
        };
        if let Some(roster) = &mut self.mcp_roster {
            if expected == Some(binding) {
                roster.full_tokens_proven = !pending;
            } else {
                roster.invalidate_codex_tools();
                crate::local_resource_diagnostics::pass_outcomes(|counts| {
                    counts.codex_mcp_full_tokens_binding_mismatch += 1;
                });
            }
        }
    }

    pub(in crate::snapshots) fn take_mcp_roster(
        &mut self,
        d: &mut Dec<'_>,
        version: u64,
    ) -> Result<(), Corrupt> {
        let roster = match version {
            1 => McpRoster::take_fact(d, false)?,
            MCP_SERVER_NOTICES_VERSION => McpRoster::take_notices(d)?,
            MCP_SERVER_TOKENS_VERSION => McpRoster::take_fact(d, true)?,
            MCP_SERVER_FULL_TOKENS_VERSION => McpRoster::take_full_fact(d, false)?,
            MCP_SERVER_OPEN_TOKENS_VERSION => McpRoster::take_full_fact(d, true)?,
            _ => return Err(Corrupt),
        };
        self.mcp_roster = Some(Box::new(roster));
        Ok(())
    }
}

impl SnapshotSessionStart {
    /// Returns true when policy removed the only contents of this block.
    /// The method and the list travel together: rows, or an empty list when
    /// the complete roster found no server.
    pub(crate) fn apply_mcp_upload_policy(&mut self, names_enabled: bool) -> bool {
        let local = std::mem::take(&mut self.mcp_roster_rows);
        if names_enabled {
            if self.start_mcp_servers.is_none() {
                let complete = local.complete;
                let rows = local.into_wire();
                self.start_mcp_servers = (complete || !rows.is_empty()).then_some(rows);
            }
            self.start_mcp_servers_method = self.start_mcp_servers.as_ref().map(|rows| {
                if rows
                    .iter()
                    .any(|row| row.plugin.is_some() || row.metrics.notice.present())
                {
                    "mcp_servers_v2"
                } else {
                    mcp_roster::METHOD
                }
            });
            false
        } else {
            let local_present = !local.is_empty() || local.complete;
            let wire_present =
                self.start_mcp_servers_method.is_some() || self.start_mcp_servers.is_some();
            self.clear_mcp_servers() && (local_present || wire_present)
        }
    }

    /// Returns true when this block has no other contents left.
    pub(crate) fn clear_mcp_servers(&mut self) -> bool {
        self.start_mcp_servers = None;
        self.start_mcp_servers_method = None;
        self.mcp_roster_changed = false;
        *self == Self::default()
    }
}

#[cfg(test)]
impl SessionStartState {
    /// Each roster row's name and `deferred_tokens`, as held.
    pub(in crate::snapshots) fn mcp_row_tokens_for_test(&self) -> Vec<(String, Option<u64>)> {
        self.mcp_roster.as_deref().map_or_else(Vec::new, |roster| {
            roster
                .rows
                .rows
                .iter()
                .map(|row| (row.name.clone(), row.metrics.deferred_tokens))
                .collect()
        })
    }

    /// Adds a Codex row with a namespace line of `chars` units and `tokens`.
    pub(in crate::snapshots) fn push_codex_roster_row_for_test(
        &mut self,
        name: &str,
        chars: u64,
        tokens: Option<u64>,
    ) {
        let roster = self.mcp_roster.get_or_insert_with(Box::default);
        roster.rows.rows.push(LocalRow {
            name: name.to_owned(),
            metrics: Metrics {
                deferred_chars: Some(chars),
                deferred_tokens: tokens,
                ..Metrics::default()
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [format] Only readable labels leave the Mac. These are the shared
    /// admission test cases, including the boundary and synthetic IDs.
    #[test]
    fn opaque_and_unsafe_roster_names_are_grouped() {
        let fixture: Value =
            serde_json::from_str(include_str!("fixtures/mcp-start-server-names-v1.json")).unwrap();
        let mut rows = Vec::new();
        let mut unnamed = 0;
        for vector in fixture["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let label = local_name(name);
            let expected = vector["expect"] == "named";
            assert_eq!(is_named(&label), expected, "{}", vector["why"]);
            unnamed += u64::from(!expected);
            rows.push(LocalRow {
                name: label.into_owned(),
                metrics: Metrics {
                    full_count: Some(1),
                    ..Metrics::default()
                },
            });
        }
        let long = "m".repeat(200);
        rows.push(LocalRow {
            name: local_name(&long).into_owned(),
            metrics: Metrics {
                full_count: Some(1),
                ..Metrics::default()
            },
        });
        unnamed += 1;
        let rows = LocalRosterRows {
            rows,
            complete: false,
        }
        .into_wire();
        let body = serde_json::to_string(&rows).unwrap();
        for vector in fixture["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["expect"] == "unnamed")
        {
            let label = serde_json::to_string(vector["name"].as_str().unwrap()).unwrap();
            assert!(!body.contains(&label));
        }
        assert!(!body.contains(&long));
        let last = rows.last().unwrap();
        assert_eq!(last.group, Some("unnamed"));
        assert_eq!(last.servers, Some(unnamed));
        assert_eq!(last.metrics.full_count, Some(unnamed));
        assert!(last.server.is_none());
    }

    fn restart(roster: &McpRoster) -> McpRoster {
        let bytes = Enc::count_write(usize::MAX, |e| roster.put(e)).unwrap();
        let mut d = Dec::new(&bytes);
        let restored = McpRoster::take(&mut d).unwrap();
        d.finish().unwrap();
        restored
    }

    /// [regress] Request-1 staging is the only roster state between shape and
    /// request. It survives a restart there; nothing staged survives the seal
    /// or an abandoned request.
    #[test]
    fn staged_request_one_survives_restart_until_seal_or_abandon() {
        let staged = |servers_over| {
            let mut roster = McpRoster::default();
            roster.begin_shape();
            assert!(roster.stage_full("mcp__docs__lookup", "docs", 40));
            roster.end_shape(servers_over);
            restart(&roster)
        };
        let mut roster = staged(2);
        let shape = roster.staged.as_ref().unwrap();
        assert_eq!(
            (shape.rows.len(), shape.names.len(), shape.servers_over),
            (1, 1, 2)
        );
        roster.finish_shape(true);
        let roster = restart(&roster);
        assert!(roster.staged.is_none() && roster.names_saturated);
        assert_eq!(roster.rows.rows[0].metrics.full_count, Some(1));
        assert_eq!(roster.hashes, [name_hash("mcp__docs__lookup")]);
        let mut abandoned = staged(0);
        abandoned.finish_shape(false);
        let abandoned = restart(&abandoned);
        assert!(abandoned.staged.is_none() && abandoned.rows.is_empty());
        assert!(abandoned.hashes.is_empty());
    }

    /// [format] The worst page the decoder admits: 256 rows of 128 four-byte
    /// characters, an open request 1 with 256 staged rows and 4,096 staged
    /// names, every varint at ten bytes. One more row, name or character
    /// is corrupt.
    #[test]
    fn roster_fact_worst_case_bytes_are_bounded() {
        let name = "\u{1F600}".repeat(MAX_LABEL_CHARS);
        let max = Some(u64::MAX);
        let mut roster = McpRoster {
            rows: LocalRosterRows {
                rows: vec![
                    LocalRow {
                        name: name.clone(),
                        metrics: Metrics::from_fields([max; 6]),
                    };
                    MAX_ROWS
                ],
                complete: false,
            },
            staged: Some(StagedShape {
                rows: vec![
                    StagedRow {
                        name: name.clone(),
                        count: u64::MAX,
                        chars: u64::MAX,
                    };
                    MAX_ROWS
                ],
                names: vec![
                    StagedName {
                        hash: 0,
                        row: MAX_ROWS - 1,
                        chars: u64::MAX,
                    };
                    MAX_HASHES
                ],
                servers_over: u64::MAX,
                names_saturated: true,
            }),
            ..McpRoster::default()
        };
        let size = |roster: &McpRoster| {
            let bytes = Enc::count_write(usize::MAX, |e| roster.put(e)).unwrap();
            (bytes.len(), McpRoster::take(&mut Dec::new(&bytes)).is_ok())
        };
        // rows 2 + 256 x (2 + 512 + 6 x 10); hashes 1; staged 1 + (2 + 256 x
        // (2 + 512 + 10 + 10)) + (2 + 4,096 x (8 + 2 + 10)) + 10 + 1; flags 2.
        assert_eq!(size(&roster), (365_589, true));
        let mut sealed = McpRoster {
            hashes: (0..MAX_HASHES as u64).collect(),
            staged: None,
            ..roster.clone()
        };
        // rows 146,946; hashes 2 + 4,096 x 8; staged 1; flags 2.
        assert_eq!(size(&sealed), (179_719, true));
        sealed.full_tokens_proven = true;
        for row in &mut sealed.rows.rows {
            // The legacy slots reserve zero, so MAX - 1 is the largest
            // count they can round-trip with the same ten-byte encoding.
            row.metrics = Metrics {
                deferred_tokens: Some(u64::MAX - 1),
                full_tokens: Some(i32::MAX as u64),
                ..Metrics::from_fields([Some(u64::MAX - 1); 6])
            };
        }
        let v3 = Enc::count_write(usize::MAX, |e| sealed.put_full_fact(e, &[7; 32], None)).unwrap();
        // One proof flag and digest, and at most 10 deferred and 5 full bytes per row.
        assert_eq!(v3.len(), 179_719 + 33 + MAX_ROWS * 15);
        let mut decoder = Dec::new(&v3);
        let restored = McpRoster::take_full_fact(&mut decoder, false).unwrap();
        decoder.finish().unwrap();
        assert_eq!(restored.pending_full_tokens_binding, Some([7; 32]));
        assert!(!restored.full_tokens_proven);
        assert_eq!(restored.rows.rows, sealed.rows.rows);
        let mut max_counts = [0xff; 20];
        max_counts[9] = 1;
        max_counts[19] = 1;
        let tools = OpeningTools::take_count(&mut Dec::new(&max_counts)).unwrap();
        let v4 = Enc::count_write(usize::MAX, |e| {
            sealed.put_full_fact(e, &[7; 32], Some(&tools))
        })
        .unwrap();
        assert_eq!(v4.len(), 179_719 + 52 + MAX_ROWS * 15);
        let mut decoder = Dec::new(&v4);
        let restored = McpRoster::take_full_fact(&mut decoder, true).unwrap();
        decoder.finish().unwrap();
        assert_eq!(restored.opening_tools, Some(tools));
        assert_eq!(restored.rows.rows, sealed.rows.rows);
        let shape = roster.staged.as_mut().unwrap();
        shape.rows[0].name.push('x');
        assert!(!size(&roster).1);
        let shape = roster.staged.as_mut().unwrap();
        shape.rows[0].name.pop();
        shape.names.push(shape.names[0].clone());
        assert!(!size(&roster).1);
        roster.staged = None;
        roster.rows.rows.push(roster.rows.rows[0].clone());
        assert!(!size(&roster).1);
    }

    fn codex_row(name: &str, chars: u64, tokens: Option<u64>) -> LocalRow {
        LocalRow {
            name: name.to_owned(),
            metrics: Metrics {
                deferred_chars: Some(chars),
                deferred_tokens: tokens,
                ..Metrics::default()
            },
        }
    }

    /// [format] Mirror the receiver's row-level full-token admission cases.
    #[test]
    fn full_token_wire_values_fit_the_receiver_contract() {
        let cases: Value = serde_json::from_str(include_str!(
            "tests/fixtures/mcp-start-full-tokens-receiver.json"
        ))
        .unwrap();
        for case in cases.as_array().unwrap() {
            let mut metrics = Metrics {
                full_count: case["full_count"].as_u64(),
                full_chars: case["full_chars"].as_u64(),
                full_tokens: case["full_tokens"].as_u64(),
                ..Metrics::default()
            };
            metrics.validate_full_tokens();
            assert_eq!(
                metrics.full_tokens,
                case["kept"].as_u64(),
                "{}",
                case["case"]
            );
        }
        // Each hidden row fits on its own, but the combined row is too large.
        let rows = LocalRosterRows {
            rows: (0..2)
                .map(|n| LocalRow {
                    name: format!("unsafe/name{n}"),
                    metrics: Metrics {
                        full_count: Some(1),
                        full_chars: Some(1_000_000_000),
                        full_tokens: Some(1_500_000_000),
                        ..Metrics::default()
                    },
                })
                .collect(),
            complete: false,
        }
        .into_wire();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].servers, Some(2));
        assert_eq!(rows[0].metrics.full_tokens, None);
    }

    /// [format] Only v3 counts bound to the restored sealed opening survive.
    #[test]
    fn full_tokens_require_the_same_sealed_opening_on_restore() {
        use super::super::codex_tokens::{
            Breakdown, OpeningProof, Sealed, SystemSource, TOKEN_PARTS,
        };

        let mut start = SessionStartState::default();
        start.note_codex_session_meta(&serde_json::json!({
            "type": "session_meta",
            "payload": {"id": "00000000-0000-4000-8000-000000000001"}
        }));
        let sealed = Sealed {
            breakdown: Some(Breakdown {
                uncached_input: 100,
                cache_read: 0,
            }),
            outcome: Outcome::Group([8; TOKEN_PARTS]),
            proof: OpeningProof {
                first_turn: 100,
                ..OpeningProof::default()
            },
            system_chars: 8,
            system_source: SystemSource::LoggedCopy,
        };
        start.codex_tokens = CodexStartTokens::Sealed(sealed);
        let mut roster = McpRoster {
            full_tokens_proven: true,
            ..McpRoster::default()
        };
        roster.rows.rows.push(LocalRow {
            name: "mcp__docs".into(),
            metrics: Metrics {
                full_count: Some(1),
                full_chars: Some(100),
                full_tokens: Some(36),
                deferred_chars: Some(23),
                deferred_tokens: Some(8),
                ..Metrics::default()
            },
        });
        let legacy = Enc::count_write(usize::MAX, |e| roster.put_fact(e)).unwrap();
        let digest = roster.digest();
        start.mcp_roster = Some(Box::new(roster));
        let fact = start.mcp_roster_fact();
        let version = fact.version();
        let v3 = Enc::count_write(usize::MAX, |e| start.put_mcp_roster(e, fact)).unwrap();
        assert_eq!(version, MCP_SERVER_FULL_TOKENS_VERSION);
        for slot in [legacy.len(), legacy.len() + 33] {
            let mut invalid = v3.clone();
            invalid[slot] = 0;
            assert!(McpRoster::take_full_fact(&mut Dec::new(&invalid), false).is_err());
        }
        let mut invalid = v3[..legacy.len() + 33].to_vec();
        // Full slot 302 represents 301 tokens against a 100-character row.
        invalid.extend([0xae, 0x02]);
        assert!(McpRoster::take_full_fact(&mut Dec::new(&invalid), false).is_err());

        let mut other = sealed;
        other.proof.blocks = 1;
        for (version, bytes, opening, expected) in [
            (MCP_SERVER_FULL_TOKENS_VERSION, &v3, sealed, Some(36)),
            (MCP_SERVER_FULL_TOKENS_VERSION, &v3, other, None),
            (MCP_SERVER_TOKENS_VERSION, &legacy, sealed, None),
        ] {
            // The roster can load before the sealed prelude.
            start.codex_tokens = CodexStartTokens::Unknown;
            let mut decoder = Dec::new(bytes);
            start.take_mcp_roster(&mut decoder, version).unwrap();
            decoder.finish().unwrap();
            assert!(!start.mcp_roster.as_ref().unwrap().full_tokens_proven);
            start.codex_tokens = CodexStartTokens::Sealed(opening);
            start.validate_restored_mcp_full_tokens();
            let candidate = start.mcp_roster.take().unwrap();
            assert_eq!(candidate.full_tokens_proven, expected.is_some());
            assert_eq!(candidate.stored, digest);
            let (rows, changed) = candidate.into_rows(false, None, None, Some(8));
            assert!(!changed);
            let rows = rows.into_wire();
            assert_eq!(rows[0].metrics.full_tokens, expected);
            assert_eq!(rows[0].metrics.deferred_tokens, Some(8));
        }
    }

    /// [format] An open roster's provisional counts survive only with its
    /// own prelude, and a failed reconciliation drops all provisional state.
    #[test]
    fn pending_full_tokens_require_the_same_opening_on_restore() {
        let header = |id| serde_json::json!({"type":"session_meta","payload":{"id":id}});
        let mut start = SessionStartState::default();
        start.note_codex_session_meta(&header("original"));
        start.codex_tokens = CodexStartTokens::Open(Provisional {
            counting: true,
            tools_digest: Some([7; 32]),
            ..Provisional::default()
        });
        let mut roster = McpRoster {
            opening_tools: Some(OpeningTools::take_count(&mut Dec::new(&[2, 50])).unwrap()),
            ..McpRoster::default()
        };
        roster.rows.rows.push(LocalRow {
            name: "mcp__docs".into(),
            metrics: Metrics {
                full_count: Some(1),
                full_chars: Some(100),
                full_tokens: Some(36),
                ..Metrics::default()
            },
        });
        start.mcp_roster = Some(Box::new(roster));
        let fact = start.mcp_roster_fact();
        let version = fact.version();
        assert_eq!(version, MCP_SERVER_OPEN_TOKENS_VERSION);
        let roster = Enc::count_write(usize::MAX, |e| start.put_mcp_roster(e, fact)).unwrap();
        let prelude = Enc::count_write(usize::MAX, |e| start.put_sealed_codex_start(e)).unwrap();
        let prelude = Dec::new(&prelude).len_prefixed().unwrap();
        assert_eq!(prelude[0], 2);
        for (id, tools, valid) in [
            ("original", 7, true),
            ("different", 7, false),
            ("original", 8, false),
        ] {
            let mut restored = SessionStartState::default();
            let mut decoder = Dec::new(&roster);
            restored.take_mcp_roster(&mut decoder, version).unwrap();
            decoder.finish().unwrap();
            restored.note_codex_session_meta(&header(id));
            let mut prelude = prelude.to_vec();
            *prelude.last_mut().unwrap() = tools;
            restored.take_codex_prelude_extension(&prelude).unwrap();
            restored.validate_restored_mcp_full_tokens();
            let roster = restored.mcp_roster.as_mut().unwrap();
            assert!(!roster.full_tokens_proven);
            assert_eq!(roster.opening_tools.is_some(), valid);
            assert_eq!(roster.rows.rows[0].metrics.full_tokens, valid.then_some(36));
            roster.prove_codex_tools([1; super::super::codex_tokens::TOKEN_PARTS], false, 0);
            assert!(roster.opening_tools.is_none());
            assert_eq!(roster.rows.rows[0].metrics.full_tokens, None);
            assert_eq!(restored.mcp_roster_fact().version(), 1);
        }
    }

    /// A meter within 3 tokens keeps the full counts and is counted apart
    /// from an exact match; a wider miss is drift and clears them.
    #[test]
    fn full_tokens_prove_within_a_three_token_band_of_the_meter() {
        use super::super::codex_tokens::TOKEN_PARTS;
        use crate::local_resource_diagnostics::{pass_ended, pass_outcomes, source_prepare};
        // 50 tool tokens plus 32 request framing and no messages.
        for (first_turn, kept, expected) in [
            (82, true, [1, 0, 0]),
            (85, true, [0, 1, 0]),
            (79, true, [0, 1, 0]),
            (86, false, [0, 0, 1]),
            (78, false, [0, 0, 1]),
        ] {
            let outcomes = source_prepare(
                "codex",
                || {
                    let tools = OpeningTools::take_count(&mut Dec::new(&[0, 50])).unwrap();
                    let mut roster = McpRoster {
                        opening_tools: Some(tools),
                        ..McpRoster::default()
                    };
                    let mut row = codex_row("mcp__docs", 23, None);
                    row.metrics.full_count = Some(1);
                    row.metrics.full_chars = Some(100);
                    row.metrics.full_tokens = Some(36);
                    roster.rows.rows.push(row);
                    roster.prove_codex_tools([0; TOKEN_PARTS], false, first_turn);
                    assert_eq!(roster.full_tokens_proven, kept, "{first_turn}");
                    let full = roster.rows.rows[0].metrics.full_tokens;
                    assert_eq!(full, kept.then_some(36), "{first_turn}");
                    let mut counts = [0; 3];
                    pass_outcomes(|outcomes| {
                        counts = [
                            outcomes.codex_mcp_full_tokens_reconciled,
                            outcomes.codex_mcp_full_tokens_banded,
                            outcomes.codex_mcp_full_tokens_drift,
                        ];
                    });
                    counts
                },
                |_| false,
            );
            pass_ended("codex");
            assert_eq!(outcomes, expected, "{first_turn}");
        }
    }

    /// [format] A roster without row tokens keeps its version 1 fact bytes.
    /// Row tokens append one varint per row (version 2) and survive a
    /// restart; a version 2 body without tokens, or with tokens on a row
    /// without a namespace line, is corrupt.
    #[test]
    fn row_tokens_are_a_version_2_section_after_the_roster() {
        let mut roster = McpRoster::default();
        roster.rows.rows = vec![
            codex_row("mcp__docs", 23, None),
            codex_row("mcp__mail", 11, None),
        ];
        let v1 = Enc::count_write(usize::MAX, |e| roster.put(e)).unwrap();
        assert!(!roster.has_tokens());
        assert_eq!(
            Enc::count_write(usize::MAX, |e| roster.put_fact(e)).unwrap(),
            v1
        );
        roster.rows.rows[0].metrics.deferred_tokens = Some(8);
        let v2 = Enc::count_write(usize::MAX, |e| roster.put_fact(e)).unwrap();
        assert_eq!(v2[..v1.len()], v1[..]);
        assert_eq!(v2[v1.len()..], [9, 0]);
        let mut d = Dec::new(&v2);
        let restored = McpRoster::take_fact(&mut d, true).unwrap();
        d.finish().unwrap();
        assert_eq!(restored, roster);
        assert_eq!(restored.stored, roster.digest());
        assert_ne!(
            restored.stored,
            McpRoster::take_fact(&mut Dec::new(&v1), false)
                .unwrap()
                .stored
        );
        // Read as version 1, the token section is left over.
        let mut d = Dec::new(&v2);
        McpRoster::take_fact(&mut d, false).unwrap();
        assert!(d.finish().is_err());
        let mut none = v1.clone();
        none.extend([0, 0]);
        assert!(McpRoster::take_fact(&mut Dec::new(&none), true).is_err());
        roster.rows.rows[1].metrics.deferred_chars = Some(0);
        roster.rows.rows[1].metrics.deferred_tokens = Some(3);
        let lineless = Enc::count_write(usize::MAX, |e| roster.put_fact(e)).unwrap();
        assert!(McpRoster::take_fact(&mut Dec::new(&lineless), true).is_err());
    }

    /// [behaviour] A row sends `deferred_tokens` only beside the start's
    /// MCP-names tokens and its own namespace line. When the rows' sum
    /// exceeds the block's count, no row sends them.
    #[test]
    fn row_tokens_need_the_block_count_and_a_line() {
        let rows = vec![
            codex_row("mcp__docs", 23, Some(8)),
            codex_row("mcp__mail", 11, Some(5)),
            codex_row("mcp__world_only", 0, Some(1)),
        ];
        let sent = |total| {
            let roster = McpRoster {
                rows: LocalRosterRows {
                    rows: rows.clone(),
                    complete: false,
                },
                ..McpRoster::default()
            };
            let (rows, _) = roster.into_rows(false, None, None, total);
            rows.rows
                .iter()
                .map(|row| row.metrics.deferred_tokens)
                .collect::<Vec<_>>()
        };
        assert_eq!(sent(Some(25)), [Some(8), Some(5), None]);
        assert_eq!(sent(Some(13)), [Some(8), Some(5), None]);
        assert_eq!(sent(Some(12)), [None, None, None]);
        assert_eq!(sent(None), [None, None, None]);
    }

    /// [behaviour] A rolled-up group sends its rows' token sum only when
    /// every row with a namespace line has tokens.
    #[test]
    fn a_group_sums_tokens_only_when_every_line_has_them() {
        let opaque = |n: u64| format!("mcp__{n:032x}");
        let group = |rows: Vec<LocalRow>| {
            let row = LocalRosterRows {
                rows,
                complete: false,
            }
            .into_wire()
            .pop()
            .unwrap();
            assert_eq!(row.group, Some("unnamed"));
            (row.metrics.deferred_chars, row.metrics.deferred_tokens)
        };
        assert_eq!(
            group(vec![
                codex_row(&opaque(1), 20, Some(6)),
                codex_row(&opaque(2), 0, None),
                codex_row(&opaque(3), 10, Some(4)),
            ]),
            (Some(30), Some(10))
        );
        assert_eq!(
            group(vec![
                codex_row(&opaque(1), 20, Some(6)),
                codex_row(&opaque(2), 10, None),
                codex_row(&opaque(3), 5, Some(2)),
            ]),
            (Some(35), None)
        );
    }

    /// [privacy] A connector or a tool that holds the shape of a key has no
    /// readable name, so its list of tools is not sent.
    #[test]
    fn a_catalog_name_with_a_key_shape_is_not_named() {
        // Made here, so that the repository holds no such text.
        let front = format!("{}p_{}", "gh", "kV7q".repeat(2));
        let shaped = format!("{front}{}", "kV7q".repeat(3));
        assert!(catalog_server_named("docs") && catalog_name_named("mcp__docs__list"));
        assert!(!catalog_server_named(&shaped));
        assert!(!catalog_name_named(&format!("mcp__docs__{shaped}")));
        // Neither half holds it alone.
        assert!(!catalog_name_named(&format!(
            "mcp__{front}__{}",
            "kV7q".repeat(2)
        )));
    }

    /// [format] An oversized label is stored only as a local marker: a hash
    /// under a fixed domain separator, never the raw label, and the upload
    /// label filter refuses it.
    #[test]
    fn oversized_label_marker_is_local_with_a_fixed_separator() {
        assert_eq!(name_hash("mcp__docs__lookup"), 0x2553_b812_2a79_9047);
        let long = "m".repeat(MAX_LABEL_CHARS + 1);
        let marker = local_name(&long);
        assert_eq!(marker, format!("\0{:016x}", name_hash(&long)));
        assert!(!is_named(&marker));
        let mut roster = McpRoster::default();
        roster.note_claude_tool(&format!("mcp__{long}__lookup"), true);
        let bytes = Enc::count_write(usize::MAX, |e| roster.put(e)).unwrap();
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        assert!(has(marker.as_bytes()) && !has(long.as_bytes()));
        let wire = serde_json::to_string(&roster.rows.into_wire()).unwrap();
        assert!(!wire.contains(&long) && !wire.contains(&marker[1..]));
        assert!(wire.contains("\"unnamed\""));
    }
}
