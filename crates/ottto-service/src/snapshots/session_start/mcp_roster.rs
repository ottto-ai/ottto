//! Per-server evidence from the owned transcript. Only the upload policy turns
//! these local rows into readable labels or groups.

use super::{mcp_roster, str_at, units, SessionStartState, SnapshotSessionStart};
use crate::composition_kinds::split_mcp_name;
use crate::durable_tail_codec::{Corrupt, Dec, Durable, Enc, Refuse, Shape};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cmp::Reverse;

const MAX_ROWS: usize = 256;
const MAX_HASHES: usize = 4096;
const MAX_LABEL_CHARS: usize = 128;
const MAX_NAMED_ROWS: usize = 128;
pub(crate) const METHOD: &str = "mcp_servers_v1";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct McpServerRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) group: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) servers: Option<u64>,
    #[serde(flatten)]
    pub(crate) metrics: Metrics,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Metrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    full_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    full_chars: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_chars: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    late_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions_chars: Option<u64>,
}

impl Metrics {
    fn fields(&self) -> [Option<u64>; 6] {
        let Self {
            full_count,
            full_chars,
            deferred_count,
            deferred_chars,
            late_count,
            instructions_chars,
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
            deferred_count,
            deferred_chars,
            late_count,
            instructions_chars,
        }
    }

    fn score(&self) -> (u64, u64) {
        (
            self.full_chars
                .unwrap_or(0)
                .saturating_add(self.deferred_chars.unwrap_or(0))
                .saturating_add(self.instructions_chars.unwrap_or(0)),
            self.late_count.unwrap_or(0),
        )
    }

    fn add(&mut self, other: &Self) {
        let left = self.fields();
        let right = other.fields();
        *self = Self::from_fields(std::array::from_fn(|i| match (left[i], right[i]) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            (a, b) => a.or(b),
        }));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalRow {
    name: String,
    metrics: Metrics,
}

impl LocalRow {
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalRosterRows {
    rows: Vec<LocalRow>,
    /// Set only by `into_rows`: the roster read the opening's whole tool list
    /// and never saturated, so no rows means no MCP server at start.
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
}

impl PartialEq for McpRoster {
    fn eq(&self, other: &Self) -> bool {
        (&self.rows, &self.hashes, &self.staged) == (&other.rows, &other.hashes, &other.staged)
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

crate::heap_layout_bound::fields!(McpServerRow; server, group, servers, metrics);
crate::heap_layout_bound::fields!(McpRoster; rows, hashes, staged, names_saturated, world_tools, stored);
crate::heap_layout_bound::fields!(StagedShape; rows, names, servers_over, names_saturated);
crate::heap_layout_bound::fields!(StagedRow; name, count, chars);
crate::heap_layout_bound::fields!(LocalRow; name, metrics);
crate::heap_layout_bound::fields!(LocalRosterRows; rows, complete);
crate::heap_layout_bound::no_heap!(true; Metrics { full_count, full_chars, deferred_count, deferred_chars, late_count, instructions_chars });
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
        if name.starts_with('\0') || !instruction && !rows.iter().any(LocalRow::instruction_only) {
            return None;
        }
        let key = normalized(name);
        if key.is_empty() {
            return None;
        }
        rows.iter().position(|row| {
            (instruction || row.instruction_only())
                && !row.name.starts_with('\0')
                && normalized(&row.name) == key
        })
    })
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
        let bytes = Enc::count_write(usize::MAX, |e| self.put(e)).ok()?;
        Some(hash64(b"mcp-roster-fact\0", &bytes))
    }

    /// The row's index. A tool spelling replaces an instruction display name.
    fn row(&mut self, name: &str, instruction: bool) -> Option<usize> {
        if let Some(index) = row_position(&self.rows.rows, name, instruction) {
            let row = &mut self.rows.rows[index];
            if !instruction && row.instruction_only() {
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
        let Some(names) = attachment.get("addedNames").and_then(Value::as_array) else {
            return;
        };
        match str_at(attachment, "type") {
            Some("deferred_tools_delta") => {
                for name in names.iter().filter_map(Value::as_str) {
                    self.note_claude_tool(name, opening);
                }
            }
            Some("mcp_instructions_delta") if opening => {
                let Some(blocks) = attachment.get("addedBlocks").and_then(Value::as_array) else {
                    return;
                };
                for (name, block) in names
                    .iter()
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
        let Some(staged) = self.staged.take().filter(|_| measured) else {
            return;
        };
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
                    }
                }
                Err(i) if self.hashes.len() < MAX_HASHES => self.hashes.insert(i, entry.hash),
                Err(_) => self.saturate(),
            }
        }
    }

    pub(super) fn observe_codex(&mut self, value: &Value, opening: bool) {
        use crate::codex_prelude_footprint::{
            classify_response_item, labeled_message, labeled_text, BlockKind, ResponseItem,
        };

        let Some(payload) = value.get("payload") else {
            return;
        };
        match str_at(value, "type") {
            Some("world_state") => self.codex_world(payload, opening),
            Some("response_item")
                if classify_response_item(payload) == ResponseItem::InputMessage =>
            {
                if let Some((blocks, kinds)) = labeled_message(payload) {
                    for (block, kind) in blocks.iter().zip(kinds) {
                        if let Some((BlockKind::DeferredTools, text)) = labeled_text(block, kind) {
                            self.codex_block(text, opening);
                        }
                    }
                }
            }
            _ => {}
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
            self.rows.rows.retain(|row| {
                opening
                    && map.is_some_and(|map| {
                        map.iter().any(|(name, description)| {
                            description.is_string() && row.name == local_name(name).as_ref()
                        })
                    })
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
                self.rows.rows.retain(|row| row.name != name.as_ref());
            }
        }
        for (name, description) in map {
            if name.starts_with("mcp__") && description.is_string() {
                self.codex_namespace(name, None, opening);
            }
        }
    }

    fn codex_block(&mut self, text: &str, opening: bool) {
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
                if !self.world_tools
                    || opening
                        && self
                            .rows
                            .rows
                            .iter()
                            .any(|row| row.name == local_name(name).as_ref())
                {
                    self.codex_namespace(name, Some(units(line)), opening);
                }
            }
        }
    }

    fn codex_namespace(&mut self, name: &str, chars: Option<u64>, opening: bool) {
        let name = local_name(name);
        let existing = self.rows.rows.iter().any(|row| row.name == name.as_ref());
        let world_tools = self.world_tools;
        let Some(index) = self.row(&name, false) else {
            return;
        };
        let metrics = &mut self.rows.rows[index].metrics;
        if opening {
            let chars = chars.or(metrics.deferred_chars).or(Some(0));
            if metrics.deferred_chars.is_none() || world_tools {
                metrics.deferred_chars = chars;
            }
        } else if !existing {
            metrics.late_count = Some(1);
        }
    }

    /// The local rows, and whether they differ from the stored fact this
    /// roster was decoded from. A roster read from byte zero has no stored
    /// fact to compare, so it reports no change. The rows are complete when
    /// the opening's whole tool list was read: request 1's measured shape
    /// (Claude), or a world-state tool section once the Codex opening
    /// closed (`codex_opening_closed`).
    pub(super) fn into_rows(
        self,
        full_measured: bool,
        instructions_total: Option<u64>,
        codex_opening_closed: bool,
    ) -> (LocalRosterRows, bool) {
        let changed = !self.rows.rows.is_empty()
            && self
                .stored
                .is_some_and(|stored| self.digest() != Some(stored));
        let Self {
            mut rows,
            names_saturated,
            world_tools,
            ..
        } = self;
        rows.complete =
            !names_saturated && (full_measured || (world_tools && codex_opening_closed));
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
            if full_measured {
                metrics.full_count.get_or_insert(0);
                metrics.full_chars.get_or_insert(0);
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
        };
        roster.stored = roster.digest();
        Ok(roster)
    }

    fn shape(s: &mut Shape) {
        s.push("mcp-roster-v1");
    }
}

impl SessionStartState {
    pub(in crate::snapshots) fn enable_mcp_roster(&mut self) {
        self.mcp_roster = Some(Box::default());
    }

    pub(in crate::snapshots) fn has_mcp_roster(&self) -> bool {
        self.mcp_roster.is_some()
    }

    pub(in crate::snapshots) fn put_mcp_roster(
        &self,
        e: &mut crate::durable_tail_codec::Enc<'_>,
    ) -> Result<(), crate::durable_tail_codec::Refuse> {
        use crate::durable_tail_codec::{Durable, Refuse};
        self.mcp_roster
            .as_deref()
            .ok_or(Refuse::NonEmpty("SessionStartState.mcp_roster"))?
            .put(e)
    }

    pub(in crate::snapshots) fn take_mcp_roster(
        &mut self,
        d: &mut crate::durable_tail_codec::Dec<'_>,
    ) -> Result<(), crate::durable_tail_codec::Corrupt> {
        use crate::durable_tail_codec::Durable;
        self.mcp_roster = Some(Box::new(McpRoster::take(d)?));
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
            self.start_mcp_servers_method = self
                .start_mcp_servers
                .is_some()
                .then_some(mcp_roster::METHOD);
            false
        } else {
            let local_present = !local.is_empty() || local.complete;
            let wire_present =
                self.start_mcp_servers_method.is_some() || self.start_mcp_servers.is_some();
            self.clear_mcp_servers() && (local_present || wire_present)
        }
    }

    /// Whether this block carries server rows (an empty recorded list has none).
    pub(crate) fn has_mcp_server_rows(&self) -> bool {
        self.start_mcp_servers
            .as_ref()
            .is_some_and(|rows| !rows.is_empty())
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
        let sealed = McpRoster {
            hashes: (0..MAX_HASHES as u64).collect(),
            staged: None,
            ..roster.clone()
        };
        // rows 146,946; hashes 2 + 4,096 x 8; staged 1; flags 2.
        assert_eq!(size(&sealed), (179_719, true));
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
