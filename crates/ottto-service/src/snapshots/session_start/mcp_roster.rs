//! Per-server evidence from the owned transcript. Only the upload policy turns
//! these local rows into readable labels or groups.

use super::{str_at, units};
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

#[derive(Clone, PartialEq, Eq)]
struct LocalRow {
    name: String,
    metrics: Metrics,
    // Separate until an actual tool namespace proves the preferred spelling.
    instruction_only: bool,
}

impl std::fmt::Debug for LocalRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRow")
            .field("name_bytes", &self.name.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalRosterRows {
    rows: Vec<LocalRow>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct McpRoster {
    rows: LocalRosterRows,
    hashes: NameHashes,
    staged: Option<StagedShape>,
    names_saturated: bool,
    world_tools: bool,
    // Reset by fact decode. Only changes made on this pass can be suppressed.
    changed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct StagedShape {
    rows: Vec<StagedRow>,
    names: Vec<StagedName>,
    rows_saturated: bool,
    names_saturated: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct StagedRow {
    name: String,
    count: u64,
    chars: u64,
}

impl std::fmt::Debug for StagedRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedRow")
            .field("name_bytes", &self.name.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct StagedName {
    hash: u64,
    row: usize,
    chars: u64,
}

impl std::fmt::Debug for StagedName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StagedName(..)")
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct NameHashes {
    hashes: Vec<u64>,
}

impl std::fmt::Debug for NameHashes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NameHashes")
            .field(&self.hashes.len())
            .finish()
    }
}

crate::heap_layout_bound::fields!(McpServerRow; server, group, servers, metrics);
crate::heap_layout_bound::fields!(McpRoster; rows, hashes, staged, names_saturated, world_tools, changed);
crate::heap_layout_bound::fields!(StagedShape; rows, names, rows_saturated, names_saturated);
crate::heap_layout_bound::fields!(StagedRow; name, count, chars);
crate::heap_layout_bound::fields!(LocalRow; name, metrics, instruction_only);
crate::heap_layout_bound::fields!(LocalRosterRows; rows);
crate::heap_layout_bound::fields!(NameHashes; hashes);
crate::heap_layout_bound::no_heap!(true; Metrics { full_count, full_chars, deferred_count, deferred_chars, late_count, instructions_chars });
crate::heap_layout_bound::no_heap!(true; StagedName { hash, row, chars });

fn name_hash(name: &str) -> u64 {
    let raw = Sha256::new()
        .chain_update(b"mcp-roster-name\0")
        .chain_update(name)
        .finalize();
    u64::from_le_bytes(raw[..8].try_into().expect("eight-byte prefix"))
}

fn local_name(name: &str) -> Cow<'_, str> {
    if name.chars().take(MAX_LABEL_CHARS + 1).count() <= MAX_LABEL_CHARS {
        return Cow::Borrowed(name);
    }
    // Keep distinct oversized labels in a bounded local identity. The marker
    // cannot pass the upload label filter.
    Cow::Owned(format!("\0{:016x}", name_hash(name)))
}

fn normalized(name: &str) -> String {
    let mut key = String::new();
    let mut separator = false;
    for ch in name.chars() {
        // Case-fold expansions with ASCII output matter to the server's
        // ASCII comparison. Other non-ASCII code points become separators.
        let folded: &[char] = match ch {
            'ß' | 'ẞ' => &['s', 's'],
            'ﬀ' => &['f', 'f'],
            'ﬁ' => &['f', 'i'],
            'ﬂ' => &['f', 'l'],
            'ﬃ' => &['f', 'f', 'i'],
            'ﬄ' => &['f', 'f', 'l'],
            'ﬅ' | 'ﬆ' => &['s', 't'],
            'ſ' => &['s'],
            'K' => &['k'],
            'İ' => &['i', '\u{307}'],
            'ŉ' => &['\u{2bc}', 'n'],
            'ǰ' => &['j', '\u{30c}'],
            'ẖ' => &['h', '\u{331}'],
            'ẗ' => &['t', '\u{308}'],
            'ẘ' => &['w', '\u{30a}'],
            'ẙ' => &['y', '\u{30a}'],
            'ẚ' => &['a', '\u{2be}'],
            _ => std::slice::from_ref(&ch),
        };
        for ch in folded {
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
    }
    key
}

fn row_position(rows: &[LocalRow], name: &str, instruction: bool) -> Option<usize> {
    rows.iter().position(|row| row.name == name).or_else(|| {
        if name.starts_with('\0') || !instruction && !rows.iter().any(|row| row.instruction_only) {
            return None;
        }
        let key = normalized(name);
        if key.is_empty() {
            return None;
        }
        rows.iter().position(|row| {
            (instruction || row.instruction_only)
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
            self.changed = true;
            crate::local_resource_diagnostics::pass_outcomes(|counts| {
                counts.mcp_roster_saturated += 1
            });
        }
    }

    fn distinct_rows(rows: &[LocalRow], staged: &StagedShape) -> usize {
        rows.len()
            + staged
                .rows
                .iter()
                .filter(|row| row_position(rows, &row.name, false).is_none())
                .count()
    }

    fn row(&mut self, name: &str, instruction: bool) -> Option<&mut LocalRow> {
        let index = if let Some(index) = row_position(&self.rows.rows, name, instruction) {
            let rows = &mut self.rows.rows;
            if !instruction && rows[index].instruction_only {
                rows[index].name = name.to_owned();
                rows[index].instruction_only = false;
                self.changed = true;
            }
            index
        } else if self.rows.rows.len() == MAX_ROWS
            || self.staged.as_ref().is_some_and(|staged| {
                self.rows.rows.len() + staged.rows.len() >= MAX_ROWS
                    && !staged.rows.iter().any(|row| row.name == name)
                    && (staged.rows_saturated
                        || Self::distinct_rows(&self.rows.rows, staged) >= MAX_ROWS)
            })
        {
            self.saturate();
            return None;
        } else {
            self.changed = true;
            let rows = &mut self.rows.rows;
            rows.push(LocalRow {
                name: name.to_owned(),
                metrics: Metrics::default(),
                instruction_only: instruction,
            });
            rows.len() - 1
        };
        Some(&mut self.rows.rows[index])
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
                    if let Some(row) = self.row(&local_name(name), true)
                        && row.metrics.instructions_chars.is_none()
                    {
                        row.metrics.instructions_chars = Some(units(block));
                        self.changed = true;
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
        let Err(position) = self.hashes.hashes.binary_search(&hash) else {
            return;
        };
        // Once membership overflows, further counts would be undercounts.
        let staged_names = self.staged.as_ref().map_or(0, |staged| staged.names.len());
        if self.hashes.hashes.len() + staged_names >= MAX_HASHES {
            self.saturate();
            return;
        }
        let Some(row) = self.row(&local_name(server), false) else {
            return;
        };
        if opening {
            add_to(&mut row.metrics.deferred_count, 1);
            add_to(&mut row.metrics.deferred_chars, units(name));
        } else {
            add_to(&mut row.metrics.late_count, 1);
        }
        self.hashes.hashes.insert(position, hash);
        self.changed = true;
    }

    pub(super) fn begin_shape(&mut self) {
        self.staged = Some(StagedShape::default());
    }

    pub(super) fn stage_full(&mut self, name: &str, server: &str, chars: u64) {
        let Some(staged) = &mut self.staged else {
            return;
        };
        let name_key = local_name(server);
        let row = if let Some(index) = staged
            .rows
            .iter()
            .position(|row| row.name == name_key.as_ref())
        {
            index
        } else if staged.rows.len() == MAX_ROWS
            || self.rows.rows.len() + staged.rows.len() >= MAX_ROWS
                && row_position(&self.rows.rows, &name_key, false).is_none()
                && (staged.rows_saturated
                    || Self::distinct_rows(&self.rows.rows, staged) >= MAX_ROWS)
        {
            staged.rows_saturated = true;
            return;
        } else {
            staged.rows.push(StagedRow {
                name: name_key.into_owned(),
                count: 0,
                chars: 0,
            });
            staged.rows.len() - 1
        };
        staged.rows[row].count += 1;
        staged.rows[row].chars += chars;
        let hash = name_hash(name);
        if let Err(index) = staged.names.binary_search_by_key(&hash, |entry| entry.hash) {
            if self.hashes.hashes.len() + staged.names.len() >= MAX_HASHES {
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
    }

    pub(super) fn finish_shape(&mut self, measured: bool) {
        let Some(staged) = self.staged.take().filter(|_| measured) else {
            return;
        };
        if staged.rows_saturated {
            crate::local_resource_diagnostics::pass_outcomes(|counts| {
                counts.mcp_request_one_servers_over_limit += 1
            });
        }
        if staged.rows_saturated || staged.names_saturated {
            self.saturate();
        }
        let mut admitted = vec![None; staged.rows.len()];
        for (i, full) in staged.rows.into_iter().enumerate() {
            if let Some(row) = self.row(&full.name, false) {
                row.metrics.full_count = Some(full.count);
                row.metrics.full_chars = Some(full.chars);
                admitted[i] = row_position(&self.rows.rows, &full.name, false);
                self.changed = true;
            }
        }
        for entry in staged.names {
            match self.hashes.hashes.binary_search(&entry.hash) {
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
                Err(i) if self.hashes.hashes.len() < MAX_HASHES => {
                    self.hashes.hashes.insert(i, entry.hash)
                }
                Err(_) => self.saturate(),
            }
        }
    }

    pub(super) fn observe_codex(&mut self, value: &Value, opening: bool) {
        let Some(payload) = value.get("payload") else {
            return;
        };
        match str_at(value, "type") {
            Some("world_state") => self.codex_world(payload, opening),
            Some("response_item")
                if str_at(payload, "type") == Some("message")
                    && matches!(str_at(payload, "role"), Some("developer" | "user")) =>
            {
                if let Some(blocks) = crate::codex_prelude_footprint::labeled_message(payload) {
                    for (block, kind) in blocks.0.iter().zip(blocks.1) {
                        if kind.as_str() == Some("tools.deferred_namespaces")
                            && let Some(text) = str_at(block, "text")
                        {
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
            let before = self.rows.rows.len();
            self.rows.rows.retain(|row| {
                opening
                    && map.is_some_and(|map| {
                        map.iter().any(|(name, description)| {
                            description.is_string() && row.name == local_name(name).as_ref()
                        })
                    })
            });
            self.changed |= before != self.rows.rows.len();
        }
        self.world_tools = true;
        let Some(map) = map else {
            return;
        };
        for (name, description) in map {
            if !name.starts_with("mcp__") {
                continue;
            }
            if description.is_null() && opening {
                let name = local_name(name);
                let before = self.rows.rows.len();
                self.rows.rows.retain(|row| row.name != name.as_ref());
                self.changed |= before != self.rows.rows.len();
            } else if description.is_string() {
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
        if let Some(row) = self.row(&name, false) {
            if opening {
                let chars = chars.or(row.metrics.deferred_chars).or(Some(0));
                if row.metrics.deferred_chars.is_none() || world_tools {
                    let changed = row.metrics.deferred_chars != chars;
                    row.metrics.deferred_chars = chars;
                    self.changed |= changed;
                }
            } else if !existing {
                row.metrics.late_count = Some(1);
                self.changed = true;
            }
        }
    }

    pub(super) fn into_rows(
        mut self,
        full_measured: bool,
        instructions_total: Option<u64>,
    ) -> (LocalRosterRows, bool) {
        // The attachments can precede an abandoned opening. When the
        // request's measured section is smaller, the per-server attribution
        // is unproven. A missing request alone does not disprove the deltas.
        let instructions_conflict = instructions_total.is_some_and(|total| {
            self.rows
                .rows
                .iter()
                .filter_map(|row| row.metrics.instructions_chars)
                .fold(0, u64::saturating_add)
                > total
        });
        for row in &mut self.rows.rows {
            let metrics = &mut row.metrics;
            if full_measured {
                metrics.full_count.get_or_insert(0);
                metrics.full_chars.get_or_insert(0);
                metrics.instructions_chars.get_or_insert(0);
            }
            if instructions_conflict {
                metrics.instructions_chars = None;
            }
            if self.names_saturated {
                metrics.deferred_count = None;
                metrics.late_count = None;
            }
        }
        let changed = self.changed && !self.rows.rows.is_empty();
        (self.rows, changed)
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
    fn verify(d: &mut Dec<'_>) -> Result<(), Corrupt> {
        Self::take(d).map(drop)
    }
    fn shape(s: &mut Shape) {
        s.push("mcp-metrics:6varint");
    }
}

crate::durable_tail_codec::durable_struct!(LocalRow {
    L name: String,
    N metrics: Metrics,
    N instruction_only: bool,
});
crate::durable_tail_codec::durable_struct!(StagedRow {
    L name: String,
    N count: u64,
    N chars: u64,
});
crate::durable_tail_codec::durable_struct!(StagedShape {
    N rows: Vec<StagedRow>,
    N names: Vec<StagedName>,
    N rows_saturated: bool,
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
    fn verify(d: &mut Dec<'_>) -> Result<(), Corrupt> {
        Self::take(d).map(drop)
    }
    fn shape(s: &mut Shape) {
        s.push("mcp-staged-name:8bytes;varint;varint");
    }
}

impl Durable for McpRoster {
    fn put(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        self.rows.rows.put(e)?;
        self.hashes.hashes.len().put(e)?;
        for hash in &self.hashes.hashes {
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
                || Self::distinct_rows(&rows, staged) > MAX_ROWS
                || staged.names.len() + count > MAX_HASHES
                || staged
                    .names
                    .iter()
                    .any(|entry| entry.row >= staged.rows.len())
        }) {
            return Err(Corrupt);
        }
        Ok(Self {
            rows: LocalRosterRows { rows },
            hashes: NameHashes { hashes },
            staged,
            names_saturated: bool::take(d)?,
            world_tools: bool::take(d)?,
            changed: false,
        })
    }

    fn verify(d: &mut Dec<'_>) -> Result<(), Corrupt> {
        Self::take(d).map(drop)
    }
    fn shape(s: &mut Shape) {
        s.push("mcp-roster-v1");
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
                instruction_only: false,
            });
        }
        let long = "m".repeat(200);
        rows.push(LocalRow {
            name: local_name(&long).into_owned(),
            metrics: Metrics {
                full_count: Some(1),
                ..Metrics::default()
            },
            instruction_only: false,
        });
        unnamed += 1;
        let rows = LocalRosterRows { rows }.into_wire();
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
}
