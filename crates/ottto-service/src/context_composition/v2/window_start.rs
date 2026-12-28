//! Ordered evidence and prefix charges for one measured window start.

use crate::composition_kinds::{names, split_tokens, Part};
use crate::upload_policy::owner_names::in_path;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub(super) mod claude;
pub(super) mod codex;
mod memory;
pub(crate) use memory::StartMemory;
mod saved;
mod unit;
pub(super) use saved::Saved;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Group {
    FixedFront,
    YourSetup,
    Summary,
    ConversationKept,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    System,
    Other,
    Summary,
    KeptImages,
    KeptToolResults,
    KeptMessages,
    KeptSkill,
    KeptFiles,
    Instructions,
    InstructionsUser,
    Hooks,
    Memory,
    PluginNotice,
    Skill,
    Agent,
    ServerListed,
    ToolListed,
    ServerInstructions,
    ToolFull,
}

mod item {
    use super::super::aggregate::Id;
    use super::{Deserialize, Part, Serialize};

    pub(super) fn serialize<S: serde::Serializer>(part: &Part, s: S) -> Result<S::Ok, S::Error> {
        Id(*part).serialize(s)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Part, D::Error> {
        Ok(Id::<Part>::deserialize(d)?.0)
    }
}

/// Ordinary items share the first measurement and its cache boundaries, but
/// have no start group and never contribute to the start part rows.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Key {
    Start(Group, Kind, Option<Box<str>>),
    Item(#[serde(with = "item")] Part),
}

/// A name as the rows of its calls carry it, only with readable labels.
fn checked_name(raw: &str, labels: bool) -> Option<Box<str>> {
    labels.then(|| names::tool_name(raw)).flatten()
}

/// The name of a server or an agent. It owns tools and is not one, so the
/// receiver takes one label for it, or the two labels its first double
/// underscore or its slash separates. Any other name goes unsent: a name the
/// receiver refuses costs the whole unit.
fn owner_name(raw: &str, labels: bool) -> Option<Box<str>> {
    checked_name(raw, labels).filter(|name| name.matches('/').count() <= 1)
}

/// One word a list can hold as a name, not a phrase.
fn identifier(word: &str) -> bool {
    !word.is_empty()
        && (word.chars()).all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
}

/// Which names a unit's parts may carry.
#[derive(Clone, Copy, Default)]
pub(super) struct NameRules {
    /// Readable labels: every name needs them.
    pub(super) labels: bool,
    /// The folder names setting, sent as on: also needed for the path of an
    /// instruction file.
    pub(super) paths: bool,
}

impl NameRules {
    fn allow(self, kind: Kind) -> bool {
        self.labels && (self.paths || kind != Kind::Instructions)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Parts(Vec<(Key, u64)>);

impl Parts {
    pub(super) fn push(&mut self, key: Key, weight: u64) {
        self.0.push((key, weight));
    }

    fn heap_bytes(&self) -> usize {
        self.0.capacity() * size_of::<(Key, u64)>()
            + self
                .0
                .iter()
                .map(|(key, _)| match key {
                    Key::Start(_, _, Some(name)) => name.len(),
                    _ => 0,
                })
                .sum::<usize>()
    }

    fn hide_names(&mut self, names: NameRules) {
        for (key, _) in &mut self.0 {
            if let Key::Start(_, kind, name) = key
                && (!names.allow(*kind)
                    || name.as_deref().is_some_and(|name| {
                        names::tool_holds_key(name)
                            // The one kind that is a path.
                            || (*kind == Kind::Instructions && in_path(name))
                    }))
            {
                *name = None;
            }
        }
    }

    /// Failure leaves the whole measurement on the undivided opening.
    pub(super) fn fit(mut self, measured: u64, complete: bool) -> Option<Places> {
        if !complete || self.0.is_empty() || self.0.iter().any(|(_, w)| *w == 0) {
            return None;
        }
        let weights: Vec<_> = self.0.iter().map(|(_, w)| *w).collect();
        let sum: u128 = weights.iter().copied().map(u128::from).sum();
        let target = u128::from(measured);
        if sum.abs_diff(target) >= target.div_ceil(10) {
            return None;
        }
        let mut end = 0;
        for ((_, position), size) in self.0.iter_mut().zip(split_tokens(measured, &weights)) {
            end += size;
            *position = end;
        }
        // Neighbours with one key are cut and charged as one.
        self.0.dedup_by(|next, kept| {
            let same = next.0 == kept.0;
            if same {
                kept.1 = next.1;
            }
            same
        });
        self.0.shrink_to_fit();
        Some(Places(self))
    }
}

/// Exclusive ends, still in prompt order. Repeats can straddle a cache cut.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Places(Parts);

pub(super) struct Tally {
    pub(super) length: u64,
    pub(super) read_end: u64,
    pub(super) write_1h_end: u64,
    pub(super) write_5m_end: u64,
    pub(super) requests: u64,
}

pub(super) struct Row {
    pub(super) key: Key,
    pub(super) starts: u64,
    pub(super) size_tokens: Option<u64>,
    length: u64,
    /// Cache read, one-hour write, five-minute write, input, output.
    pub(super) tokens: [u64; 5],
}

impl Places {
    fn length(&self) -> Option<u64> {
        let Parts(places) = &self.0;
        Some(places.last()?.1)
    }

    #[cfg(test)]
    fn lengthen_name(&mut self, bytes: usize) {
        let mut names = (self.0 .0.iter_mut()).filter_map(|(key, _)| match key {
            Key::Start(_, _, Some(name)) => Some(name),
            _ => None,
        });
        *names.next().unwrap() = "n".repeat(bytes).into();
    }

    pub(super) fn hide_names(&mut self, names: NameRules) {
        self.0.hide_names(names);
    }

    /// One day and model. Only the slice containing the first request owns
    /// the size and start count. A shortened prefix never moves a later part.
    pub(super) fn rows(&self, tally: &[Tally], started: bool) -> Option<Vec<Row>> {
        let Parts(places) = &self.0;
        let length = self.length()?;
        for t in tally {
            if !(t.read_end <= t.write_1h_end
                && t.write_1h_end <= t.write_5m_end
                && t.write_5m_end <= t.length
                && t.length <= length)
            {
                return None;
            }
        }
        let mut rows = Vec::new();
        let mut indices = HashMap::new();
        let mut start = 0;
        for (key, end) in places {
            if *end < start {
                return None;
            }
            let index = *indices.entry(key).or_insert_with(|| {
                rows.push(Row {
                    key: key.clone(),
                    starts: u64::from(started && matches!(key, Key::Start(..))),
                    size_tokens: None,
                    length: 0,
                    tokens: [0; 5],
                });
                rows.len() - 1
            });
            let row = &mut rows[index];
            row.length += end - start;
            row.size_tokens = started.then_some(row.length);
            for t in tally {
                let mut left = start;
                for (total, cut) in row.tokens.iter_mut().zip([
                    t.read_end,
                    t.write_1h_end,
                    t.write_5m_end,
                    t.length,
                ]) {
                    let right = cut.clamp(start, *end);
                    *total = total.checked_add((right - left).checked_mul(t.requests)?)?;
                    left = right;
                }
            }
            start = *end;
        }
        Some(rows)
    }
}

#[cfg(test)]
mod tests;
