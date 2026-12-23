//! Claude Code's connection notices share rows with tools and instructions.

use super::super::ClaudeRequestKey;
use super::{add_to, catalog_active, local_name, sum, units, McpRoster, MAX_ROWS};
use crate::durable_tail_codec::{Corrupt, Dec, Durable, Enc, GrownArray, Refuse, Shape};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Pending,
    NeedsAuth,
    Failed,
}

// Claude Code 2.1.347, non-interactive. Each header is followed by one
// name per line, then a blank line and the guidance. Interactive text varies.
const TEMPLATES: [(State, &str, &str); 2] = [
    (State::Pending,
     "The following MCP servers are still connecting — their tools (typically named mcp__<server>__*) are not yet available but will appear shortly:",
     "If the user's request might be served by one of these servers (even if they didn't name it explicitly), do not report the capability as unavailable while they are still connecting."),
    (State::NeedsAuth,
     "The following MCP servers require authentication before their tools can be used:",
     "This session is non-interactive, so Claude cannot run the OAuth flow here. If the user's request depends on one of these servers (even if they didn't name it explicitly), or they ask about it, tell them that it needs to be authorized — for claude.ai connectors, via their claude.ai connector settings; for other servers, in a terminal, via `claude mcp` or /mcp in an interactive Claude Code session — and that the capability is unavailable until they do. Otherwise carry on with the request and do not mention these servers. Do not ask the user for authorization codes, tokens, or callback URLs."),
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub(super) struct Notice {
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<State>,
    /// One per listing delta, including all deltas after response one.
    #[serde(skip_serializing_if = "Option::is_none")]
    notice_count: Option<u64>,
    /// Opening only, in UTF-16 units. Later repeats do not inflate the start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) notice_chars: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notice_chars_estimated: Option<bool>,
}

impl Notice {
    pub(super) fn present(self) -> bool {
        self.state.is_some() || self.notice_count.is_some()
    }

    pub(super) fn loaded(&mut self) {
        self.state = None;
    }

    pub(super) fn grouped(self, other: Self) -> Self {
        Self {
            state: None,
            notice_count: sum(self.notice_count, other.notice_count),
            notice_chars: sum(self.notice_chars, other.notice_chars),
            notice_chars_estimated: self.notice_chars_estimated.or(other.notice_chars_estimated),
        }
    }
}

fn share(total: u64, count: u64, position: usize) -> u64 {
    total / count + u64::from((position as u64) < total % count)
}

impl McpRoster {
    pub(super) fn has_notices(&self) -> bool {
        self.rows
            .rows
            .iter()
            .any(|row| row.metrics.notice.present())
    }

    pub(super) fn observe_notices(&mut self, attachment: &Value, opening: bool) {
        // Catalog replay must see exactly the original tool-only roster.
        if catalog_active() {
            return;
        }
        if opening {
            self.notice_blobs = [None; 2];
            for row in &mut self.rows.rows {
                if row.metrics.notice.state == Some(State::Pending)
                    || (row.metrics.notice.state == Some(State::NeedsAuth)
                        && attachment
                            .get("needsAuthMcpServers")
                            .is_some_and(Value::is_array))
                {
                    row.metrics.notice.loaded();
                }
            }
        }
        let mut counted = [false; MAX_ROWS];
        for (key, state) in [
            ("pendingMcpServers", State::Pending),
            ("needsAuthMcpServers", State::NeedsAuth),
            ("failedMcpServers", State::Failed),
        ] {
            let Some(list) = attachment.get(key).and_then(Value::as_array) else {
                continue;
            };
            if !opening && state == State::Failed {
                continue;
            }
            let names = list
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty());
            let count = names.clone().count() as u64;
            let total = if opening && state != State::Failed {
                let (_, header, guidance) = TEMPLATES[usize::from(state == State::NeedsAuth)];
                // Header newline, inter-name newlines, blank line.
                names.clone().map(units).fold(
                    units(header) + units(guidance) + count + 2,
                    u64::saturating_add,
                )
            } else {
                0
            };
            for (position, name) in names.enumerate() {
                let label = local_name(name);
                let Some(index) = self.row(&label, true) else {
                    continue;
                };
                let row = &mut self.rows.rows[index];
                if row.name != label {
                    row.name = label.into_owned();
                }
                let notice = &mut row.metrics.notice;
                if opening {
                    notice.state = Some(state);
                }
                if state != State::Failed && !counted[index] {
                    counted[index] = true;
                    add_to(&mut notice.notice_count, 1);
                    if opening {
                        add_to(&mut notice.notice_chars, share(total, count, position));
                        notice.notice_chars_estimated = Some(true);
                    }
                }
            }
        }
    }

    /// Replace a single listing's estimate only for an unambiguous, complete
    /// rendered block. No name is ever taken from the blob to create a row.
    pub(in crate::snapshots::session_start) fn measure_notice(
        &mut self,
        key: ClaudeRequestKey,
        text: &str,
    ) {
        if self.rows.rows.is_empty() || !text.contains("The following MCP servers") {
            return;
        }
        for (slot, (state, header, _)) in TEMPLATES.into_iter().enumerate() {
            let Some((_, rest)) = text.split_once(header) else {
                continue;
            };
            let Some((names, guidance)) =
                rest.strip_prefix('\n').and_then(|s| s.split_once("\n\n"))
            else {
                continue;
            };
            let paragraph = guidance.split(['\n', '<']).next().unwrap_or_default();
            if !paragraph.ends_with('.') {
                continue;
            }
            let expected = self
                .rows
                .rows
                .iter()
                .filter(|row| row.metrics.notice.state == Some(state))
                .map(|row| row.name.as_str());
            if !names.is_empty() && names.lines().eq(expected) {
                self.notice_blobs[slot] =
                    Some((key, units(header) + units(names) + units(paragraph) + 3));
            }
        }
    }

    /// A rendered candidate may belong to an abandoned request. Only a
    /// matching entry in the proven request tail can replace the estimate.
    pub(in crate::snapshots::session_start) fn select_notices(&mut self, tail: &[Value]) {
        for ((state, _, _), candidate) in TEMPLATES.into_iter().zip(self.notice_blobs) {
            let Some((key, total)) = candidate else {
                continue;
            };
            if !tail
                .iter()
                .filter_map(Value::as_str)
                .any(|hash| ClaudeRequestKey::blob(hash) == key)
            {
                continue;
            }
            let count = self
                .rows
                .rows
                .iter()
                .filter(|row| row.metrics.notice.state == Some(state))
                .count() as u64;
            let matching = self
                .rows
                .rows
                .iter_mut()
                .map(|row| &mut row.metrics.notice)
                .filter(|notice| notice.state == Some(state));
            for (position, notice) in matching.enumerate() {
                if notice.notice_count == Some(1) {
                    notice.notice_chars = Some(share(total, count, position));
                    notice.notice_chars_estimated = None;
                }
            }
        }
    }

    pub(super) fn put_notices(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        for row in &self.rows.rows {
            row.metrics.notice.put(e)?;
        }
        self.notice_blobs.put_grown(e)
    }

    pub(super) fn take_notices(d: &mut Dec<'_>) -> Result<Self, Corrupt> {
        let mut roster = Self::take(d)?;
        for row in &mut roster.rows.rows {
            row.metrics.notice = Notice::take(d)?;
        }
        roster.notice_blobs = GrownArray::take_grown(d, || None)?;
        if !roster.has_notices() {
            return Err(Corrupt);
        }
        roster.stored = roster.digest();
        Ok(roster)
    }
}

// v5 appends one tag per v1 row. Only populated rows carry counts.
impl Durable for Notice {
    fn put(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        let tag = match self.state {
            None => 0,
            Some(State::Pending) => 1,
            Some(State::NeedsAuth) => 2,
            Some(State::Failed) => 3,
        };
        e.varint(
            tag | (u64::from(self.notice_count.is_some()) << 2)
                | (u64::from(self.notice_chars.is_some()) << 3)
                | (u64::from(self.notice_chars_estimated.is_some()) << 4),
        )?;
        if let Some(n) = self.notice_count {
            e.varint(n)?;
        }
        if let Some(n) = self.notice_chars {
            e.varint(n)?;
        }
        Ok(())
    }

    fn take(d: &mut Dec<'_>) -> Result<Self, Corrupt> {
        let tag = d.varint()?;
        let state = match tag & 3 {
            0 => None,
            1 => Some(State::Pending),
            2 => Some(State::NeedsAuth),
            _ => Some(State::Failed),
        };
        let notice_count = (tag & 4 != 0).then(|| d.varint()).transpose()?;
        let notice_chars = (tag & 8 != 0).then(|| d.varint()).transpose()?;
        let notice_chars_estimated = (tag & 16 != 0).then_some(true);
        if tag > 31
            || notice_count == Some(0)
            || (notice_count.is_none() && notice_chars.is_some())
            || (notice_chars.is_none()
                && (notice_chars_estimated.is_some()
                    || matches!(state, Some(State::Pending | State::NeedsAuth))))
        {
            return Err(Corrupt);
        }
        Ok(Self {
            state,
            notice_count,
            notice_chars,
            notice_chars_estimated,
        })
    }

    fn shape(s: &mut Shape) {
        s.push("mcp-notice-v5:tag;count?;opening-units?");
    }
}
