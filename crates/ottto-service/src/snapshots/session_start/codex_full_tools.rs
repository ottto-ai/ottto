//! Render request-one Codex tool namespaces for the input-token check.

use crate::durable_tail_codec::{Corrupt, Dec, Enc, Refuse};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::Value;
use std::fmt::Write as _;
use std::path::Path;

use super::{
    codex_output_truncated, json_units, str_at, tool_output_units, Part, SessionStartState,
};

mod schema;

const FIRST_MCP_NAMESPACE_TOKENS: u64 = 5;
const BUILTIN_NAMESPACE_TOKENS: u64 = 5;
pub(crate) const MESSAGE_TOKENS: u64 = 4;
// Two tokens for "# Tools" and 30 for the opening request framing.
pub(crate) const REQUEST_TOKENS: u64 = 32;
// A built-in Codex tool description meters a few tokens off its logged
// text, partly on the provider side. The band bounds the whole-request gap,
// not each server: an MCP-side error offset by an opposite built-in miss can
// leave one server more than 3 tokens off (MCP -7 with built-in +4 passes at
// -3). MCP counts matched the meter on every checked start but one, which
// the band still refuses; no wrong count was observed among accepted openings.
const METER_BAND_TOKENS: u64 = 3;

/// How the counted opening compares with the provider's first-turn input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reconcile {
    Exact,
    /// Within `METER_BAND_TOKENS` of the meter, but not equal.
    Banded,
    Missed,
}

#[derive(Clone, Copy)]
enum RenderPolicy {
    Builtin,
    Strict,
    SingleMcp,
}

impl RenderPolicy {
    fn allows_unproven(self) -> bool {
        matches!(self, Self::SingleMcp)
    }

    fn description(self, text: &str) -> Option<()> {
        match self {
            Self::Builtin => !text.contains('\r'),
            Self::Strict => !text.contains(['\r', '\n']),
            Self::SingleMcp => true,
        }
        .then_some(())
    }

    fn schema_description(self, text: &str) -> Option<()> {
        (self.allows_unproven() || !text.contains(['\r', '\n'])).then_some(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct OpeningTools {
    messages: u64,
    tokens: Option<u64>,
}
crate::heap_layout_bound::no_heap!(true; OpeningTools { messages, tokens });

impl OpeningTools {
    pub(super) fn note_message(&mut self) {
        self.messages = self.messages.saturating_add(1);
    }

    // The request has one complete additional_tools list. A later list
    // could describe a replacement or a delta; its accounting is unproven.
    pub(super) fn count(&mut self, raw: &str, len: usize, mcp_count: usize) -> Option<Vec<u64>> {
        if self.tokens.is_some() {
            return None;
        }
        let line: ToolLine<'_> = serde_json::from_str(raw).ok()?;
        if line.payload.tools.len() != len {
            return None;
        }
        let mut total = 0u64;
        let mut counts = Vec::with_capacity(len);
        let mut text = String::new();
        let mut seen_mcp = 0;
        for raw in line.payload.tools {
            text.clear();
            let namespace: Namespace<'_> = serde_json::from_str(raw.get()).ok()?;
            let is_mcp = namespace.name.starts_with("mcp__");
            namespace.render(&mut text, policy(is_mcp, mcp_count))?;
            let framing = namespace_fee(is_mcp, seen_mcp == 0);
            seen_mcp += usize::from(is_mcp);
            let count = super::start_token_meter::count_start(&text)?.checked_add(framing)?;
            total = total.checked_add(count)?;
            counts.push(count);
        }
        if seen_mcp != mcp_count {
            return None;
        }
        self.tokens = Some(total);
        Some(counts)
    }

    pub(super) fn counted(&self) -> bool {
        self.tokens.is_some()
    }

    pub(super) fn put_count(&self, e: &mut Enc<'_>) -> Result<(), Refuse> {
        e.varint(self.messages)?;
        // A counted list includes at least the first MCP namespace frame.
        e.varint(self.tokens.unwrap_or(0))
    }

    pub(super) fn take_count(d: &mut Dec<'_>) -> Result<Self, Corrupt> {
        let messages = d.varint()?;
        let tokens = d.varint()?;
        Ok(Self {
            messages,
            tokens: (tokens != 0).then_some(tokens),
        })
    }

    /// A logged base-instructions message was counted with the other
    /// messages; metadata supplies that message only on the fallback route.
    pub(super) fn reconciles(
        &self,
        parts: [u64; super::codex_tokens::TOKEN_PARTS],
        metadata_system: bool,
        first_turn: u64,
    ) -> Reconcile {
        let total = self.tokens.and_then(|tools| {
            let messages = self.messages.checked_add(u64::from(metadata_system))?;
            let framing = messages
                .checked_mul(MESSAGE_TOKENS)?
                .checked_add(REQUEST_TOKENS)?;
            parts
                .into_iter()
                .try_fold(tools.checked_add(framing)?, u64::checked_add)
        });
        match total.map(|total| total.abs_diff(first_turn)) {
            Some(0) => Reconcile::Exact,
            Some(gap) if gap <= METER_BAND_TOKENS => Reconcile::Banded,
            _ => Reconcile::Missed,
        }
    }
}

#[derive(Deserialize)]
struct ToolLine<'a> {
    #[serde(borrow)]
    payload: ToolList<'a>,
}

#[derive(Deserialize)]
struct ToolList<'a> {
    #[serde(borrow)]
    tools: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NamespaceKind {
    Namespace,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Namespace<'a> {
    #[serde(rename = "type")]
    _kind: NamespaceKind,
    name: String,
    description: Option<String>,
    #[serde(borrow)]
    tools: Vec<Tool<'a>>,
}

fn policy(is_mcp: bool, mcp_count: usize) -> RenderPolicy {
    match (is_mcp, mcp_count) {
        (false, _) => RenderPolicy::Builtin,
        (true, 1) => RenderPolicy::SingleMcp,
        (true, _) => RenderPolicy::Strict,
    }
}

pub(crate) fn namespace_fee(is_mcp: bool, first_mcp: bool) -> u64 {
    match (is_mcp, first_mcp) {
        (false, _) => BUILTIN_NAMESPACE_TOKENS,
        (true, true) => FIRST_MCP_NAMESPACE_TOKENS,
        (true, false) => 0,
    }
}

/// Byte ranges cover each complete declaration. Gaps are the namespace
/// header and footer. The original JSON preserves schema property order.
pub(crate) struct RenderedNamespace {
    pub(crate) name: String,
    pub(crate) text: String,
    pub(crate) members: Vec<(String, std::ops::Range<usize>)>,
}

pub(crate) fn render_namespace(raw: &str, mcp_count: usize) -> Option<RenderedNamespace> {
    let namespace: Namespace<'_> = serde_json::from_str(raw).ok()?;
    let policy = policy(namespace.name.starts_with("mcp__"), mcp_count);
    let mut text = String::new();
    let mut members = Vec::new();
    namespace.render_members(&mut text, policy, |name, span| {
        members.push((name.to_owned(), span))
    })?;
    Some(RenderedNamespace {
        name: namespace.name,
        text,
        members,
    })
}

impl Namespace<'_> {
    fn render(&self, out: &mut String, policy: RenderPolicy) -> Option<()> {
        self.render_members(out, policy, |_, _| {})
    }

    fn render_members(
        &self,
        out: &mut String,
        policy: RenderPolicy,
        mut member: impl FnMut(&str, std::ops::Range<usize>),
    ) -> Option<()> {
        writeln!(out, "## {}\n", self.name).ok()?;
        if let Some(description) = &self.description {
            policy.description(description)?;
            for line in description.lines() {
                if self.tools.is_empty() {
                    writeln!(out, "{line}").ok()?;
                } else {
                    writeln!(out, "// {line}").ok()?;
                }
            }
        }
        if self.tools.is_empty() {
            out.pop();
            return Some(());
        }
        writeln!(out, "namespace {} {{\n", self.name).ok()?;
        for tool in &self.tools {
            let start = out.len();
            tool.render(out, policy)?;
            member(&tool.name, start..out.len());
        }
        write!(out, "}} // namespace {}", self.name).ok()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ToolKind {
    Function,
    Custom,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool<'a> {
    #[serde(rename = "type")]
    kind: ToolKind,
    name: String,
    description: String,
    strict: Option<bool>,
    #[serde(borrow)]
    parameters: Option<&'a RawValue>,
    format: Option<FreeformFormat>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum FreeformFormat {
    Text,
    // Validation of the call input lives in this transport field. The
    // calibrated model-facing declaration is FREEFORM for both formats.
    Grammar {
        #[serde(rename = "syntax")]
        _syntax: String,
        #[serde(rename = "definition")]
        _definition: String,
    },
}

impl Tool<'_> {
    fn render(&self, out: &mut String, policy: RenderPolicy) -> Option<()> {
        let Self {
            kind,
            name,
            description,
            strict,
            parameters,
            format,
        } = self;
        policy.description(description)?;
        // The tool comment has one prefix. Continuation lines and blank
        // lines from Codex's logged description are copied verbatim.
        writeln!(out, "// {description}").ok()?;
        match (kind, strict, parameters, format) {
            (ToolKind::Function, _, Some(schema), None) => {
                write!(out, "type {name} = (_: ").ok()?;
                schema::render(out, schema, policy)?;
                writeln!(out, ") => any;\n").ok()
            }
            (ToolKind::Function, _, None, None) => writeln!(out, "type {name} = () => any;\n").ok(),
            (ToolKind::Custom, None, None, Some(_)) => {
                writeln!(out, "type {name} = (FREEFORM) => any;\n").ok()
            }
            _ => None,
        }
    }
}

impl SessionStartState {
    /// A repeated header can arrive on either side of a checkpoint. Its
    /// opening metadata must agree before the provisional tools can prove.
    pub(in crate::snapshots) fn fence_repeated_codex_tools_header(&mut self, meta: &Value) {
        let (Some(prelude), super::CodexStartTokens::Open(open), Some(roster)) =
            (&self.codex_prelude, self.codex_tokens, &mut self.mcp_roster)
        else {
            return;
        };
        let repeated = str_at(meta, "id").or_else(|| str_at(meta, "session_id"));
        let different_session = prelude
            .session_id()
            .zip(repeated)
            .is_some_and(|(first, next)| {
                crate::snapshots::resolve_codex_identity(first)
                    != crate::snapshots::resolve_codex_identity(next)
            });
        if different_session
            || super::base_instructions(meta).map(super::codex_system_digest)
                != open.metadata.map(|text| text.digest)
            || crate::codex_prelude_footprint::declares_fork(meta) != prelude.prelude().is_fork
        {
            roster.invalidate_codex_tools();
        }
    }

    /// One owned Codex line.
    #[cfg(test)]
    pub(in crate::snapshots) fn observe_codex_line(&mut self, value: &Value, cwd: Option<&Path>) {
        self.observe_codex_line_with_raw(value, cwd, None);
    }

    pub(in crate::snapshots) fn observe_codex_line_with_raw(
        &mut self,
        value: &Value,
        cwd: Option<&Path>,
        raw: Option<&str>,
    ) {
        let opening = self.codex_requests == 0 && !self.codex_input_closed();
        let open = match &mut self.codex_tokens {
            super::CodexStartTokens::Open(open) => Some(open),
            _ => None,
        };
        let lines = match &mut self.mcp_roster {
            Some(roster) => roster.observe_codex(value, opening, raw, open),
            None => Vec::new(),
        };
        if self.frozen {
            return;
        }
        // `session_meta` rows reach the parser before ownership.
        if str_at(value, "type") != Some("session_meta") {
            self.feed_codex_prelude(value, &lines);
        }
        let Some(payload) = value.get("payload") else {
            return;
        };
        match (str_at(value, "type"), str_at(payload, "type")) {
            (Some("response_item"), Some("additional_tools")) if !self.codex_input_closed() => {
                self.codex_tools_logged = true;
                self.parts[Part::Tools as usize] += payload
                    .get("tools")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(json_units)
                    .sum::<u64>();
            }
            (Some("response_item"), Some("function_call" | "custom_tool_call")) => {
                let response = self.codex_requests + 1;
                if response <= 2 {
                    self.response_tool_calls[usize::from(response - 1)] += 1;
                    if let (Some(id), Some(name)) =
                        (str_at(payload, "call_id"), str_at(payload, "name"))
                    {
                        self.open_call(id, response, name);
                        self.last_codex_call = self.calls.contains_key(id).then(|| id.to_string());
                    }
                }
            }
            (Some("response_item"), Some("function_call_output" | "custom_tool_call_output")) => {
                if let Some(id) = str_at(payload, "call_id") {
                    let output = payload.get("output");
                    self.answer_call(
                        id,
                        tool_output_units(output),
                        codex_output_truncated(output),
                    );
                }
            }
            (Some("event_msg"), Some("exec_command_end")) => {
                if let Some(id) = str_at(payload, "call_id").map(str::to_string) {
                    self.codex_parsed_command(&id, payload, cwd);
                }
            }
            (Some("event_msg"), Some("item_completed")) => {
                let item = payload.get("item").unwrap_or(&Value::Null);
                if str_at(item, "type") == Some("CommandExecution") {
                    if let Some(id) = self.last_codex_call.clone() {
                        self.codex_parsed_command(&id, item, cwd);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
