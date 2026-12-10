//! Render request-one Codex tool namespaces for the exact input-token check.

use serde::Deserialize;
use serde_json::value::RawValue;
use std::fmt::Write as _;

mod schema;

const FIRST_MCP_NAMESPACE_TOKENS: u64 = 5;
const BUILTIN_NAMESPACE_TOKENS: u64 = 5;
const MESSAGE_TOKENS: u64 = 4;
const REQUEST_TOKENS: u64 = 31; // "# Tools" and the opening request framing.
#[derive(Clone, Copy)]
enum RenderPolicy {
    Strict,
    SingleMcp,
}

impl RenderPolicy {
    fn allows_unproven(self) -> bool {
        matches!(self, Self::SingleMcp)
    }

    fn description(self, text: &str) -> Option<()> {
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
            let policy = if is_mcp && mcp_count == 1 {
                RenderPolicy::SingleMcp
            } else {
                RenderPolicy::Strict
            };
            namespace.render(&mut text, policy)?;
            let framing = if is_mcp {
                let framing = if seen_mcp == 0 {
                    FIRST_MCP_NAMESPACE_TOKENS
                } else {
                    0
                };
                seen_mcp += 1;
                framing
            } else {
                BUILTIN_NAMESPACE_TOKENS
            };
            let count = crate::start_token_meter::count(&text)?.checked_add(framing)?;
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

    /// A logged base-instructions message was counted with the other
    /// messages; metadata supplies that message only on the fallback route.
    pub(super) fn reconciles(
        &self,
        parts: [u64; super::codex_tokens::TOKEN_PARTS],
        metadata_system: bool,
        first_turn: u64,
    ) -> bool {
        let total = self.tokens.and_then(|tools| {
            let messages = self.messages.checked_add(u64::from(metadata_system))?;
            let framing = messages
                .checked_mul(MESSAGE_TOKENS)?
                .checked_add(REQUEST_TOKENS)?;
            parts
                .into_iter()
                .try_fold(tools.checked_add(framing)?, u64::checked_add)
        });
        total == Some(first_turn)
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

impl Namespace<'_> {
    fn render(&self, out: &mut String, policy: RenderPolicy) -> Option<()> {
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
            tool.render(out, policy)?;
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

#[cfg(test)]
mod tests;
