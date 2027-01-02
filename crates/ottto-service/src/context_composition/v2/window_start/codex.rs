//! Weigh owned input items in rollout order, before the first accepted reply.

use super::super::codex::{agent_message, content_labels, AgentMessage};
use super::super::decode::{BlockView, CodexPayload, Raw, ToolView};
use super::super::file::{loaded_name, tool_entries, Source};
use super::saved::Origin;
use super::{checked_name, identifier, owner_name, Group, Key, Kind, Parts, Places};
use crate::codex_prelude_footprint::{
    base_instructions, declares_inherited_history, response_item_kind, ResponseItem,
    BASE_INSTRUCTIONS_KIND, HOST_SKILLS_KIND, PROJECT_DOC_SEPARATOR,
};
use crate::composition_kinds::{
    self as kinds, names, ContentLabel, LineCtx, Part, Request1, Verdict,
};
use crate::context_composition::image_size::ImageRule;
use crate::snapshots::{codex_full_tools as tools, codex_metadata_tested, codex_system_digest};
use crate::start_token_meter;
use serde_json::Value;

use Group::{ConversationKept, FixedFront, Summary, YourSetup};

const SYSTEM: Key = Key::Start(FixedFront, Kind::System, None);
const OTHER: Key = Key::Start(YourSetup, Kind::Other, None);

/// Borrowed only for the current item. The reader owns copy filtering,
/// turn/model selection and acceptance of native usage records.
pub(in super::super) struct Input<'a> {
    pub(in super::super) ctx: LineCtx<'a>,
    pub(in super::super) agent_path: Option<&'a str>,
    pub(in super::super) images: ImageRule,
    pub(in super::super) labels: bool,
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub(in super::super) struct Pending {
    pub(super) parts: Parts,
    expected_base: Option<[u8; 32]>,
    fallback: Option<u64>,
    base: bool,
    tools: bool,
    seen_mcp: bool,
    closed: bool,
    incomplete: bool,
}

/// The two fields the installed history must repeat. Keep no raw response id.
pub(super) fn usage_digest(record: &Value) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let fields = (record["response_id"].as_str()?, record.get("usage")?);
    Some(Sha256::digest(serde_json::to_vec(&fields).ok()?).into())
}

impl Pending {
    fn new() -> Self {
        let mut parts = Parts::default();
        parts.push(SYSTEM, tools::REQUEST_TOKENS);
        Self {
            parts,
            ..Self::default()
        }
    }

    /// Only the outer header can open a fresh start. An inherited prefix
    /// cannot be reconstructed from the child's own lines.
    pub(in super::super) fn first(meta: &Value) -> Option<Self> {
        if declares_inherited_history(meta) {
            return None;
        }
        let mut start = Self::new();
        if let Some(text) = base_instructions(meta) {
            start.expected_base = Some(codex_system_digest(text));
            if codex_metadata_tested(meta) {
                start.fallback = start_token_meter::count_start(text);
            }
        }
        Some(start)
    }

    /// A full checkpoint can start a window even after copied history.
    /// The embedded receipt is evidence for the summary, never a new charge.
    pub(in super::super) fn replacement(
        checkpoint: Raw,
        previous: [u8; 32],
        input: &Input,
    ) -> Option<Self> {
        #[derive(serde::Deserialize)]
        struct Checkpoint<'a> {
            compaction_response_id: String,
            latest_token_usage_record: Value,
            #[serde(borrow)]
            replacement_history: Vec<Raw<'a>>,
        }
        let checkpoint: Checkpoint<'_> = serde_json::from_str(checkpoint.text()?).ok()?;
        let embedded = &checkpoint.latest_token_usage_record;
        let id = checkpoint.compaction_response_id.as_str();
        if id.is_empty()
            || embedded["response_id"].as_str()? != id
            || usage_digest(embedded)? != previous
        {
            return None;
        }
        let mut summary = Some(embedded["usage"]["output_tokens"].as_u64()?);
        let mut start = Self::new();
        for raw in checkpoint.replacement_history {
            let payload: CodexPayload = serde_json::from_str(raw.text()?).ok()?;
            if matches!(
                payload.kind.str().as_deref(),
                Some("compaction" | "context_compaction")
            ) {
                start
                    .parts
                    .push(Key::Start(Summary, Kind::Summary, None), summary.take()?);
            } else {
                start.item(raw, &payload, input, None)?;
            }
        }
        summary.is_none().then_some(start)
    }

    pub(super) fn open(&self) -> bool {
        !self.closed && !self.incomplete
    }

    /// Pass each owned response_item payload up to the accepted receipt.
    /// A malformed input invalidates the whole split, including earlier items.
    pub(super) fn observe(&mut self, raw: Raw, input: &Input, origin: Origin) {
        if !self.open() {
            return;
        }
        self.incomplete = raw
            .text()
            .and_then(|s| serde_json::from_str(s).ok())
            .and_then(|payload| self.item(raw, &payload, input, Some(origin)))
            .is_none();
    }

    pub(in super::super) fn finish(mut self, measured_input: u64) -> Option<Places> {
        if self.parts.0.is_empty() {
            return None;
        }
        if !self.base {
            self.parts.0.splice(
                1..1,
                [(SYSTEM, tools::MESSAGE_TOKENS), (SYSTEM, self.fallback?)],
            );
        }
        self.parts
            .fit(measured_input, self.tools && !self.incomplete)
    }

    /// `origin` is `None` for an item of an installed history.
    fn item(
        &mut self,
        raw: Raw,
        payload: &CodexPayload,
        input: &Input,
        origin: Option<Origin>,
    ) -> Option<()> {
        let kind = payload.kind.str()?;
        let role = payload.role.str();
        let class = response_item_kind(Some(&kind), role.as_deref());
        if origin.is_some()
            && (matches!(
                class,
                ResponseItem::AssistantMessage | ResponseItem::ModelOutput
            ) || kind == "tool_search_call"
                || kind == "agent_message"
                    && agent_message(payload, input.agent_path) != AgentMessage::Inbound)
        {
            self.closed = true;
            return Some(());
        }
        match class {
            ResponseItem::AdditionalTools => self.tools(raw, input.labels),
            ResponseItem::InputMessage
            | ResponseItem::AssistantMessage
            | ResponseItem::ToolOutput => self.content(payload, class, input, origin),
            _ if kind == "agent_message" => self.content(payload, class, input, origin),
            _ if kind == "configuration_update" => Some(()),
            _ => None,
        }
    }

    fn content(
        &mut self,
        payload: &CodexPayload,
        class: ResponseItem,
        input: &Input,
        origin: Option<Origin>,
    ) -> Option<()> {
        let installed = origin.is_none();
        let raw = if class == ResponseItem::ToolOutput {
            payload.output
        } else {
            payload.content
        };
        let blocks = if raw.is_array() {
            raw.elements()?
        } else {
            vec![raw]
        };
        if matches!(
            class,
            ResponseItem::InputMessage | ResponseItem::AssistantMessage
        ) {
            self.parts.push(SYSTEM, tools::MESSAGE_TOKENS);
        }
        // Only an input message is divided by what its blocks are labelled.
        let labels = match class {
            ResponseItem::InputMessage => Some(content_labels(payload, blocks.len())?),
            _ => None,
        };
        let role = payload.role.str();
        let ctx = LineCtx {
            request_1: Request1::No,
            ..input.ctx
        };
        let mut visible = false;
        for (i, block) in blocks.into_iter().enumerate() {
            let view: BlockView = if block.is_object() {
                serde_json::from_str(block.text()?).ok()?
            } else {
                BlockView {
                    text: block,
                    ..BlockView::default()
                }
            };
            if matches!(
                view.kind.str().as_deref(),
                Some("image" | "input_image" | "output_image")
            ) {
                let key = if installed {
                    Key::Start(ConversationKept, Kind::KeptImages, None)
                } else {
                    let Verdict::Count { part, .. } = kinds::image(&ctx, None) else {
                        return None;
                    };
                    Key::Item(part)
                };
                self.parts.push(key, block.image_tokens(input.images));
                visible = true;
                continue;
            }
            let Some(text) = view.text.str() else {
                // Agent mail can carry an opaque companion to its visible text.
                if class == ResponseItem::Other
                    && view.kind.str().is_some_and(|k| k.starts_with("encrypted"))
                {
                    continue;
                }
                return None;
            };
            if text.is_empty() {
                continue;
            }
            visible = true;
            let key = match class {
                ResponseItem::InputMessage => {
                    let role = role.as_deref()?;
                    let label = labels.as_ref()?[i].as_deref()?;
                    let Verdict::Count { part, .. } =
                        kinds::codex_message(&ctx, role, ContentLabel::Present(Some(label)), &text)
                    else {
                        return None;
                    };
                    self.message_text(part, label, &text, installed, input.labels)?;
                    continue;
                }
                // Such an output answers no call: another thread sent it.
                ResponseItem::ToolOutput
                    if origin == Some(Origin::SessionStart)
                        && payload.kind.str().as_deref() == Some("function_call_output")
                        && !payload.call_id.is_present() =>
                {
                    Key::Item(Part::ByAgent)
                }
                ResponseItem::ToolOutput => {
                    Key::Start(ConversationKept, Kind::KeptToolResults, None)
                }
                _ if installed => Key::Start(ConversationKept, Kind::KeptMessages, None),
                _ => Key::Item(Part::ByAgent),
            };
            self.parts.push(key, start_token_meter::count_start(&text)?);
        }
        visible.then_some(())
    }

    fn message_text(
        &mut self,
        part: Part,
        label: &str,
        text: &str,
        installed: bool,
        labels: bool,
    ) -> Option<()> {
        let key = match part {
            // The first typed block is the first ordinary item. Fit it in
            // place so a read ending in the prompt never spills into setup.
            Part::ByYou | Part::ByAgent if !installed => Key::Item(part),
            Part::ByYou | Part::ByAgent => Key::Start(ConversationKept, Kind::KeptMessages, None),
            Part::InstructionsReloaded => {
                let key = Key::Start(YourSetup, Kind::Instructions, None);
                if let Some((left, right)) = text.split_once(PROJECT_DOC_SEPARATOR)
                    && !right.contains(PROJECT_DOC_SEPARATOR)
                {
                    // Codex puts the user's own file before the project's.
                    let user = Key::Start(YourSetup, Kind::InstructionsUser, None);
                    return self.segments(text, [(user, left.len()), (key, text.len())]);
                }
                key
            }
            Part::HookOutput => Key::Start(YourSetup, Kind::Hooks, None),
            Part::Environment => SYSTEM,
            _ if label == BASE_INSTRUCTIONS_KIND => {
                let digest = codex_system_digest(text);
                if self.expected_base.is_some_and(|base| base != digest) {
                    return None;
                }
                self.expected_base = Some(digest);
                self.base = true;
                SYSTEM
            }
            _ if matches!(label, HOST_SKILLS_KIND | "tools.deferred_namespaces") => {
                return self.list(text, label == HOST_SKILLS_KIND, labels);
            }
            _ if label.starts_with("memories.") => Key::Start(YourSetup, Kind::Memory, None),
            _ if label.starts_with("plugins.") || label.starts_with("apps.") => {
                Key::Start(YourSetup, Kind::PluginNotice, None)
            }
            _ if label.starts_with("exec.") => {
                Key::Start(ConversationKept, Kind::KeptMessages, None)
            }
            _ if label.starts_with("generic.developer") || label.starts_with("tools.") => OTHER,
            _ => SYSTEM,
        };
        self.parts.push(key, start_token_meter::count_start(text)?);
        Some(())
    }

    /// Keep line feeds with the preceding row and leave framing in place.
    fn list(&mut self, text: &str, skills: bool, labels: bool) -> Option<()> {
        let mut active = !skills;
        let mut end = 0;
        let lines = text.split_inclusive('\n').map(|line| {
            end += line.len();
            if skills {
                if line.starts_with("### ") {
                    active = line.starts_with("### Available skills");
                }
            } else if line.starts_with("Removed") {
                active = false;
            } else if ["Added", "Deferred", "Updated", "Changed"]
                .iter()
                .any(|p| line.starts_with(p))
            {
                active = true;
            }
            let key = match line.strip_prefix("- ") {
                Some(body)
                    if active
                        && skills
                        && !body.contains("omitted from this bounded skills list.") =>
                {
                    let raw = body.trim();
                    let raw = raw.split_once(": ").map_or(raw, |(name, _)| name);
                    let raw = raw.split_once(" [").map_or(raw, |(name, _)| name);
                    // A record names its file; other text is not a name.
                    let listed = body.contains(" (file: ") && identifier(raw);
                    let checked = if labels && listed {
                        names::skill_name(raw, true)
                    } else {
                        None
                    };
                    let name = checked
                        .as_deref()
                        .and_then(|s| s.strip_prefix("Skill/"))
                        .map(Into::into);
                    Key::Start(YourSetup, Kind::Skill, name)
                }
                Some(body) if active && !skills => {
                    let raw = body.split_once(':').map_or(body, |(name, _)| name).trim();
                    let labels = labels && identifier(raw);
                    match raw.strip_prefix("mcp__") {
                        Some(server) => {
                            Key::Start(YourSetup, Kind::ServerListed, owner_name(server, labels))
                        }
                        None => Key::Start(FixedFront, Kind::ToolListed, checked_name(raw, labels)),
                    }
                }
                _ => OTHER,
            };
            (key, end)
        });
        self.segments(text, lines)
    }

    fn tools(&mut self, raw: Raw, labels: bool) -> Option<()> {
        tool_entries(raw.text()?, Source::Codex, |entries| {
            let mut mcp_count = 0;
            for entry in &entries {
                let view: ToolView = serde_json::from_str(entry.text()?).ok()?;
                mcp_count += usize::from(view.name.str()?.starts_with("mcp__"));
            }
            for entry in entries {
                let namespace = tools::render_namespace(entry.text()?, mcp_count)?;
                let mcp = namespace.name.starts_with("mcp__");
                let fee = tools::namespace_fee(mcp, !self.seen_mcp);
                if fee > 0 {
                    self.parts.push(SYSTEM, fee);
                }
                self.seen_mcp |= mcp;
                let group = if mcp { YourSetup } else { FixedFront };
                let wrapper = if let Some(server) = namespace.name.strip_prefix("mcp__") {
                    Key::Start(
                        YourSetup,
                        Kind::ServerInstructions,
                        owner_name(server, labels),
                    )
                } else {
                    SYSTEM
                };
                let mut pieces = Vec::new();
                for (name, span) in namespace.members {
                    if pieces.is_empty() {
                        pieces.push((wrapper.clone(), span.start));
                    }
                    let name = if mcp {
                        format!("{}/{name}", namespace.name)
                    } else {
                        name
                    };
                    let name = labels.then(|| loaded_name(&name, labels));
                    pieces.push((Key::Start(group, Kind::ToolFull, name), span.end));
                }
                pieces.push((wrapper, namespace.text.len()));
                self.segments(&namespace.text, pieces)?;
                self.tools = true;
            }
            Some(())
        })
    }

    /// Encode the complete block once. A token crossing a cut belongs to
    /// the segment containing its first byte.
    fn segments(
        &mut self,
        text: &str,
        segments: impl IntoIterator<Item = (Key, usize)>,
    ) -> Option<()> {
        let mut keys = Vec::new();
        let mut spans = Vec::new();
        let mut start = 0;
        for (key, end) in segments {
            keys.push(key);
            spans.push(start..end);
            start = end;
        }
        for (key, weight) in keys
            .into_iter()
            .zip(start_token_meter::count_by_start(text, &spans)?)
        {
            if weight > 0 {
                self.parts.push(key, weight);
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests;
