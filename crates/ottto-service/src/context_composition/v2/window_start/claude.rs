//! Divide a Claude Code window start in prompt order, at its first reply.
//!
//! The client logs each request shape (system blocks and tools) and each
//! message body once, by hash, then the request that names them, then the
//! reply that names the request (`requestRef`). A start after a compaction
//! can reuse a shape logged before it, so shapes are indexed for the whole
//! file. Bodies, requests, attachments and typed texts are indexed only while
//! a window waits for its first reply: measured, every body a start used was
//! logged after the start's own compaction.
//!
//! The lines are read again by place at the reply, not weighed as they pass.
//! What a body block is depends on attachment and user lines that can come
//! before or after it, and an instruction block is cut by its files' contents,
//! so cutting needs both texts at once. Waiting holds a key and a place per
//! indexed line and per attachment or typed text, and no weight. Weighing as
//! lines pass would hold a weight and a key per block and section, and would
//! weigh the bodies of requests no reply accepts. The cost is one more read of
//! one request's lines per start.
//!
//! A claude.ai connector is logged by id. Its parts hold the id until the
//! walk ends. Each place where the request's own text opens the connector's
//! block as the app wrote it settles the name from the very line that text
//! is cut by (`Walk::settle`); the id never leaves the walk
//! (`Walk::name_connectors`).

use super::super::decode::{decode_view, Raw, ToolView};
use super::super::file::loaded_name;
use super::memory::Cut;
use super::saved::Origin;
use super::{checked_name, identifier, owner_name, Group, Key, Kind, Parts, Places};
use crate::composition_kinds::{
    self as kinds, names, split_mcp_name, ClaudeAttachment, LineCtx, Part, Request1, Verdict,
};
use crate::context_composition::image_size::ImageRule;
use crate::start_token_meter::count_claude;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use Group::{ConversationKept, FixedFront, Summary, YourSetup};

// Fitted on logged starts without images and checked on starts left out of the fit.
const TOOL_LIST_TOKENS: u64 = 369;
const TOOL_TOKENS: u64 = 22;
const MESSAGE_TOKENS: u64 = 4;
const BLOCK_TOKENS: u64 = 1;

const SYSTEM: Key = Key::Start(FixedFront, Kind::System, None);
const OTHER: Key = Key::Start(YourSetup, Kind::Other, None);
const HOOKS: Key = Key::Start(YourSetup, Kind::Hooks, None);
const MEMORY: Key = Key::Start(YourSetup, Kind::Memory, None);
const SUMMARY: Key = Key::Start(Summary, Kind::Summary, None);
const KEPT_MESSAGES: Key = Key::Start(ConversationKept, Kind::KeptMessages, None);
const KEPT_RESULTS: Key = Key::Start(ConversationKept, Kind::KeptToolResults, None);

/// Each starts a section at the start of its first line, in any order.
const SECTIONS: [(&str, Section); 7] = [
    ("# Environment", Section::System),
    ("The following deferred tools", Section::Fields(Att::Listed)),
    ("Available agent types", Section::Fields(Att::Agents)),
    (
        "The following skills are available",
        Section::Fields(Att::Skills),
    ),
    ("While bypass permissions mode", Section::System),
    ("# MCP Server Instructions", Section::Fields(Att::Notes)),
    ("<total_tokens>", Section::System),
];
/// Each line holding it starts a hook section.
const HOOK_LINE: &str = "hook additional context";
const INSTRUCTIONS_PREFIX: &str = "<system-reminder>\nCodebase and user instructions";
const CONTINUED_PREFIX: &str = "This session is being continued";

/// Attachments whose fields cut their text, in `Waiting::latest` order.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Att {
    Instructions,
    Nested,
    Skills,
    Agents,
    Listed,
    Notes,
}

// The attachment discriminants are the other cut tags.
const TOOLS: u8 = ATTACHMENTS.len() as u8;
const SYSTEM_TEXT: u8 = TOOLS + 1;
const TOOL_ADDITION: u8 = SYSTEM_TEXT + 1;

const ATTACHMENTS: [(&str, Att); 6] = [
    ("instructions", Att::Instructions),
    ("nested_memory", Att::Nested),
    ("skill_listing", Att::Skills),
    ("agent_listing_delta", Att::Agents),
    ("deferred_tools_delta", Att::Listed),
    ("mcp_instructions_delta", Att::Notes),
];

#[derive(Clone, Copy)]
enum Section {
    System,
    Hooks,
    Fields(Att),
}

/// Where a line is in its file, to read it again at the reply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in super::super) struct At {
    pub(in super::super) offset: u64,
    pub(in super::super) len: u64,
    /// Of the indexed line: a line changed since is not read as the same one.
    #[serde(default)]
    pub(in super::super) digest: u64,
}

/// A text the start may carry, known by the hash of its trimmed text.
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
enum Seen {
    /// A user record's own text, with the classifier's part.
    Typed(#[serde(with = "super::item")] Part),
    Summary,
    /// An attachment's rendering. One with fields the cut needs is read again.
    Rendered(#[serde(with = "super::item")] Part, Option<(Att, At)>),
    /// Two records of different parts wrote this text.
    Unsure,
}

impl Seen {
    fn or(self, later: Self) -> Self {
        let same = match (self, later) {
            (Seen::Summary, Seen::Summary) => true,
            (Seen::Typed(a), Seen::Typed(b)) => a == b,
            (Seen::Rendered(a, _), Seen::Rendered(b, _)) => a == b,
            _ => false,
        };
        if same {
            later
        } else {
            Seen::Unsure
        }
    }
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct Waiting {
    compacted: bool,
    /// A line that names something was read without consent for names.
    unnamed: bool,
    requests: BTreeMap<u64, At>,
    /// With each body, whether its line may name a tool.
    bodies: BTreeMap<u64, (At, bool)>,
    texts: BTreeMap<u64, Seen>,
    /// The latest attachment of each kind with fields, for system text.
    latest: [Option<At>; ATTACHMENTS.len()],
}

/// One file's index: hashes and places, never a text or a name. The reader
/// passes only the lines it owns.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(in super::super) struct Starts {
    /// With each shape, whether its line may name its tools.
    shapes: BTreeMap<u64, (At, bool)>,
    /// Whether the last line with a time allowed names, for a body: the log
    /// gives it no time.
    named: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    waiting: Option<Waiting>,
}

/// The window's first accepted reply.
pub(in super::super) struct Reply<'a> {
    /// The reply's `requestRef`.
    pub(in super::super) request: &'a str,
    /// Input, cache read and cache write tokens.
    pub(in super::super) measured_input: u64,
    pub(in super::super) ctx: LineCtx<'a>,
    pub(in super::super) images: ImageRule,
    pub(in super::super) labels: bool,
}

/// The request a reply answers. Read apart from the ordinary line view, so
/// this field can never change what that view counts.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Answered<'a> {
    #[serde(rename = "requestRef", borrow)]
    request: Raw<'a>,
}

pub(in super::super) fn answered(line: &str) -> Option<String> {
    let owned: Option<String>;
    let view = decode_view!(line, owned, Answered)?;
    view.request.str().map(|id| id.into_owned())
}

/// The fields of the log lines this reads, one view for all of them.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct LogLine<'a> {
    #[serde(rename = "type", borrow)]
    kind: Raw<'a>,
    #[serde(borrow)]
    hash: Raw<'a>,
    #[serde(rename = "shapeHash", borrow)]
    shape_hash: Raw<'a>,
    #[serde(borrow)]
    id: Raw<'a>,
    #[serde(borrow)]
    keep: Raw<'a>,
    #[serde(borrow)]
    tail: Raw<'a>,
    #[serde(borrow)]
    shape: Raw<'a>,
    #[serde(borrow)]
    message: Raw<'a>,
    #[serde(borrow)]
    attachment: Raw<'a>,
    #[serde(borrow)]
    rendered: Raw<'a>,
    #[serde(rename = "isCompactSummary", borrow)]
    is_compact_summary: Raw<'a>,
    #[serde(borrow)]
    version: Raw<'a>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct ShapeView<'a> {
    #[serde(borrow)]
    system: Raw<'a>,
    #[serde(borrow)]
    tools: Raw<'a>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct BodyView<'a> {
    #[serde(borrow)]
    role: Raw<'a>,
    #[serde(borrow)]
    content: Raw<'a>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct ItemView<'a> {
    #[serde(rename = "type", borrow)]
    kind: Raw<'a>,
    #[serde(borrow)]
    text: Raw<'a>,
    #[serde(borrow)]
    thinking: Raw<'a>,
    #[serde(borrow)]
    name: Raw<'a>,
    #[serde(borrow)]
    input: Raw<'a>,
    #[serde(borrow)]
    content: Raw<'a>,
    #[serde(borrow)]
    tool: Raw<'a>,
    #[serde(borrow)]
    definition: Raw<'a>,
}

/// Knows a text or line again. Whole lines pass through it twice, some over
/// 1 MB, so it takes eight bytes at a step. Saved: it must not change.
fn key(text: &str) -> u64 {
    let step =
        |hash: u64, word: u64| (hash.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    let (words, rest) = text.as_bytes().as_chunks::<8>();
    let words = words.iter().map(|word| u64::from_le_bytes(*word));
    let rest = rest.iter().map(|byte| u64::from(*byte));
    words.chain(rest).fold(0, step)
}

/// The type and id of a tool list or a request's body, from the plain
/// strings Claude Code writes before the long text. `None` for any other
/// line or order of keys: that line is decoded.
fn front_id(line: &str) -> Option<(&str, &str)> {
    /// A string without escapes and what follows it.
    fn plain(text: &str) -> Option<(&str, &str)> {
        let (value, rest) = text.strip_prefix('"')?.split_once('"')?;
        (!value.contains('\\')).then_some((value, rest))
    }
    let mut rest = line.strip_prefix('{')?.strip_suffix('}')?;
    let mut kind = None;
    loop {
        let (name, after) = plain(rest)?;
        let (value, after) = plain(after.strip_prefix(':')?)?;
        rest = after.strip_prefix(',')?;
        match (name, kind) {
            ("type", None) if matches!(value, "api-request-shape" | "api-request-blob") => {
                kind = Some(value);
            }
            ("type", _) => return None,
            ("shapeHash", Some("api-request-shape")) | ("hash", Some("api-request-blob")) => {
                return Some((kind?, value));
            }
            _ => {}
        }
    }
}

/// The classifier's context for a line past the first request.
fn later<'a>(ctx: &LineCtx<'a>) -> LineCtx<'a> {
    LineCtx {
        request_1: Request1::No,
        file_has_rendered: false,
        ..*ctx
    }
}

/// The texts of a message's content: a string, or its text blocks.
fn texts(content: &Value) -> Vec<&str> {
    match content {
        Value::String(text) => vec![text.as_str()],
        Value::Array(blocks) => blocks
            .iter()
            .filter(|block| block["type"] == "text")
            .filter_map(|block| block["text"].as_str())
            .collect(),
        _ => Vec::new(),
    }
}

impl Starts {
    /// A window waits for its first reply: from the file's first line, or
    /// after a compaction. A wait that got no reply is dropped.
    pub(in super::super) fn open(&mut self, compacted: bool) {
        self.waiting = Some(Waiting {
            compacted,
            ..Waiting::default()
        });
    }

    pub(super) fn allow_names(&mut self, allowed: bool) -> bool {
        std::mem::replace(&mut self.named, allowed)
    }

    pub(super) fn waiting(&self) -> Option<Origin> {
        self.waiting
            .as_ref()
            .map(|waiting| match waiting.compacted {
                true => Origin::AfterCompaction,
                false => Origin::SessionStart,
            })
    }

    pub(super) fn discard_waiting(&mut self) -> bool {
        self.waiting.take().is_some()
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let waiting = self.waiting.as_ref().map_or(0, |waiting| {
            (waiting.requests.len() + waiting.bodies.len()) * size_of::<(u64, At)>()
                + waiting.texts.len() * size_of::<(u64, Seen)>()
        });
        self.shapes.len() * size_of::<(u64, (At, bool))>() + waiting
    }

    /// Each owned line once, in file order, with its place and whether its
    /// time allows names (`None` for a line without a time).
    /// Return the user record or attachment fields for the ordinary reader
    /// when both views selected the same bytes.
    pub(in super::super) fn line(
        &mut self,
        at: At,
        text: &str,
        ctx: &LineCtx,
        labels: Option<bool>,
        (outer_kind, attachment): (&str, Raw),
    ) -> Option<Value> {
        let place = || At {
            digest: key(text.trim()),
            ..at
        };
        if let Some(labels) = labels {
            self.allow_names(labels);
        }
        if let Some((kind, id)) = front_id(text.trim()) {
            self.keep(kind, key(id), place(), labels);
            return None;
        }
        let owned: Option<String>;
        let line = decode_view!(text, owned, LogLine)?;
        let kind = line.kind.str();
        let kind = kind.as_deref().unwrap_or("");
        let field = match kind {
            "api-request-shape" => line.shape_hash,
            "api-request-blob" => line.hash,
            "api-request" => line.id,
            _ => Raw::default(),
        };
        let field = field.str().map(|value| key(&value));
        if matches!(kind, "api-request-shape" | "api-request-blob") {
            self.keep(kind, field?, place(), labels);
            return None;
        }
        let waiting = self.waiting.as_mut()?;
        // A line without a time of its own names nothing.
        waiting.unnamed |= labels != Some(true) && matches!(kind, "api-request" | "attachment");
        match (kind, field) {
            ("api-request", Some(id)) => {
                waiting.requests.insert(id, place());
            }
            ("attachment", _) => {
                let att = line.attachment.value()?;
                waiting.attachment(place(), &line, &att, ctx);
                // Duplicate fields can make only one view reserialize the line.
                return (kind == outer_kind
                    && std::ptr::eq(line.attachment.text()?, attachment.text()?))
                .then_some(att);
            }
            ("user", _) => {
                let value = serde_json::from_str(text).ok()?;
                waiting.user(&value, &line, ctx);
                return (kind == outer_kind).then_some(value);
            }
            _ => {}
        }
        None
    }

    /// Keeps the place of a tool list or of a request's body. Only a body
    /// goes by the line before it; a list without a time names nothing.
    fn keep(&mut self, kind: &str, id: u64, at: At, labels: Option<bool>) {
        if kind == "api-request-shape" {
            self.shapes.insert(id, (at, labels.unwrap_or(false)));
        } else if let Some(waiting) = &mut self.waiting {
            waiting
                .bodies
                .insert(id, (at, labels.unwrap_or(self.named)));
        }
    }

    /// `read` gives a line again by its place, `path` an instruction file's
    /// path inside the repository. `None` leaves the start
    /// undivided: a request that continues an earlier one, a request, shape
    /// or body not in the file, a block with no measured weight, or parts
    /// that miss the measured start by 10% or more.
    pub(in super::super) fn reply(
        &mut self,
        reply: &Reply,
        read: impl FnMut(At) -> Option<String>,
        path: impl FnMut(&str) -> Option<Box<str>>,
    ) -> Option<Places> {
        let waiting = self.waiting.take()?;
        let mut walk = Walk {
            waiting: &waiting,
            reply,
            read,
            path,
            parts: Parts::default(),
            labels: false,
            shown: Vec::new(),
            unnamed_message: false,
            servers: BTreeMap::new(),
        };
        walk.request(&self.shapes)?;
        walk.name_connectors();
        walk.parts.fit(reply.measured_input, true)
    }
}

impl Waiting {
    fn seen(&mut self, text: &str, seen: Seen) {
        let known = self.texts.entry(key(text.trim())).or_insert(seen);
        *known = known.or(seen);
    }

    fn user(&mut self, value: &Value, line: &LogLine, ctx: &LineCtx) {
        let seen = if line.is_compact_summary.truthy() {
            Seen::Summary
        } else {
            match kinds::claude_user_text(&later(ctx), value) {
                Verdict::Count { part, .. } => Seen::Typed(part),
                Verdict::Skip(_) => return,
            }
        };
        for text in texts(&value["message"]["content"]) {
            self.seen(text, seen);
        }
    }

    fn attachment(&mut self, at: At, line: &LogLine, att: &Value, ctx: &LineCtx) {
        let att_type = att["type"].as_str().unwrap_or("");
        let facts = ClaudeAttachment {
            att_type,
            file_type: att["files"][0]["type"]
                .as_str()
                .or_else(|| att["commandMode"].as_str()),
            has_rendered: att.get("rendered").is_some(),
        };
        let Verdict::Count { part, .. } = kinds::claude_attachment(&later(ctx), &facts) else {
            return;
        };
        let fields = ATTACHMENTS.iter().position(|(name, _)| *name == att_type);
        if let Some(index) = fields {
            self.latest[index] = Some(at);
        }
        let seen = Seen::Rendered(part, fields.map(|index| (ATTACHMENTS[index].1, at)));
        let rendered = line.rendered.value().unwrap_or_default();
        for message in rendered.as_array().into_iter().flatten() {
            let content = message.get("content").unwrap_or(message);
            for text in texts(content) {
                self.seen(text, seen);
            }
        }
    }

    fn latest(&self, att: Att) -> Option<At> {
        let index = ATTACHMENTS.iter().position(|(_, known)| *known == att)?;
        self.latest[index]
    }
}

/// One start's parts, built in prompt order: tools, system blocks, messages.
struct Walk<'w, R, P> {
    waiting: &'w Waiting,
    reply: &'w Reply<'w>,
    read: R,
    path: P,
    parts: Parts,
    /// Every line that names something here was read with consent.
    labels: bool,
    /// The connector ids whose headings the text being cut showed, and
    /// whether it opened the block its line has for the id; `fields` settles
    /// them against the line that text is cut by.
    shown: Vec<(Box<str>, bool)>,
    /// A message of this request may not be named: no connector is named.
    unnamed_message: bool,
    /// What each connector this request shows is called. No name once any
    /// place that shows it gives none or another.
    servers: BTreeMap<Box<str>, Option<Box<str>>>,
}

impl<R: FnMut(At) -> Option<String>, P: FnMut(&str) -> Option<Box<str>>> Walk<'_, R, P> {
    fn line(&mut self, at: At) -> Option<String> {
        (self.read)(at).filter(|text| key(text.trim()) == at.digest)
    }

    fn request(&mut self, shapes: &BTreeMap<u64, (At, bool)>) -> Option<()> {
        let id = self.reply.request;
        // A reply without a request's id is no reply to one logged without.
        if id.is_empty() {
            return None;
        }
        let text = self.line(*self.waiting.requests.get(&key(id))?)?;
        let owned: Option<String>;
        let line = decode_view!(&text, owned, LogLine)?;
        if line.kind.str()? != "api-request" || line.id.str()? != id {
            return None;
        }
        // Slots kept from an earlier request belong to that request's start.
        if line.keep.is_present() && !line.keep.is_null() && line.keep.u64()? > 0 {
            return None;
        }
        let shape_hash = line.shape_hash.str()?;
        let &(at, named) = shapes.get(&key(&shape_hash))?;
        self.labels = self.reply.labels && named && !self.waiting.unnamed;
        let text = self.line(at)?;
        let owned: Option<String>;
        let shape = decode_view!(&text, owned, LogLine)?;
        if shape.kind.str()? != "api-request-shape" || shape.shape_hash.str()? != shape_hash {
            return None;
        }
        self.shape(shape.shape)?;
        for hash in line.tail.elements()? {
            let hash = hash.str()?;
            let &(at, named) = self.waiting.bodies.get(&key(&hash))?;
            let text = self.line(at)?;
            let owned: Option<String>;
            let body = decode_view!(&text, owned, LogLine)?;
            if body.kind.str()? != "api-request-blob" || body.hash.str()? != hash {
                return None;
            }
            let labels = self.labels;
            self.labels &= named;
            self.unnamed_message |= !named;
            self.message(body.message)?;
            self.labels = labels;
        }
        Some(())
    }

    /// Remember a successful cut before fitting, independently of its
    /// neighbours. Resolve repository paths and tool labels from this read's
    /// bytes before joining at either edge. A claude.ai connector's id stays
    /// as the file wrote it, also in a remembered cut, until the walk ends
    /// (`name_connectors`): its name is this start's alone.
    fn cached(
        &mut self,
        tag: u8,
        names: &str,
        other: &str,
        build: impl FnOnce(&mut Self) -> Option<()>,
    ) -> Option<()> {
        let cut = Cut::new(tag, self.labels, self.waiting.compacted, names, other);
        let parts = match cut.recall() {
            Some(parts) => parts,
            None => {
                let prior = std::mem::take(&mut self.parts);
                build(self)?;
                let parts = std::mem::replace(&mut self.parts, prior);
                cut.remember(&parts);
                parts
            }
        };
        for (mut key, weight) in parts.0 {
            if let Key::Start(_, kind, name) = &mut key {
                match kind {
                    Kind::Instructions => *name = name.as_deref().and_then(&mut self.path),
                    Kind::ToolFull => {
                        *name = name.as_deref().map(|raw| match by_id(raw) {
                            Some(_) => raw.into(),
                            None => loaded_name(raw, true),
                        });
                    }
                    Kind::ServerInstructions => {
                        // An id, or one `notes` refused and holds by its
                        // heading: that one is shown too, and unnamed here.
                        let held = name.as_deref().unwrap_or("");
                        let refused = held.strip_prefix("## ");
                        let id = refused.unwrap_or(held);
                        if crate::hex::is_uuid(id) {
                            let refuse = refused.is_some();
                            self.shown.push((id.into(), !refuse));
                            if refuse {
                                *name = None;
                            }
                        }
                    }
                    _ => {}
                }
            }
            self.push(key, weight);
        }
        Some(())
    }

    fn shape(&mut self, shape: Raw) -> Option<()> {
        let text = shape.text()?;
        let owned: Option<String>;
        let view = decode_view!(text, owned, ShapeView)?;
        if view.tools.is_present() {
            // As in tool_entries, use ToolView's duplicate-field fallback.
            let owned: Option<String>;
            let tools = decode_view!(text, owned, ToolView)?.tools;
            self.cached(TOOLS, tools.text()?, "", |walk| {
                walk.tools(tools.elements()?)
            })?;
        }
        // A system text in a form this does not weigh leaves the start whole.
        let system = if view.system.is_present() && !view.system.is_null() {
            view.system.elements()?
        } else {
            Vec::new()
        };
        for block in system {
            let owned: Option<String>;
            let block = decode_view!(block.text()?, owned, ItemView)?;
            self.system_text(&block.text.str()?)?;
            self.push(SYSTEM, BLOCK_TOKENS);
        }
        Some(())
    }

    /// Schemas loaded only on search are not in the prompt.
    fn tools(&mut self, entries: Vec<Raw>) -> Option<()> {
        let mut listed = false;
        for entry in entries {
            let text = entry.text()?;
            let owned: Option<String>;
            let view = decode_view!(text, owned, ToolView)?;
            if view.defer_loading.bool() == Some(true) {
                continue;
            }
            if !listed {
                self.push(SYSTEM, TOOL_LIST_TOKENS);
                listed = true;
            }
            self.tool(text, &view)?;
        }
        Some(())
    }

    /// The definition as logged, named like the rows of its calls; a
    /// claude.ai connector's tool by the connector's name in this start when
    /// it has one (`name_connectors`). A typed built-in without a name goes
    /// by its type. What one more definition adds to the request around its
    /// own text is the tool's too.
    fn tool(&mut self, text: &str, view: &ToolView) -> Option<()> {
        let name = view.name.str().or_else(|| view.kind.str())?;
        let group = if split_mcp_name(&name).is_some() {
            YourSetup
        } else {
            FixedFront
        };
        let label = self.labels.then(|| name.into_owned().into_boxed_str());
        let key = Key::Start(group, Kind::ToolFull, label);
        self.weigh(key.clone(), text)?;
        self.push(key, TOOL_TOKENS);
        Some(())
    }

    /// Give each claude.ai connector its name, or none, and drop its id.
    /// Every part passes here before it leaves the walk.
    ///
    /// A connector has a name only when every place of this request that
    /// shows its block settled the same one (`settle`). Its listed tools and
    /// its loaded tools then go by that name too. Anything else leaves the
    /// rows without a name and a loaded tool as the rows of its calls have
    /// it.
    fn name_connectors(&mut self) {
        let held = |key: &Key| match key {
            Key::Start(_, Kind::ServerListed | Kind::ServerInstructions, Some(name)) => {
                crate::hex::is_uuid(name)
            }
            Key::Start(_, Kind::ToolFull, Some(name)) => by_id(name).is_some(),
            _ => false,
        };
        if !self.parts.0.iter().any(|(key, _)| held(key)) {
            return;
        }
        let servers = std::mem::take(&mut self.servers);
        let every = !self.unnamed_message;
        let named = |id: &str| servers.get(id).filter(|_| every).cloned().flatten();
        let parts = std::mem::take(&mut self.parts);
        for (key, weight) in parts.0 {
            let key = match key {
                Key::Start(
                    group,
                    kind @ (Kind::ServerListed | Kind::ServerInstructions),
                    Some(id),
                ) if crate::hex::is_uuid(&id) => {
                    // Without a name it counts as a refused one.
                    Key::Start(group, kind, named(&id).or_else(names::refused))
                }
                Key::Start(group, Kind::ToolFull, Some(raw)) if by_id(&raw).is_some() => {
                    let name = match by_id(&raw).map(|(id, tool)| (named(id), tool)) {
                        Some((Some(server), tool)) => {
                            loaded_name(&format!("mcp__{server}__{tool}"), true)
                        }
                        _ => loaded_name(&raw, true),
                    };
                    Key::Start(group, Kind::ToolFull, Some(name))
                }
                key => key,
            };
            self.push(key, weight);
        }
    }

    /// Settle what the connectors the last cut text showed are called, from
    /// the fields `raw` of the line that text was cut by. The text must
    /// open the block the line has for the id, the line must be one that
    /// can name (`can_name`), and every entry it has for the id must give
    /// the same name (`names::connector_server`). Anything else, a heading
    /// the line has no entry for included, or an earlier place of this
    /// request that settled otherwise, leaves the id without a name.
    fn settle(&mut self, raw: &str, can_name: bool) {
        let shown = std::mem::take(&mut self.shown);
        if shown.is_empty() {
            return;
        }
        let fields = can_name.then(|| serde_json::from_str::<Value>(raw).ok());
        let fields = fields.flatten().unwrap_or_default();
        for (id, opened) in shown {
            let logged = fields["addedNames"].as_array().into_iter().flatten();
            let mut given = logged
                .enumerate()
                .filter(|(_, logged)| logged.as_str() == Some(&*id))
                .map(|(index, _)| {
                    let entry = |field: &str| fields[field][index].as_str().unwrap_or("");
                    names::connector_server(&id, entry("addedBlocks"), entry(SERVER_INSTRUCTIONS))
                });
            let first = given.next().flatten();
            let name =
                first.filter(|name| opened && given.all(|other| other.as_ref() == Some(name)));
            let known = self.servers.entry(id).or_insert_with(|| name.clone());
            if *known != name {
                *known = None;
            }
        }
    }

    fn message(&mut self, message: Raw) -> Option<()> {
        let owned: Option<String>;
        let body = decode_view!(message.text()?, owned, BodyView)?;
        let role = body.role.str()?;
        self.push(SYSTEM, MESSAGE_TOKENS);
        if let Some(text) = body.content.str() {
            self.text(&role, &text)?;
            self.push(SYSTEM, BLOCK_TOKENS);
            return Some(());
        }
        for block in body.content.elements()? {
            self.block(&role, block)?;
            self.push(SYSTEM, BLOCK_TOKENS);
        }
        Some(())
    }

    /// Thinking counts by its visible text only, never its signature.
    fn block(&mut self, role: &str, raw: Raw) -> Option<()> {
        let owned: Option<String>;
        let block = decode_view!(raw.text()?, owned, ItemView)?;
        let kind = block.kind.str()?;
        match &*kind {
            "text" => self.text(role, &block.text.str()?),
            "image" => self.image(raw),
            "thinking" => self.weigh(KEPT_MESSAGES, &block.thinking.str().unwrap_or_default()),
            "redacted_thinking" => Some(()),
            "tool_use" => {
                let call = format!("{}{}", block.name.str()?, block.input.text().unwrap_or(""));
                self.weigh(KEPT_MESSAGES, &call)
            }
            "tool_result" => self.result(block.content),
            "tool_addition" => {
                let owned: Option<String>;
                let tool = decode_view!(block.tool.text()?, owned, ItemView)?;
                let definition = if tool.kind.str().as_deref() == Some("tool_definition") {
                    tool.definition
                } else {
                    block.tool
                };
                let text = definition.text()?;
                self.cached(TOOL_ADDITION, text, "", |walk| {
                    let owned: Option<String>;
                    let view = decode_view!(text, owned, ToolView)?;
                    if view.defer_loading.bool() == Some(true) {
                        return Some(());
                    }
                    walk.tool(text, &view)
                })
            }
            // Documents and unknown blocks have no measured weight.
            _ => None,
        }
    }

    fn result(&mut self, content: Raw) -> Option<()> {
        if let Some(text) = content.str() {
            return self.weigh(KEPT_RESULTS, &text);
        }
        if !content.is_present() || content.is_null() {
            return Some(());
        }
        for child in content.elements()? {
            let owned: Option<String>;
            let view = decode_view!(child.text()?, owned, ItemView)?;
            match view.kind.str().as_deref() {
                Some("image") => self.image(child)?,
                Some("document") => return None,
                _ => match view.text.str() {
                    Some(text) if !text.is_empty() => self.weigh(KEPT_RESULTS, &text)?,
                    _ => self.weigh(KEPT_RESULTS, child.text()?)?,
                },
            }
        }
        Some(())
    }

    /// The existing image rule, kept after a compaction, else an item.
    fn image(&mut self, raw: Raw) -> Option<()> {
        let key = if self.waiting.compacted {
            Key::Start(ConversationKept, Kind::KeptImages, None)
        } else {
            let Verdict::Count { part, .. } = kinds::image(&later(&self.reply.ctx), None) else {
                return None;
            };
            Key::Item(part)
        };
        self.push(key, raw.image_tokens(self.reply.images));
        Some(())
    }

    fn text(&mut self, role: &str, text: &str) -> Option<()> {
        match role {
            "system" => self.system_text(text),
            "assistant" => self.weigh(KEPT_MESSAGES, text),
            _ => self.user_text(text),
        }
    }

    /// Known by the attachment or user record logged for the start, else by
    /// the instructions header or, after a compaction, the summary's opening.
    fn user_text(&mut self, text: &str) -> Option<()> {
        let compacted = self.waiting.compacted;
        match self.waiting.texts.get(&key(text.trim())).copied() {
            Some(Seen::Unsure) => None,
            Some(Seen::Summary) => self.weigh(SUMMARY, text),
            Some(Seen::Typed(part) | Seen::Rendered(part, None)) => {
                self.weigh(self.part_key(part), text)
            }
            Some(Seen::Rendered(_, Some((att, at)))) => self.fields(att, Some(at), text),
            None if text.starts_with(INSTRUCTIONS_PREFIX) => {
                let at = self.waiting.latest(Att::Instructions);
                self.fields(Att::Instructions, at, text)
            }
            None if compacted && text.starts_with(CONTINUED_PREFIX) => self.weigh(SUMMARY, text),
            None if compacted => self.weigh(KEPT_MESSAGES, text),
            None => self.weigh(OTHER, text),
        }
    }

    /// The typed prompt or a sub-agent's task is an ordinary item. Other
    /// conversation is kept after a compaction, else an item of its part.
    fn part_key(&self, part: Part) -> Key {
        let kept = |kind| {
            if self.waiting.compacted {
                Key::Start(ConversationKept, kind, None)
            } else {
                Key::Item(part)
            }
        };
        match part {
            Part::ByYou | Part::ByAgent => Key::Item(part),
            Part::CompactionSummary => SUMMARY,
            Part::Environment | Part::Reminders => SYSTEM,
            Part::HookOutput => HOOKS,
            Part::InstructionsReloaded | Part::SkillFile => kept(Kind::KeptSkill),
            Part::FilesMentioned | Part::FilesChanged => kept(Kind::KeptFiles),
            Part::BackgroundReports => kept(Kind::KeptMessages),
            _ => OTHER,
        }
    }

    /// A hook wins even on a header's first line, which still consumes
    /// that header. Keep adjacent sections separate for counting.
    fn system_text(&mut self, text: &str) -> Option<()> {
        let mut seen = [false; SECTIONS.len()];
        let (mut from, mut section) = (0, Section::System);
        let mut start = 0;
        for line in text.split_inclusive('\n') {
            let mut next = None;
            for (seen, (header, kind)) in seen.iter_mut().zip(SECTIONS) {
                if !*seen && line.starts_with(header) {
                    *seen = true;
                    next = Some(kind);
                }
            }
            if line.contains(HOOK_LINE) {
                next = Some(Section::Hooks);
            }
            if let Some(next) = next {
                self.section(section, &text[from..start])?;
                (from, section) = (start, next);
            }
            start += line.len();
        }
        self.section(section, &text[from..])
    }

    fn section(&mut self, section: Section, text: &str) -> Option<()> {
        match section {
            Section::System if !text.is_empty() => {
                self.cached(SYSTEM_TEXT, text, "", |walk| walk.weigh(SYSTEM, text))
            }
            Section::System => Some(()),
            Section::Hooks => self.weigh(HOOKS, text),
            Section::Fields(att) => self.fields(att, self.waiting.latest(att), text),
        }
    }

    /// A text cut by the fields of the attachment logged for it.
    fn fields(&mut self, att: Att, at: Option<At>, text: &str) -> Option<()> {
        let line;
        let owned: Option<String>;
        let mut can_name = false;
        let raw = match at {
            Some(at) => {
                line = self.line(at)?;
                let view = decode_view!(&line, owned, LogLine)?;
                if view.kind.str()? != "attachment" {
                    return None;
                }
                // Only a client that writes the naming sentence can name a
                // connector.
                let version = view.version.str();
                can_name = version.is_some_and(|version| names::names_connectors(&version));
                view.attachment.text()?
            }
            None => "null",
        };
        let (names, other) = match att {
            Att::Instructions | Att::Nested => (raw, text),
            _ => (text, raw),
        };
        self.shown.clear();
        self.cached(att as u8, names, other, |walk| {
            let fields = serde_json::from_str(raw).ok()?;
            match att {
                Att::Instructions => walk.instructions(text, &fields),
                Att::Nested => {
                    let name = walk.path_name(&fields["path"]);
                    walk.weigh(Key::Start(YourSetup, Kind::Instructions, name), text)
                }
                Att::Notes => walk.notes(text, &fields),
                Att::Skills | Att::Agents | Att::Listed => walk.list(att, text, &fields),
            }
        })?;
        self.settle(raw, can_name);
        Some(())
    }

    /// Each file's content where it occurs, in order; labels and wrappers
    /// between them are `other`. With no file found the block is one part.
    /// A file starts a line: its words in the path above it are not the file.
    /// Memory notes may come quoted line by line (`quoted_run`).
    fn instructions(&mut self, text: &str, fields: &Value) -> Option<()> {
        let find = |from: usize, needle: &str, memory: bool| {
            let rest = &text[from..];
            let starts = from == 0 || text[..from].ends_with('\n');
            let at = if memory || (starts && rest.starts_with(needle)) {
                find_block(rest, needle)?
            } else if needle.is_empty() {
                return None;
            } else {
                find_block(rest, &format!("\n{needle}"))? + 1
            };
            Some((from + at, from + at + needle.len()))
        };
        let mut ends = Vec::new();
        let mut from = 0;
        for file in fields["files"].as_array().into_iter().flatten() {
            let content = file["content"].as_str().unwrap_or("");
            let memory = file["type"] == "AutoMem";
            let plain = find(from, content, memory).or_else(|| {
                let trimmed = content.trim();
                if trimmed.len() == content.len() {
                    return None;
                }
                find(from, trimmed, memory)
            });
            let quoted = || {
                // Only a whole row can be a quoted line.
                let row = if from == 0 || text[..from].ends_with('\n') {
                    from
                } else {
                    from + text[from..].find('\n')? + 1
                };
                let (at, end) = quoted_run(&text[row..], content)?;
                Some((row + at, row + end))
            };
            let Some((at, end)) = plain.or_else(|| memory.then(quoted).flatten()) else {
                continue;
            };
            let key = if memory {
                MEMORY
            } else {
                Key::Start(YourSetup, Kind::Instructions, self.path_name(&file["path"]))
            };
            ends.extend([(OTHER, at), (key, end)]);
            from = end;
        }
        if ends.is_empty() {
            return self.weigh(Key::Start(YourSetup, Kind::Instructions, None), text);
        }
        ends.push((OTHER, text.len()));
        self.segments(text, ends)
    }

    fn path_name(&self, path: &Value) -> Option<Box<str>> {
        path.as_str().filter(|_| self.labels).map(Into::into)
    }

    /// One part per listed line; a run of one MCP server's lines is one
    /// part. Lines that name nothing are `other`. A name is kept only when
    /// the client logged it as one: text alone does not prove a name.
    fn list(&mut self, att: Att, text: &str, fields: &Value) -> Option<()> {
        let logged: BTreeSet<&str> = [
            "names",
            "addedNames",
            "readdedNames",
            "surfacedNames",
            "addedTypes",
        ]
        .iter()
        .flat_map(|field| strs(fields, field))
        .collect();
        let labels = self.labels;
        let labels = |name: &str| labels && logged.contains(name);
        let built_in = strs(fields, "builtInTypes");
        // A logged row can run over several lines: its first line, then the
        // rest, which the row above it keeps.
        let lines: BTreeMap<&str, &str> = strs(fields, "addedLines")
            .into_iter()
            .map(|entry| entry.split_once('\n').unwrap_or((entry, "")))
            .map(|(first, rest)| (first.trim(), rest))
            .collect();
        let mut rest = "".lines().peekable();
        let mut end = 0;
        let mut ends: Vec<(Key, usize)> = Vec::new();
        for line in text.split_inclusive('\n') {
            end += line.len();
            let row = line.trim_end();
            if let Some((_, last)) = ends.last_mut()
                && rest.next_if(|next| next.trim_end() == row).is_some()
            {
                *last = end;
                continue;
            }
            let logged_rest = lines.get(row.trim()).copied();
            rest = logged_rest.unwrap_or("").lines().peekable();
            // The client lists a row for most names, not for all, so a row
            // goes by the name it carries, never by its position. A line
            // that is neither logged nor a bullet can be the rest of a
            // description, so what stands before its colon is no name.
            let listed = row.starts_with("- ") || logged_rest.is_some();
            let named = listed.then(|| carried(&logged, row)).flatten();
            let sure = named.is_none_or(|(_, only)| only);
            let named = named.map(|(name, _)| name);
            let labels = |name: &str| sure && labels(name);
            let key = match att {
                Att::Listed => named
                    .or_else(|| identifier(row).then_some(row))
                    .map(|name| match split_mcp_name(name) {
                        Some((server, _)) => Key::Start(
                            YourSetup,
                            Kind::ServerListed,
                            server_name(server, labels(name)),
                        ),
                        None => Key::Start(
                            FixedFront,
                            Kind::ToolListed,
                            checked_name(name, labels(name)),
                        ),
                    }),
                Att::Agents => named.or_else(|| bullet(row)).map(|name| {
                    let group = if built_in.contains(&name) {
                        FixedFront
                    } else {
                        YourSetup
                    };
                    Key::Start(group, Kind::Agent, owner_name(name, labels(name)))
                }),
                _ => bullet(row).map(|raw| {
                    let checked = labels(raw).then(|| names::skill_name(raw, true)).flatten();
                    let name = checked.as_deref().and_then(|s| s.strip_prefix("Skill/"));
                    Key::Start(YourSetup, Kind::Skill, name.map(Into::into))
                }),
            };
            ends.push((key.unwrap_or(OTHER), end));
        }
        self.segments(text, ends)
    }

    /// Each server's logged instructions where they occur. When any is not
    /// found, `## ` headings of known servers cut the section instead. A
    /// block belongs to the name at its own position in the line. A
    /// claude.ai connector's part holds its id only where the text opens as
    /// its block does, heading and first line; elsewhere it has no name, and
    /// its heading outside every found block takes the name away.
    fn notes(&mut self, text: &str, fields: &Value) -> Option<()> {
        let logged = fields["addedNames"].as_array().into_iter().flatten();
        let added: Vec<(&str, &str)> = logged
            .enumerate()
            .filter_map(|(index, name)| {
                Some((fields["addedBlocks"][index].as_str()?, name.as_str()?))
            })
            .collect();
        let mut cuts: Vec<(usize, usize, &str)> = added
            .iter()
            .filter_map(|(block, name)| Some((find_block(text, block)?, *name, block.len())))
            .map(|(at, name, len)| (at, at + len, name))
            .collect();
        // Headings of known servers can cut the section in place of blocks
        // not found. An id heading outside every found block is cut either
        // way, never passed over: by itself it opens no block, so the id is
        // refused there. It has no say in whether headings cut the section.
        let listed = |name: &str| added.iter().any(|(_, known)| *known == name);
        let whole = !cuts.is_empty() && cuts.len() == added.len();
        let mut start = 0;
        let mut heads = Vec::new();
        for line in text.split_inclusive('\n') {
            if let Some(name) = line.strip_prefix("## ").map(str::trim)
                && !name.is_empty()
            {
                let cuts_section = !whole && (added.is_empty() || listed(name));
                if cuts_section || crate::hex::is_uuid(name) {
                    heads.push((start, start + line.len(), name, cuts_section));
                }
            }
            start += line.len();
        }
        if heads.iter().filter(|head| head.3).count() > cuts.len() {
            cuts = (0..heads.len())
                .map(|i| {
                    let end = heads.get(i + 1).map_or(text.len(), |head| head.0);
                    (heads[i].0, end, heads[i].2)
                })
                .collect();
        } else {
            let found = cuts.clone();
            let inside = |at: usize| found.iter().any(|cut| (cut.0..cut.1).contains(&at));
            let ids = heads
                .into_iter()
                .filter(|head| crate::hex::is_uuid(head.2) && !inside(head.0));
            cuts.extend(ids.map(|(at, end, name, _)| (at, end, name)));
        }
        cuts.sort_unstable();
        let mut ends = Vec::new();
        let mut from = 0;
        for (at, end, name) in cuts {
            if at < from {
                continue;
            }
            let block = added.iter().find(|(_, known)| *known == name);
            let labels = self.labels && block.is_some();
            let name = if crate::hex::is_uuid(name) {
                // Shown otherwise than its line has it, the id is held by
                // its heading, which `cached` takes as a refusal.
                let opens = block.is_some_and(|(block, _)| opens_as(text, at, end, block));
                let held = || -> Box<str> {
                    if opens {
                        name.into()
                    } else {
                        format!("## {name}").into()
                    }
                };
                self.labels.then(held)
            } else {
                owner_name(name, labels)
            };
            ends.extend([
                (OTHER, at),
                (Key::Start(YourSetup, Kind::ServerInstructions, name), end),
            ]);
            from = end;
        }
        ends.push((OTHER, text.len()));
        self.segments(text, ends)
    }

    /// Adjacent spans of one key join; each span is weighed alone, so every
    /// token of the text counts once.
    fn segments(&mut self, text: &str, ends: Vec<(Key, usize)>) -> Option<()> {
        let mut spans: Vec<(Key, usize)> = Vec::new();
        for (key, end) in ends {
            match spans.last_mut() {
                Some((last, last_end)) if *last == key => *last_end = end,
                _ => spans.push((key, end)),
            }
        }
        let mut start = 0;
        for (key, end) in spans {
            self.weigh(key, text.get(start..end)?)?;
            start = end;
        }
        Some(())
    }

    fn weigh(&mut self, key: Key, text: &str) -> Option<()> {
        if !text.is_empty() {
            let weight = count_claude(text)?;
            // Resolve each raw path separately, even for adjacent files.
            if matches!(key, Key::Start(_, Kind::Instructions, Some(_))) {
                self.parts.push(key, weight);
            } else {
                self.push(key, weight);
            }
        }
        Some(())
    }

    /// The shared fit refuses empty parts. A part next to one of its own
    /// key joins it.
    fn push(&mut self, key: Key, weight: u64) {
        if weight == 0 {
            return;
        }
        match self.parts.0.last_mut() {
            Some((last, total)) if *last == key => *total += weight,
            _ => self.parts.push(key, weight),
        }
    }
}

/// A long block usually starts at the first occurrence of its opening
/// bytes. Avoid preprocessing the whole needle unless that prefix repeats.
fn find_block(text: &str, block: &str) -> Option<usize> {
    if block.is_empty() {
        return None;
    }
    let prefix = &block[..block.floor_char_boundary(32)];
    let at = text.find(prefix)?;
    if text[at..].starts_with(block) {
        Some(at)
    } else {
        text.find(block)
    }
}

/// The logged name a listed row carries, and whether it is the only one the
/// row fits: the whole row, or what stands before a colon that ends the row
/// or has a space after it. A name may hold a colon itself. Of several names
/// the shortest gives the row its group, and the row goes without a name.
fn carried<'v>(logged: &BTreeSet<&'v str>, row: &str) -> Option<(&'v str, bool)> {
    let row = row.trim();
    let row = row.strip_prefix("- ").unwrap_or(row).trim_start();
    if let Some(name) = logged.get(row).copied() {
        return Some((name, true));
    }
    let mut names = row
        .match_indices(':')
        .filter(|(at, _)| matches!(row.as_bytes().get(at + 1), None | Some(b' ')))
        .filter_map(|(at, _)| logged.get(&row[..at]).copied());
    let name = names.next()?;
    Some((name, names.next().is_none()))
}

/// A file sent quoted: each of its lines behind `> `, an empty one as a
/// bare `>`. The longest run of rows that follows the file from its first
/// line with text, as byte ends in `text`, which starts at a row. A file that
/// was cut short keeps the lines that were sent. A part of a file needs two
/// lines with text, so one quoted heading is not taken for the file. Blank
/// lines around the file are not part of it. The
/// search is Knuth-Morris-Pratt over lines: each row is read once.
fn quoted_run(text: &str, content: &str) -> Option<(usize, usize)> {
    let blank = |line: &&str| line.trim().is_empty();
    let mut file: Vec<&str> = content.lines().skip_while(blank).collect();
    while file.last().is_some_and(blank) {
        file.pop();
    }
    if file.is_empty() {
        return None;
    }
    // For each line, how many first lines of the file also end there.
    let mut back = vec![0; file.len()];
    for at in 1..file.len() {
        back[at] = follow(&file, &back, back[at - 1], file[at]);
    }
    let (mut run, mut most, mut best) = (0, 0, None);
    let (mut starts, mut next) = (Vec::new(), 0);
    for row in text.split('\n') {
        let at = next;
        next = at + row.len() + 1;
        starts.push(at);
        let sent = row.strip_suffix('\r').unwrap_or(row);
        let line = sent.strip_prefix("> ").or((sent == ">").then_some(""));
        run = line.map_or(0, |line| follow(&file, &back, run, line));
        if run > most {
            most = run;
            best = Some((starts[starts.len() - run], at + row.len()));
        }
        if run == file.len() {
            return best;
        }
    }
    let texts = file[..most].iter().filter(|line| !blank(line)).count();
    best.filter(|_| texts > 1)
}

#[cfg(test)]
thread_local! {
    /// Lines compared by `follow`, for the test of its work.
    static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The run of the file's first lines that ends with `line`, when `run` of
/// them end with the row before it. `run` is less than the whole file.
fn follow(file: &[&str], back: &[usize], mut run: usize, line: &str) -> usize {
    loop {
        #[cfg(test)]
        STEPS.with(|steps| steps.set(steps.get() + 1));
        if file[run] == line {
            return run + 1;
        }
        if run == 0 {
            return 0;
        }
        run = back[run - 1];
    }
}

/// The field that repeats each block of an instruction update without its
/// heading.
const SERVER_INSTRUCTIONS: &str = "addedServerInstructions";

/// A listed server's name. A claude.ai connector's id stays as the file
/// wrote it until the walk ends (`Walk::name_connectors`), where this
/// start's own text names it or it gets no name. No id leaves the walk.
fn server_name(raw: &str, labels: bool) -> Option<Box<str>> {
    if labels && crate::hex::is_uuid(raw) {
        return Some(raw.into());
    }
    owner_name(raw, labels)
}

/// The id and tool of a claude.ai connector's tool as the file names it.
fn by_id(raw_tool: &str) -> Option<(&str, &str)> {
    split_mcp_name(raw_tool).filter(|(id, _)| crate::hex::is_uuid(id))
}

/// Whether `text[at..end]` opens as `block` does: from the start of a line,
/// the block's heading and the whole line after it, where the app names the
/// connector.
fn opens_as(text: &str, at: usize, end: usize, block: &str) -> bool {
    let mut lines = block.split_inclusive('\n');
    let (Some(heading), Some(named)) = (lines.next(), lines.next()) else {
        return false;
    };
    let opening = &block[..heading.len() + named.len()];
    let Some(after) = text
        .get(at..end)
        .and_then(|span| span.strip_prefix(opening))
    else {
        return false;
    };
    // A short block ends with its line: the text's line must end there too.
    let rest = if after.is_empty() {
        text.get(end..).unwrap_or("")
    } else {
        after
    };
    let whole_line = named.ends_with('\n') || rest.is_empty() || rest.starts_with('\n');
    let line_start = at == 0 || text.as_bytes().get(at - 1) == Some(&b'\n');
    line_start && whole_line
}

fn strs<'v>(fields: &'v Value, field: &str) -> Vec<&'v str> {
    let values = fields[field].as_array().into_iter().flatten();
    values.filter_map(Value::as_str).collect()
}

/// `- name: ...` or `- name:` at the end of the line.
fn bullet(row: &str) -> Option<&str> {
    let rest = row.strip_prefix("- ")?;
    let word = rest.split(char::is_whitespace).next()?;
    let after = &rest[word.len()..];
    let name = word.strip_suffix(':')?;
    (!name.is_empty() && (after.is_empty() || after.starts_with(' '))).then_some(name)
}

#[cfg(test)]
mod tests;
