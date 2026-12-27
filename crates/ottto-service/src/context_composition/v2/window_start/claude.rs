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
//! walk ends, where each takes the name the app wrote beside that id in an
//! instruction update this request shows, or none (`Walk::name_parts`).

use super::super::decode::{decode_view, line_timestamp, Raw, ToolView};
use super::super::file::loaded_name;
use super::memory::Cut;
use super::saved::Origin;
use super::{checked_name, identifier, owner_name, Group, Key, Kind, NameRules, Parts, Places};
use crate::composition_kinds::{
    self as kinds, names, split_mcp_name, ClaudeAttachment, LineCtx, Part, Request1, Verdict,
};
use crate::context_composition::image_size::ImageRule;
use crate::homebrew_step_aside::version_at_least;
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
/// In the last line of a skill list that shortens a description.
const CUT_NOTE: &str = "a description that ends in … is cut there";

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
    /// The skills whose description a session's first list cuts short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    skills_cut: Option<Parts>,
}

/// One file's index: hashes and places, never a text, and no name but those
/// of `skills_cut`. The reader passes only the lines it owns.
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
    /// When a body with a time of its own may give a name.
    pub(in super::super) names: std::ops::RangeInclusive<i128>,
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
    base: Raw<'a>,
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
    #[serde(borrow)]
    timestamp: Raw<'a>,
}

/// A logged request: its first `keep` messages are those of `base`.
struct Request {
    shape_hash: String,
    base: Option<String>,
    keep: usize,
    tail: Vec<String>,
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
    id: Raw<'a>,
    #[serde(borrow)]
    tool_use_id: Raw<'a>,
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

/// Whether a user record's own text can stand behind reminders.
fn is_message(part: Part) -> bool {
    matches!(part, Part::ByYou | Part::ByAgent | Part::BackgroundReports)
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

    pub(super) fn hide_names(&mut self) {
        if let Some(cut) = self.waiting.as_mut().and_then(|w| w.skills_cut.as_mut()) {
            cut.hide_names(NameRules::default());
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let waiting = self.waiting.as_ref().map_or(0, |waiting| {
            (waiting.requests.len() + waiting.bodies.len()) * size_of::<(u64, At)>()
                + waiting.texts.len() * size_of::<(u64, Seen)>()
                + waiting.skills_cut.as_ref().map_or(0, Parts::heap_bytes)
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
                if !waiting.compacted && att["type"] == "skill_listing" && att["isInitial"] == true
                {
                    waiting.skills_cut = skills_cut(&att, labels == Some(true));
                }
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
    /// undivided: a request that continues one it may not follow, a request,
    /// shape or body not in the file, a block with no measured weight, or parts
    /// that miss the measured start by 10% or more. With the parts go the
    /// skills its list cuts short, named only where the parts may be.
    pub(in super::super) fn reply(
        &mut self,
        reply: &Reply,
        read: impl FnMut(At) -> Option<String>,
        path: impl FnMut(&str) -> Option<Box<str>>,
    ) -> Option<(Places, Option<Parts>)> {
        let waiting = self.waiting.take()?;
        let mut walk = Walk {
            waiting: &waiting,
            reply,
            read,
            path,
            parts: Parts::default(),
            labels: false,
            skills_named: true,
            servers: BTreeMap::new(),
            calls: BTreeMap::new(),
        };
        walk.request(&self.shapes)?;
        walk.name_parts();
        let labels = walk.labels && walk.skills_named;
        let places = walk.parts.fit(reply.measured_input, true)?;
        let mut cut = waiting.skills_cut;
        if let Some(cut) = cut.as_mut().filter(|_| !labels) {
            cut.hide_names(NameRules::default());
        }
        Some((places, cut))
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
        for text in kinds::message_texts(&value["message"]["content"]) {
            // The same reminder can stand in front of messages of two parts.
            let seen = match (seen, kinds::split_reminders(text)) {
                (Seen::Typed(part), (front, "")) if is_message(part) && !front.is_empty() => {
                    Seen::Typed(Part::Reminders)
                }
                _ => seen,
            };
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
            for text in kinds::message_texts(content) {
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
    /// The same for each text that shows a skill list.
    skills_named: bool,
    /// The names the instruction updates this request shows give the ids of
    /// claude.ai connectors. Two names for one id are none.
    servers: BTreeMap<Box<str>, Option<Box<str>>>,
    /// The tool of each call by the call's id, until its first result. A call
    /// that may not be named has none, and so has an id two calls share.
    calls: BTreeMap<Box<str>, Option<Box<str>>>,
}

impl<R: FnMut(At) -> Option<String>, P: FnMut(&str) -> Option<Box<str>>> Walk<'_, R, P> {
    fn line(&mut self, at: At) -> Option<String> {
        (self.read)(at).filter(|text| key(text.trim()) == at.digest)
    }

    /// A request logged since this start opened.
    fn logged(&mut self, id: &str) -> Option<Request> {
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
        let keep = if line.keep.is_present() && !line.keep.is_null() {
            line.keep.u64()?.try_into().ok()?
        } else {
            0
        };
        Some(Request {
            shape_hash: line.shape_hash.str()?.into_owned(),
            base: line.base.str().map(|id| id.into_owned()),
            keep,
            tail: serde_json::from_str(line.tail.text()?).ok()?,
        })
    }

    fn request(&mut self, shapes: &BTreeMap<u64, (At, bool)>) -> Option<()> {
        let mut request = self.logged(self.reply.request)?;
        // After a compaction a request can keep the first messages of another
        // one. Only one that is whole and has the same shape is followed.
        if request.keep > 0 {
            if !self.waiting.compacted {
                return None;
            }
            let base = self.logged(request.base.as_deref()?)?;
            if base.keep > 0 || base.shape_hash != request.shape_hash {
                return None;
            }
            let kept = base.tail.get(..request.keep)?;
            request.tail.splice(..0, kept.iter().cloned());
        }
        let shape_hash = request.shape_hash;
        let &(at, named) = shapes.get(&key(&shape_hash))?;
        self.labels = self.reply.labels && named && !self.waiting.unnamed;
        let text = self.line(at)?;
        let owned: Option<String>;
        let shape = decode_view!(&text, owned, LogLine)?;
        if shape.kind.str()? != "api-request-shape" || shape.shape_hash.str()? != shape_hash {
            return None;
        }
        self.shape(shape.shape)?;
        for hash in request.tail {
            let &(at, named) = self.waiting.bodies.get(&key(&hash))?;
            let text = self.line(at)?;
            let owned: Option<String>;
            let body = decode_view!(&text, owned, LogLine)?;
            if body.kind.str()? != "api-request-blob" || body.hash.str()? != hash {
                return None;
            }
            let labels = self.labels;
            let own = line_timestamp(body.timestamp, Raw::default());
            let dated = own.is_some_and(|at| self.reply.names.contains(&at.unix_timestamp_nanos()));
            self.labels &= named && (dated || !body.timestamp.is_present());
            self.message(body.message)?;
            self.labels = labels;
        }
        Some(())
    }

    /// Remember a successful cut before fitting, independently of its
    /// neighbours. Resolve repository paths from this read's bytes before
    /// joining at either edge. A loaded tool and a claude.ai connector's id
    /// stay as the file wrote them until the walk ends (`name_parts`).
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
            if let Key::Start(_, Kind::Instructions, name) = &mut key {
                *name = name.as_deref().and_then(&mut self.path);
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
    /// it has one (`name_parts`). A typed built-in without a name goes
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

    /// Keep the names an instruction update writes beside connector ids.
    fn name_servers(&mut self, raw: &str) {
        let fields: Value = serde_json::from_str(raw).unwrap_or_default();
        let blocks = strs(&fields, "addedBlocks").into_iter();
        for (id, block) in strs(&fields, "addedNames").into_iter().zip(blocks) {
            let name = names::connector_server(id, block);
            let known = self.servers.entry(id.into());
            let known = known.or_insert_with(|| name.clone());
            if *known != name {
                *known = None;
            }
        }
    }

    /// Name each loaded tool like the rows of its calls, and put each
    /// claude.ai connector's name, or none, in place of its id. Every part
    /// passes here before it leaves the walk.
    fn name_parts(&mut self) {
        let named = |id: &str| self.servers.get(id).cloned().flatten();
        for (key, _) in &mut self.parts.0 {
            let Key::Start(_, kind, name) = key else {
                continue;
            };
            let Some(raw) = name.as_deref() else {
                continue;
            };
            *name = match kind {
                // Without a name it counts as a refused one.
                Kind::ServerListed | Kind::ServerInstructions if crate::hex::is_uuid(raw) => {
                    named(raw).or_else(names::refused)
                }
                Kind::ToolFull => {
                    let by_name = split_mcp_name(raw)
                        .and_then(|(id, tool)| Some(format!("mcp__{}__{tool}", named(id)?)));
                    Some(loaded_name(by_name.as_deref().unwrap_or(raw), true))
                }
                _ => continue,
            };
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
                let name = block.name.str()?;
                let named = self.labels && !name.is_empty();
                let tool = named.then(|| loaded_name(&name, true));
                if let Some(id) = block.id.str() {
                    let known = self.calls.entry(id.into());
                    let known = known.and_modify(|tool| *tool = None);
                    known.or_insert_with(|| tool.clone());
                }
                let call = format!("{name}{}", block.input.text().unwrap_or(""));
                let key = Key::Start(ConversationKept, Kind::KeptMessages, tool);
                self.weigh(key, &call)
            }
            "tool_result" => {
                let id = block.tool_use_id.str();
                let tool = id.and_then(|id| self.calls.remove(id.as_ref()).flatten());
                self.result(tool.filter(|_| self.labels), block.content)
            }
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

    fn result(&mut self, tool: Option<Box<str>>, content: Raw) -> Option<()> {
        let key = Key::Start(ConversationKept, Kind::KeptToolResults, tool);
        if let Some(text) = content.str() {
            return self.weigh(key, &text);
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
                    Some(text) if !text.is_empty() => self.weigh(key.clone(), &text)?,
                    _ => self.weigh(key.clone(), child.text()?)?,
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
            Some(Seen::Typed(part)) if is_message(part) => {
                let (reminders, rest) = kinds::split_reminders(text);
                self.weigh(SYSTEM, reminders)?;
                self.weigh(self.part_key(part), rest)
            }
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
        self.skills_named &= self.labels || att != Att::Skills;
        let line;
        let owned: Option<String>;
        let mut names_servers = false;
        let raw = match at {
            Some(at) => {
                line = self.line(at)?;
                let view = decode_view!(&line, owned, LogLine)?;
                if view.kind.str()? != "attachment" {
                    return None;
                }
                names_servers = self.labels
                    && view.version.str().is_some_and(|version| {
                        version_at_least(&version, CONNECTOR_SENTENCE_SINCE)
                    });
                view.attachment.text()?
            }
            None => "null",
        };
        let (names, other) = match att {
            Att::Instructions | Att::Nested => (raw, text),
            _ => (text, raw),
        };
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
        if names_servers && att == Att::Notes {
            self.name_servers(raw);
        }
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
                _ => bullet(row).map(|raw| skill_key(raw, labels(raw))),
            };
            ends.push((key.unwrap_or(OTHER), end));
        }
        self.segments(text, ends)
    }

    /// Each server's logged instructions where they occur. When any is not
    /// found, `## ` headings of known servers cut the section instead.
    fn notes(&mut self, text: &str, fields: &Value) -> Option<()> {
        let added: Vec<_> = strs(fields, "addedBlocks")
            .into_iter()
            .zip(strs(fields, "addedNames"))
            .collect();
        let mut cuts: Vec<(usize, usize, &str)> = added
            .iter()
            .filter_map(|(block, name)| Some((find_block(text, block)?, *name, block.len())))
            .map(|(at, name, len)| (at, at + len, name))
            .collect();
        if cuts.is_empty() || cuts.len() != added.len() {
            let mut start = 0;
            let mut heads = Vec::new();
            for line in text.split_inclusive('\n') {
                if let Some(name) = line.strip_prefix("## ").map(str::trim)
                    && !name.is_empty()
                    && (added.is_empty() || added.iter().any(|(_, known)| *known == name))
                {
                    heads.push((start, name));
                }
                start += line.len();
            }
            if heads.len() > cuts.len() {
                cuts = (0..heads.len())
                    .map(|i| {
                        let end = heads.get(i + 1).map_or(text.len(), |(at, _)| *at);
                        (heads[i].0, end, heads[i].1)
                    })
                    .collect();
            }
        }
        cuts.sort_unstable();
        let mut ends = Vec::new();
        let mut from = 0;
        for (at, end, name) in cuts {
            if at < from {
                continue;
            }
            let logged = added.iter().any(|(_, known)| *known == name);
            let name = server_name(name, self.labels && logged);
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

/// The first Claude Code version that writes the sentence naming a claude.ai
/// connector. In an older block the same words are the connector's own.
const CONNECTOR_SENTENCE_SINCE: &str = "2.1.341";

/// A listed server's name. A claude.ai connector's id stays as the file
/// wrote it until the walk ends (`Walk::name_parts`), where this
/// start's own text names it or it gets no name. No id leaves the walk.
fn server_name(raw: &str, labels: bool) -> Option<Box<str>> {
    if labels && crate::hex::is_uuid(raw) {
        return Some(raw.into());
    }
    owner_name(raw, labels)
}

fn skill_key(raw: &str, labels: bool) -> Key {
    let checked = labels.then(|| names::skill_name(raw, true)).flatten();
    let name = checked.as_deref().and_then(|s| s.strip_prefix("Skill/"));
    Key::Start(YourSetup, Kind::Skill, name.map(Into::into))
}

/// The skills whose description a list cuts short: the client ends such a
/// description in `…`, and the list's last line then says so. `None` when
/// that is not known: no row carries a logged name, a cut one carries no sure
/// name, or only one of the two signs is there.
fn skills_cut(list: &Value, labels: bool) -> Option<Parts> {
    let text = list["content"].as_str()?.trim_end();
    let logged: BTreeSet<&str> = strs(list, "names").into_iter().collect();
    let (rows, noted) = match text.rsplit_once('\n') {
        Some((rows, note)) if note.contains(CUT_NOTE) => (rows, true),
        _ if text.lines().any(|line| line.trim_end().ends_with('…')) => return None,
        _ => (text, false),
    };
    let (mut cut, mut known) = (Parts::default(), false);
    for row in rows.split("\n- ") {
        let name = carried(&logged, row.lines().next().unwrap_or_default());
        known |= name.is_some();
        if row.trim_end().ends_with('…') {
            let (name, _) = name.filter(|(_, only)| *only)?;
            cut.push(skill_key(name, labels), 1);
        }
    }
    (known && noted != cut.0.is_empty()).then_some(cut)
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
