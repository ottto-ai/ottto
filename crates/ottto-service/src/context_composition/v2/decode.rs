//! Typed borrowed views of transcript lines and the text measurement over
//! them.
//!
//! A line is decoded into a struct of borrowed raw fields, so only the parts
//! a handler measures are decoded further and no whole-line `Value` tree is
//! built. The measurement reproduces the helpers in `measure` exactly
//! (character counts of the same joined text); shapes the fast path does not
//! handle (duplicate keys, unusual blocks) fall back to those helpers over a
//! `Value` of just that part.

use super::super::image_size::{ImageRule, Images};
use super::super::measure::python_json_dumps;
use crate::context_counter::{HELD_BYTES, HELD_PART};
use crate::start_token_meter::count_claude;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use serde_json::Value;
use std::borrow::Cow;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

// -------------------------------------------------------------------------
// Raw fields.
// -------------------------------------------------------------------------

/// One raw JSON field: absent (`None`) or its exact text (`null` included).
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Raw<'a>(pub(super) Option<&'a RawValue>);

impl<'de: 'a, 'a> Deserialize<'de> for Raw<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <&'a RawValue>::deserialize(deserializer).map(|raw| Raw(Some(raw)))
    }
}

impl<'a> Raw<'a> {
    pub(super) fn is_present(self) -> bool {
        self.0.is_some()
    }

    pub(super) fn text(self) -> Option<&'a str> {
        self.0.map(|raw| raw.get().trim_start())
    }

    fn first_byte(self) -> Option<u8> {
        self.text()
            .and_then(|text| text.as_bytes().first().copied())
    }

    /// The string value, `None` for any other JSON type.
    pub(super) fn str(self) -> Option<Cow<'a, str>> {
        let text = self.text()?;
        if !text.starts_with('"') {
            return None;
        }
        // A string with an escape cannot borrow: decode it once, owned.
        if !text.contains('\\')
            && let Ok(text) = serde_json::from_str::<&'a str>(text)
        {
            return Some(Cow::Borrowed(text));
        }
        serde_json::from_str::<String>(text).ok().map(Cow::Owned)
    }

    pub(super) fn bool(self) -> Option<bool> {
        match self.text()?.trim_end() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }

    pub(super) fn u64(self) -> Option<u64> {
        let text = self.text()?;
        if !text.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        serde_json::from_str::<Value>(text).ok()?.as_u64()
    }

    pub(super) fn is_null(self) -> bool {
        self.text().is_some_and(|text| text.starts_with('n'))
    }

    pub(super) fn is_object(self) -> bool {
        self.first_byte() == Some(b'{')
    }

    pub(super) fn is_array(self) -> bool {
        self.first_byte() == Some(b'[')
    }

    /// The field as a `Value` (for small parts the classifier reads whole).
    pub(super) fn value(self) -> Option<Value> {
        serde_json::from_str(self.text()?).ok()
    }

    /// Truthiness as `measure::is_truthy_json` defines it.
    pub(super) fn truthy(self) -> bool {
        match self.first_byte() {
            None | Some(b'n') => false,
            Some(b't') => true,
            Some(b'f') => false,
            Some(b'"') => self.str().is_some_and(|text| !text.is_empty()),
            Some(b'[') | Some(b'{') => self
                .value()
                .is_some_and(|value| super::super::measure::is_truthy_json(&value)),
            Some(_) => self.value().and_then(|value| value.as_f64()).unwrap_or(0.0) != 0.0,
        }
    }

    /// The elements of an array field.
    pub(super) fn elements(self) -> Option<Vec<Raw<'a>>> {
        if !self.is_array() {
            return None;
        }
        let items: Vec<&'a RawValue> = serde_json::from_str(self.text()?).ok()?;
        Some(items.into_iter().map(|raw| Raw(Some(raw))).collect())
    }

    /// Text length of the raw field (an upper bound of its content size).
    pub(super) fn raw_len(self) -> usize {
        self.0.map_or(0, |raw| raw.get().len())
    }
}

/// Decode `text` into a view `T`; a line with a duplicate key decodes once
/// more after `Value` keeps the last occurrence, as the v1 reader would.
macro_rules! decode_view {
    ($text:expr_2021, $owned:ident, $ty:ty) => {
        match serde_json::from_str::<$ty>($text) {
            Ok(view) => Some(view),
            Err(_) => {
                $owned = $crate::context_composition::v2::decode::dedup_object($text);
                $owned
                    .as_deref()
                    .and_then(|text| serde_json::from_str::<$ty>(text).ok())
            }
        }
    };
}
pub(super) use decode_view;

/// True when a typed view of this JSON reads it as a whole `Value` would.
/// serde_json skips a field it does not keep without checking number range,
/// `\u` surrogates or nesting depth; a `Value` parse checks all three and
/// fails. Both treat an object keyed `$serde_json::private::RawValue`
/// specially, each in its own way. Text with no backslash, no `$`, no
/// exponent, no digit run of 300 or more (the largest finite number has 309
/// digits) and fewer than 100 brackets avoids all four. Callers read other
/// text through `Value`.
pub(super) fn reads_like_value(text: &str) -> bool {
    let (mut brackets, mut digits) = (0usize, 0usize);
    for byte in text.bytes() {
        match byte {
            b'\\' | b'$' => return false,
            b'e' | b'E' if digits > 0 => return false,
            b'{' | b'[' => brackets += 1,
            _ => {}
        }
        digits = if byte.is_ascii_digit() { digits + 1 } else { 0 };
        if digits >= 300 || brackets >= 100 {
            return false;
        }
    }
    true
}

pub(super) fn dedup_object(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    value
        .is_object()
        .then(|| serde_json::to_string(&value).ok())
        .flatten()
}

// -------------------------------------------------------------------------
// Line views.
// -------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ClaudeLine<'a> {
    #[serde(rename = "requestId", borrow)]
    pub(super) request_id: Raw<'a>,
    #[serde(rename = "request_id", borrow)]
    pub(super) alternate_request_id: Raw<'a>,
    #[serde(rename = "type", borrow)]
    pub(super) kind: Raw<'a>,
    #[serde(borrow)]
    pub(super) timestamp: Raw<'a>,
    #[serde(borrow)]
    pub(super) ts: Raw<'a>,
    #[serde(borrow)]
    pub(super) uuid: Raw<'a>,
    #[serde(rename = "parentUuid", borrow)]
    pub(super) parent_uuid: Raw<'a>,
    #[serde(rename = "sessionId", borrow)]
    pub(super) session_id: Raw<'a>,
    #[serde(rename = "isSidechain", borrow)]
    pub(super) is_sidechain: Raw<'a>,
    #[serde(rename = "isCompactSummary", borrow)]
    pub(super) is_compact_summary: Raw<'a>,
    #[serde(borrow)]
    pub(super) subtype: Raw<'a>,
    #[serde(borrow)]
    pub(super) message: Raw<'a>,
    #[serde(borrow)]
    pub(super) attachment: Raw<'a>,
    #[serde(borrow)]
    pub(super) cwd: Raw<'a>,
    #[serde(rename = "forkedFrom", borrow)]
    pub(super) forked_from: Raw<'a>,
    #[serde(rename = "compactMetadata", borrow)]
    pub(super) compact_metadata: Raw<'a>,
    #[serde(rename = "permissionDecision", borrow)]
    pub(super) permission_decision: Raw<'a>,
    #[serde(rename = "toolUseResult", borrow)]
    pub(super) tool_use_result: Raw<'a>,
    #[serde(borrow)]
    pub(super) shape: Raw<'a>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct MessageView<'a> {
    #[serde(borrow)]
    pub(super) stop_reason: Raw<'a>,
    #[serde(borrow)]
    pub(super) id: Raw<'a>,
    #[serde(borrow)]
    pub(super) content: Raw<'a>,
    #[serde(borrow)]
    pub(super) model: Raw<'a>,
    #[serde(borrow)]
    pub(super) usage: Raw<'a>,
    #[serde(borrow)]
    pub(super) diagnostics: Raw<'a>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct BlockView<'a> {
    #[serde(rename = "type", borrow)]
    pub(super) kind: Raw<'a>,
    #[serde(borrow)]
    pub(super) id: Raw<'a>,
    #[serde(borrow)]
    pub(super) name: Raw<'a>,
    #[serde(borrow)]
    pub(super) input: Raw<'a>,
    #[serde(borrow)]
    pub(super) tool_use_id: Raw<'a>,
    #[serde(borrow)]
    pub(super) content: Raw<'a>,
    #[serde(borrow)]
    pub(super) text: Raw<'a>,
    #[serde(borrow)]
    pub(super) is_error: Raw<'a>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CodexLine<'a> {
    #[serde(rename = "type", borrow)]
    pub(super) kind: Raw<'a>,
    #[serde(borrow)]
    pub(super) timestamp: Raw<'a>,
    #[serde(borrow)]
    pub(super) ts: Raw<'a>,
    #[serde(borrow)]
    pub(super) ordinal: Raw<'a>,
    #[serde(borrow)]
    pub(super) payload: Raw<'a>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CodexPayload<'a> {
    #[serde(borrow)]
    pub(super) turn_id: Raw<'a>,
    #[serde(rename = "type", borrow)]
    pub(super) kind: Raw<'a>,
    #[serde(borrow)]
    pub(super) role: Raw<'a>,
    #[serde(borrow)]
    pub(super) call_id: Raw<'a>,
    #[serde(borrow)]
    pub(super) namespace: Raw<'a>,
    #[serde(borrow)]
    pub(super) name: Raw<'a>,
    #[serde(borrow)]
    pub(super) input: Raw<'a>,
    #[serde(borrow)]
    pub(super) arguments: Raw<'a>,
    #[serde(borrow)]
    pub(super) action: Raw<'a>,
    #[serde(borrow)]
    pub(super) output: Raw<'a>,
    #[serde(borrow)]
    pub(super) invocation: Raw<'a>,
    #[serde(borrow)]
    pub(super) result: Raw<'a>,
    #[serde(borrow)]
    pub(super) content: Raw<'a>,
    #[serde(borrow)]
    pub(super) message: Raw<'a>,
    #[serde(borrow)]
    pub(super) replacement_history: Raw<'a>,
    #[serde(borrow)]
    pub(super) encrypted_content: Raw<'a>,
    #[serde(borrow)]
    pub(super) internal_chat_message_metadata_passthrough: Raw<'a>,
    #[serde(borrow)]
    pub(super) item: Raw<'a>,
    #[serde(borrow)]
    pub(super) cwd: Raw<'a>,
    #[serde(borrow)]
    pub(super) trigger_turn: Raw<'a>,
    /// An `agent_message`'s sender and addressee, agent paths.
    #[serde(borrow)]
    pub(super) author: Raw<'a>,
    #[serde(borrow)]
    pub(super) recipient: Raw<'a>,
}

/// An `additional_tools` record, or one entry of its list: a group with its
/// tools, or a tool.
#[derive(Debug, Default, Deserialize)]
#[serde(default, bound(deserialize = "'de: 'a"))]
pub(super) struct ToolView<'a> {
    #[serde(rename = "type")]
    pub(super) kind: Raw<'a>,
    pub(super) name: Raw<'a>,
    pub(super) tools: Raw<'a>,
    /// Listed for search only: its definition is not in the window.
    pub(super) defer_loading: Raw<'a>,
}

/// The fields of a Claude reply's `usage` the window reads.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct UsageView<'a> {
    #[serde(borrow)]
    pub(super) input_tokens: Raw<'a>,
    #[serde(borrow)]
    pub(super) output_tokens: Raw<'a>,
    #[serde(borrow)]
    pub(super) cache_read_input_tokens: Raw<'a>,
    #[serde(borrow)]
    pub(super) cache_creation_input_tokens: Raw<'a>,
    #[serde(borrow)]
    pub(super) cache_creation: Raw<'a>,
    #[serde(borrow)]
    pub(super) output_tokens_details: Raw<'a>,
}

/// `usage.cache_creation`: cache writes by how long they are kept.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CacheCreationView<'a> {
    #[serde(borrow)]
    pub(super) ephemeral_5m_input_tokens: Raw<'a>,
    #[serde(borrow)]
    pub(super) ephemeral_1h_input_tokens: Raw<'a>,
}

/// `usage.output_tokens_details`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct OutputDetailsView<'a> {
    #[serde(borrow)]
    pub(super) thinking_tokens: Raw<'a>,
}

/// A record's `permissionDecision`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct PermissionView<'a> {
    #[serde(borrow)]
    pub(super) decision: Raw<'a>,
}

/// The fields of a `session_meta` payload the reader needs.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct SessionMetaView<'a> {
    #[serde(borrow)]
    pub(super) id: Raw<'a>,
    #[serde(borrow)]
    pub(super) session_id: Raw<'a>,
    #[serde(borrow)]
    pub(super) thread_source: Raw<'a>,
    #[serde(borrow)]
    pub(super) source: Raw<'a>,
    #[serde(borrow)]
    pub(super) forked_from_id: Raw<'a>,
    #[serde(borrow)]
    pub(super) history_base: Raw<'a>,
    #[serde(borrow)]
    pub(super) subagent_history_start_ordinal: Raw<'a>,
    #[serde(borrow)]
    pub(super) cwd: Raw<'a>,
    /// This thread's own agent path (multi-agent sessions only).
    #[serde(borrow)]
    pub(super) agent_path: Raw<'a>,
}

/// An `item_completed` item (only the item types the reader passes on).
#[derive(Debug, Default, Deserialize)]
#[serde(default, bound(deserialize = "'de: 'a"))]
pub(super) struct ItemView<'a> {
    pub(super) id: Raw<'a>,
    #[serde(rename = "appId")]
    pub(super) app_id: Raw<'a>,
    #[serde(rename = "connectorId")]
    pub(super) connector_id: Raw<'a>,
    pub(super) status: Raw<'a>,
    #[serde(rename = "appName")]
    pub(super) app_name: Raw<'a>,
    pub(super) path: Raw<'a>,
    #[serde(rename = "type")]
    pub(super) kind: Raw<'a>,
    pub(super) command: Raw<'a>,
    pub(super) cwd: Raw<'a>,
    pub(super) parsed_cmd: Raw<'a>,
    pub(super) aggregated_output: Raw<'a>,
    pub(super) server: Raw<'a>,
    pub(super) tool: Raw<'a>,
    pub(super) result: Raw<'a>,
    #[serde(rename = "kind")]
    pub(super) extension_kind: Raw<'a>,
    pub(super) results: Raw<'a>,
}

// -------------------------------------------------------------------------
// Dates.
// -------------------------------------------------------------------------

/// The line's timestamp: `timestamp`, else `ts` (strings only), in UTC.
pub(super) fn line_timestamp(timestamp: Raw, ts: Raw) -> Option<OffsetDateTime> {
    let text = timestamp.str().or_else(|| ts.str())?;
    OffsetDateTime::parse(&text, &Rfc3339)
        .ok()
        .map(|value| value.to_offset(UtcOffset::UTC))
}

pub(super) fn line_timestamp_ms(ts: OffsetDateTime) -> Option<i64> {
    let nanos = ts.unix_timestamp_nanos();
    i64::try_from(nanos.div_euclid(1_000_000)).ok()
}

// -------------------------------------------------------------------------
// Text measurement.
// -------------------------------------------------------------------------

/// The character length of texts joined by `\n`, and the visible text itself
/// while every part of it can be counted.
#[derive(Default)]
pub(super) struct Joined {
    chars: usize,
    parts: usize,
    visible: Visible,
}

#[derive(Default)]
pub(super) enum Visible {
    /// Only the length is known.
    #[default]
    Length,
    /// Not counted yet, and its bytes with [`HELD_PART`] for each part: at
    /// most [`HELD_BYTES`].
    Held(Vec<Box<str>>, usize),
    /// Too long to hold, so counted on arrival.
    Counted(u64),
}

/// The estimated tokens of texts, each counted alone.
pub(super) fn count_parts(parts: &[Box<str>]) -> Option<u64> {
    parts.iter().try_fold(0u64, |sum, part| {
        Some(sum.saturating_add(count_claude(part)?))
    })
}

impl Joined {
    pub(super) fn counting(on: bool) -> Self {
        Self {
            visible: if on {
                Visible::Held(Vec::new(), 0)
            } else {
                Visible::Length
            },
            ..Self::default()
        }
    }

    /// A length with no text behind it: the whole item keeps its length.
    pub(super) fn push_chars(&mut self, chars: usize) {
        self.chars += chars;
        self.parts += 1;
        self.visible = Visible::Length;
    }

    pub(super) fn push(&mut self, text: &str) {
        let visible = match std::mem::take(&mut self.visible) {
            Visible::Length => None,
            Visible::Held(mut parts, bytes) if bytes + HELD_PART + text.len() <= HELD_BYTES => {
                parts.push(text.into());
                Some(Visible::Held(parts, bytes + HELD_PART + text.len()))
            }
            Visible::Held(parts, _) => count_parts(&parts)
                .and_then(|sum| Some(sum.saturating_add(count_claude(text)?)))
                .map(Visible::Counted),
            Visible::Counted(sum) => {
                count_claude(text).map(|more| Visible::Counted(sum.saturating_add(more)))
            }
        };
        self.push_chars(text.chars().count());
        self.visible = visible.unwrap_or_default();
    }

    pub(super) fn into_visible(self) -> Visible {
        self.visible
    }

    pub(super) fn chars(&self) -> usize {
        self.chars + self.parts.saturating_sub(1)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.chars() == 0
    }
}

/// Only project the outer field on attachment lines. A duplicate is invalid,
/// distinct from a missing field for cancellation eligibility.
#[derive(Deserialize)]
pub(super) struct Rendering<'a> {
    #[serde(default, borrow)]
    pub(super) rendered: Raw<'a>,
}

pub(super) fn rendered_text(raw: Raw, mut joined: Joined) -> Option<Joined> {
    if raw.raw_len() > 256 * 1024 {
        return None;
    }
    Fragments(&mut joined, false).read(raw)?;
    Some(joined)
}

// Stream the messages and their optional block arrays into one text length.
struct Fragments<'a>(&'a mut Joined, bool);

impl Fragments<'_> {
    fn read(self, raw: Raw) -> Option<()> {
        let mut de = serde_json::Deserializer::from_str(raw.text()?);
        de.deserialize_seq(self).ok()
    }
}

impl<'de> serde::de::Visitor<'de> for Fragments<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("rendered messages or text blocks")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Self(joined, blocks) = self;
        let invalid = || serde::de::Error::custom("invalid rendering");
        let before = joined.parts;
        while let Some(raw) = seq.next_element::<Raw>()? {
            if !raw.is_object() || joined.parts >= 1024 {
                return Err(invalid());
            }
            let json = raw.text().ok_or_else(invalid)?;
            let fragment = if blocks {
                let block: BlockView = serde_json::from_str(json).map_err(|_| invalid())?;
                if block.kind.str().as_deref() != Some("text") {
                    return Err(invalid());
                }
                block.text
            } else {
                let msg: MessageView = serde_json::from_str(json).map_err(|_| invalid())?;
                if msg.content.is_array() {
                    Fragments(joined, true)
                        .read(msg.content)
                        .ok_or_else(invalid)?;
                    continue;
                }
                msg.content
            };
            let text = fragment
                .str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(invalid)?;
            joined.push(&text);
        }
        (joined.parts > before).then_some(()).ok_or_else(invalid)
    }
}

/// `ceil(chars / 4)` (the v1 token estimate over a character count).
pub(super) fn tokens_for_chars(chars: usize) -> u64 {
    chars.div_ceil(super::super::CHARS_PER_TOKEN) as u64
}

// Both block views project image fields only for images. Never run the
// duplicate-key or owned-string fallback on this projection.
#[derive(Default, Deserialize)]
#[serde(default, bound(deserialize = "'de: 'a"))]
struct ImageView<'a> {
    #[serde(rename = "type")]
    kind: Raw<'a>,
    source: Raw<'a>,
    data: Raw<'a>,
    image_url: Raw<'a>,
    url: Raw<'a>,
    detail: Raw<'a>,
}

impl<'a> Raw<'a> {
    fn quoted(self) -> Option<&'a str> {
        self.text()?.strip_prefix('"')?.strip_suffix('"')
    }

    pub(super) fn image_tokens(self, rule: ImageRule) -> u64 {
        if let ImageRule::Fallback(n) = rule {
            return n;
        }
        let fields = |raw: Raw<'a>| {
            raw.text()
                .and_then(|s| serde_json::from_str::<ImageView>(s).ok())
                .unwrap_or_default()
        };
        let block = fields(self);
        let source = fields(block.source);
        let data = if source.kind.quoted() == Some("base64") {
            source.data
        } else {
            block.data
        };
        let url = block
            .image_url
            .quoted()
            .or_else(|| fields(block.image_url).url.quoted());
        let detail = block
            .detail
            .is_present()
            .then(|| block.detail.quoted().unwrap_or(""));
        rule.tokens(data.quoted(), url, detail)
    }
}

/// Characters and image totals of a tool result or message content.
pub(super) fn content_chars_and_images(content: Raw, rule: ImageRule) -> (usize, Images) {
    let (joined, images) = content_text_and_images(content, rule, Joined::default());
    (joined.chars(), images)
}

/// [`content_chars_and_images`], adding the text to `joined`.
pub(super) fn content_text_and_images(
    content: Raw,
    rule: ImageRule,
    mut joined: Joined,
) -> (Joined, Images) {
    let mut images = Images::default();
    let blocks = match content.first_byte() {
        None | Some(b'n') => return (joined, images),
        Some(b'[') => content.elements().unwrap_or_default(),
        _ => vec![content],
    };
    for block in blocks {
        if let Some(text) = block.str() {
            joined.push(&text);
            continue;
        }
        let owned: Option<String>;
        let view = if block.is_object() {
            decode_view!(block.text().unwrap_or_default(), owned, BlockKindView)
        } else {
            None
        };
        let Some(view) = view else {
            joined.push_chars(dumps_chars(block));
            continue;
        };
        match view.kind.str().as_deref() {
            Some("image" | "input_image" | "output_image") => images.add(block.image_tokens(rule)),
            Some("text" | "input_text" | "output_text") => {
                if let Some(text) = view.text.str() {
                    joined.push(&text);
                }
            }
            _ => joined.push_chars(dumps_chars(block)),
        }
    }
    (joined, images)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BlockKindView<'a> {
    #[serde(rename = "type", borrow)]
    kind: Raw<'a>,
    #[serde(borrow)]
    text: Raw<'a>,
}

/// Length of the reference implementation's `json.dumps` of a field.
pub(super) fn dumps_chars(raw: Raw) -> usize {
    raw.value()
        .map_or(0, |value| python_json_dumps(&value).chars().count())
}

// -------------------------------------------------------------------------
// Records that are never counted, recognised before decoding.
// -------------------------------------------------------------------------

/// Claude attachment types never counted: the client's record of the system
/// prompt and tool list, and the bookkeeping for tools loaded later.
const CLAUDE_NEVER_COUNTED: [&[u8]; 2] = [b"prompt_snapshot\"", b"deferred_tools_record\""];
/// Claude Code's own copy of messages it sent, which the transcript already
/// holds. The type comes first on these lines.
const CLAUDE_REQUEST_COPY: &[u8] = b"{\"type\":\"api-request-blob\"";
/// Codex top-level record types skipped before decoding: client state and
/// token accounting.
const CODEX_NEVER_COUNTED_TYPES: [&[u8]; 2] = [b"world_state\"", b"token_usage_record\""];
/// Codex payload types never counted (reasoning text is not shown to the
/// model again; token counts are bookkeeping). `item_completed` is read: its
/// inner items split a call's output.
const CODEX_NEVER_COUNTED_PAYLOADS: [&[u8]; 2] = [b"reasoning\"", b"token_count\""];
/// The keys sit near the line start; a later key is not checked.
const PREFIX_WINDOW: usize = 512;

/// Find `needle` in the line head, at the top level: nothing before it may
/// open an object or array (quotes inside strings are escaped, so a match
/// cannot fall inside a string value).
fn top_level_key(line: &[u8], needle: &[u8]) -> Option<usize> {
    let head = &line[..line.len().min(PREFIX_WINDOW)];
    if head.first() != Some(&b'{') {
        return None;
    }
    let index = head
        .windows(needle.len())
        .position(|window| window == needle)?;
    (!head[1..index]
        .iter()
        .any(|byte| matches!(byte, b'{' | b'[')))
    .then_some(index + needle.len())
}

pub(super) fn claude_request_copy(line: &[u8]) -> bool {
    line.starts_with(CLAUDE_REQUEST_COPY)
}

pub(super) fn claude_never_counted(line: &[u8]) -> bool {
    if claude_request_copy(line) {
        return true;
    }
    let Some(after) = top_level_key(line, b"\"attachment\":{\"type\":\"") else {
        return false;
    };
    CLAUDE_NEVER_COUNTED
        .iter()
        .any(|kind| line[after..].starts_with(kind))
}

/// The same check on a decoded attachment type, for lines whose keys come in
/// another order.
pub(super) fn claude_never_counted_type(att_type: &str) -> bool {
    CLAUDE_NEVER_COUNTED
        .iter()
        .any(|kind| kind.strip_suffix(b"\"") == Some(att_type.as_bytes()))
}

/// A never-counted line that is a request's measured record.
pub(super) fn codex_usage_record(line: &[u8]) -> bool {
    top_level_key(line, b"\"type\":\"")
        .is_some_and(|after| line[after..].starts_with(CODEX_NEVER_COUNTED_TYPES[1]))
}

pub(super) fn codex_never_counted(line: &[u8]) -> bool {
    let Some(after) = top_level_key(line, b"\"type\":\"") else {
        return false;
    };
    let rest = &line[after..];
    if CODEX_NEVER_COUNTED_TYPES
        .iter()
        .any(|kind| rest.starts_with(kind))
    {
        return true;
    }
    let Some(end) = rest.iter().position(|byte| *byte == b'"') else {
        return false;
    };
    let Some(payload) = rest[end..].strip_prefix(b"\",\"payload\":{\"type\":\"".as_slice()) else {
        return false;
    };
    CODEX_NEVER_COUNTED_PAYLOADS
        .iter()
        .any(|kind| payload.starts_with(kind))
}
