//! Claude Code lines, one at a time.
//!
//! Each call handles one complete line with the file's parse state, so a
//! transcript can be read in any number of pieces with the same result as
//! one read. A result's call is looked up among calls seen earlier in the
//! file (and used once), the session id is fixed by the first lines, an
//! undated line counts on the day it is read, the client's prompt-snapshot
//! and deferred-tools records are never counted, and copied history is found
//! by its `forkedFrom` marker, else by its timestamp, not its record id.

mod charged;
use super::super::image_size::{ImageRule, Images};
use super::super::measure::{basename_stem, image_tokens, python_json_dumps, serialize_attachment};
use super::aggregate::{Day, Slot};
use super::checkpoint::{LastAssistant, ParseState};
use super::connectors;
use super::decode::{
    claude_never_counted, claude_never_counted_type, claude_request_copy, content_text_and_images,
    count_parts, decode_view, line_timestamp, line_timestamp_ms, reads_like_value, rendered_text,
    tokens_for_chars, BlockView, ClaudeLine, Joined, MessageView, PermissionView, Raw, Rendering,
    Visible,
};
use super::file::{divides, result_key, result_rows, LineSink, Source};
use super::window_start::claude::{answered, At, Reply};
use crate::composition_kinds::{
    self as kinds, Author, ClaudeAttachment, Kind, LineCtx, Part, Verdict,
};
use crate::context_counter::files::ResultFiles;
use crate::context_counter::{
    CacheChange, CallStatus, Charge, HeldText, InputTypes, Key, ResultShare, Usage, WakeReason,
    Window,
};
use crate::snapshots::claude_request_money::{claude_cache_creation, CacheCreation};
use crate::snapshots::{claude_fork_line_provenance, ClaudeForkLineProvenance};
use charged::ChargedLine;
pub(super) use charged::ClaudeCharged;
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;

/// Session identity from the first lines of a transcript.
pub(super) fn head_identity(lines: &[&str], path: &Path) -> (String, bool) {
    let mut session: Option<String> = None;
    let mut sidechain: Option<bool> = None;
    for text in lines {
        let owned: Option<String>;
        let Some(view) = decode_view!(text, owned, ClaudeLine) else {
            continue;
        };
        if session.is_none() {
            session = view.session_id.str().map(|id| id.into_owned());
        }
        if sidechain.is_none() {
            sidechain = view.is_sidechain.bool();
        }
    }
    let in_subagents_dir = path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "subagents");
    let is_sub = in_subagents_dir || sidechain == Some(true);
    let session = session.unwrap_or_else(|| basename_stem(path));
    let canonical = crate::snapshots::snapshot_source_session_id(
        crate::snapshots::SnapshotSource::ClaudeCode,
        path,
        session.clone(),
    );
    let is_sub = is_sub || canonical != session;
    (canonical, is_sub)
}

/// The main reader's verdict on a record's `forkedFrom` marker.
fn fork_provenance(marker: Raw) -> ClaudeForkLineProvenance {
    let Some(value) = marker.value() else {
        return ClaudeForkLineProvenance::None;
    };
    let record = Value::Object(serde_json::Map::from_iter([(
        "forkedFrom".to_owned(),
        value,
    )]));
    claude_fork_line_provenance(&record)
}

/// The window's numbers from a reply's `usage` object, already parsed whole.
pub(super) fn usage(value: &Value) -> Option<Usage> {
    if !value.is_object() {
        return None;
    }
    let number = |key: &str| value[key].as_u64();
    let kept = |key: &str| value["cache_creation"][key].as_u64();
    Some(charged(
        number("input_tokens"),
        number("cache_read_input_tokens"),
        number("cache_creation_input_tokens"),
        (
            kept("ephemeral_5m_input_tokens"),
            kept("ephemeral_1h_input_tokens"),
        ),
        number("output_tokens"),
        value["output_tokens_details"]["thinking_tokens"].as_u64(),
    ))
}

/// One reply's numbers as the counter takes them. A prompt is its input and
/// what it read from and wrote to the cache; without an input count there
/// is no prompt size. Cache writes follow the cost reader's own rule: a
/// stated split by lifetime wins over the flat total, and a flat total
/// alone is the 5 minute kind.
fn charged(
    input: Option<u64>,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
    (five_m, one_h): (Option<u64>, Option<u64>),
    output: Option<u64>,
    thinking: Option<u64>,
) -> Usage {
    let (five_m, one_h) = (five_m.unwrap_or(0), one_h.unwrap_or(0));
    let (five_m, one_h) = match claude_cache_creation(cache_write.unwrap_or(0), five_m, one_h) {
        CacheCreation::Split { five_m, one_h } => (five_m, one_h),
        CacheCreation::Unattributed(flat) => (flat, 0),
        CacheCreation::Contradictory => (five_m, one_h),
    };
    let types = input.map(|input| [cache_read.unwrap_or(0), one_h, five_m, input]);
    // A record that states cache writes by lifetime and zero everywhere
    // else is not a prompt size (seen where a session resumes): taken as
    // one, the next request's whole prompt would land on what just arrived.
    let no_size = |types: &InputTypes| {
        let split = types[1].saturating_add(types[2]);
        types[0] == 0 && types[3] == 0 && cache_write.unwrap_or(0) == 0 && split > 0
    };
    let types = types.filter(|types| !no_size(types));
    Usage {
        input: types.map(|types| {
            types
                .iter()
                .fold(0, |sum: u64, more| sum.saturating_add(*more))
        }),
        output,
        thinking,
    }
}

/// The user turned the call down: `permissionDecision.decision` is "reject".
pub(super) fn permission_rejected(raw: Raw) -> bool {
    let Some(text) = raw.text().filter(|_| raw.is_object()) else {
        return false;
    };
    if reads_like_value(text)
        && let Ok(view) = serde_json::from_str::<PermissionView>(text)
    {
        return view.decision.str().as_deref() == Some("reject");
    }
    raw.value()
        .is_some_and(|permission| permission["decision"] == "reject")
}

/// Claude puts a size notice near the start of a saved result preview.
fn persisted_output(content: Raw, tokens: u64) -> Option<u64> {
    let raw = content.text().unwrap_or_default();
    let head = &raw[..raw.floor_char_boundary(256)];
    if head.find("<persisted-output>").is_none_or(|at| at >= 40) {
        return None;
    }
    let full = || {
        let (_, size) = head.split_once("Output too large (")?;
        let (number, suffix) = size.split_at(size.find(|c: char| !c.is_ascii_digit() && c != '.')?);
        let (whole, tenth) = match number.split_once('.') {
            Some((whole, digits)) if digits.bytes().all(|c| c.is_ascii_digit()) => {
                (whole, u64::from(digits.bytes().next()? - b'0'))
            }
            Some(_) => return None,
            None => (number, 0),
        };
        let tenths = whole
            .parse::<u64>()
            .ok()?
            .checked_mul(10)?
            .checked_add(tenth)?;
        let unit = suffix.strip_prefix(' ').unwrap_or(suffix);
        let bytes = if unit.starts_with("KB") {
            1024
        } else if unit.starts_with("MB") {
            1024 * 1024
        } else {
            return None;
        };
        Some(tenths.checked_mul(bytes)? / 40)
    };
    Some(full().unwrap_or_default().saturating_sub(tokens))
}

// Tokens around one tool result, and around one prompt or addition.
const RESULT_FRAME: u64 = 5;
const ADDED_FRAME: u64 = 4;

/// Whether text entering `w` now is worth reading for its count. The model
/// does not matter: there is one vocabulary, the newest, and a new or unknown
/// name uses it too. The measured total bounds what a wrong guess can move.
fn weighs_text(w: Option<&mut Window>) -> bool {
    w.is_some_and(|w| w.divides_next())
}

/// The split weight an item enters with. When it stands for text still to
/// count, that text comes along for [`Window::hold_text`].
struct Weight(u64, Option<HeldText>);

impl Weight {
    fn new(text: Joined, frame: u64, images: u64, tool_search: bool) -> Self {
        let length = tokens_for_chars(text.chars());
        let (counted, held) = match text.into_visible() {
            Visible::Length => (None, None),
            Visible::Counted(tokens) => (Some(tokens.saturating_add(frame)), None),
            Visible::Held(parts, _) => {
                let held = HeldText {
                    parts,
                    frame,
                    images,
                };
                (None, Some(held))
            }
        };
        let weight = split_weight(length, counted, images, tool_search);
        Self(weight, held)
    }

    fn weigh(held: &HeldText) -> Option<u64> {
        let tokens = count_parts(&held.parts)?.saturating_add(held.frame);
        Some(split_weight(0, Some(tokens), held.images, false))
    }

    /// The weight in tokens.
    fn tokens(&self) -> u64 {
        self.0.saturating_mul(TEXT_HUNDREDTHS) / 100
    }

    /// The final weight, for an item that lands on several rows by itself.
    fn now(self) -> u64 {
        self.1.as_ref().and_then(Self::weigh).unwrap_or(self.0)
    }

    fn hold(self, w: &mut Window, key: &Key) {
        if let Some(held) = self.1 {
            w.hold_text(key, self.0, held, Self::weigh);
        }
    }
}

// Estimated tokens per text length unit. Refit after format or model changes.
const TEXT_HUNDREDTHS: u64 = 165;

// `counted` text needs no rate: only its unit changes.
fn split_weight(text: u64, counted: Option<u64>, images: u64, tool_search: bool) -> u64 {
    const TOOL_SEARCH: u128 = 67;
    let rate = u128::from(TEXT_HUNDREDTHS);
    let scale = |tokens: u128| (tokens * 100 + rate / 2) / rate;
    let text_weight = match counted {
        _ if tool_search => scale(u128::from(text) * TOOL_SEARCH),
        Some(tokens) => scale(u128::from(tokens)),
        None => u128::from(text),
    };
    let weight = text_weight + scale(u128::from(images));
    u64::try_from(weight).unwrap_or(text.saturating_add(images))
}

/// Each reply counted once per file by the money code's own key. Diagnostic
/// sizes never enter usage. Decode the full line only for known reasons.
fn cache_change(out: &mut LineSink, state: &mut ParseState, line: &[u8], message: &MessageView) {
    let Some(diagnostics) = message.diagnostics.value() else {
        return;
    };
    let reason = &diagnostics["cache_miss_reason"];
    let Some(kind) = reason
        .get("type")
        .filter(|v| v.is_string())
        .and_then(|v| CacheChange::deserialize(v).ok())
    else {
        return;
    };
    let Some(key) = crate::snapshots::claude_cache_reply(line) else {
        return;
    };
    let tokens = reason["cache_missed_input_tokens"].as_u64();
    // A missing number is final too. Later blocks never amend a saved day.
    if let Some(id) = &key {
        if !state.cache_counted.insert(id.clone()) {
            if tokens.is_some() && state.cache_numberless.remove(id) {
                out.stats.cache_ignored_late_numbers += 1;
            }
            return;
        }
        if tokens.is_none() {
            state.cache_numberless.insert(id.clone());
        }
    }
    if let Some(window) = out.counter(state, false) {
        window.cache_change(kind, tokens);
    }
    #[cfg(test)]
    {
        state.cache_credit = Some(key);
    }
}

fn skill_key(tool: &str) -> Key {
    Key("skill_file".into(), Some(tool.into()), None, None)
}

/// Only explicit, consistent evidence can name a call. Rejections and
/// ambiguous results stay in the generic Skill total.
fn skill_result(
    skill: &str,
    result: Raw,
    error: Raw,
    rejected: bool,
    labels: bool,
) -> (Option<Key>, CallStatus) {
    let result = result.value().unwrap_or_default();
    let success = result["success"].as_bool();
    let failed = error.bool() == Some(true) || success == Some(false);
    let status = if failed && !rejected {
        CallStatus::Failed
    } else {
        CallStatus::Ok
    };
    let mismatch = result.get("commandName").is_some_and(|command| {
        command
            .as_str()
            .and_then(|s| kinds::names::skill_name(s, true))
            .as_deref()
            != Some(skill)
    });
    if rejected
        || mismatch
        || (error.is_present() && error.bool().is_none())
        || (failed && success == Some(true))
        || (!failed && success != Some(true))
    {
        return (None, status);
    }
    (
        Some(skill_key(kinds::names::skill_tool(skill, labels))),
        status,
    )
}

/// Withdraws the permission the last dated line gave to a body after it.
fn take_names(out: &LineSink, state: &mut ParseState) -> bool {
    out.start_counter(&mut state.counts, false)
        .is_some_and(|(starts, _)| starts.allow_names(false))
}

/// Index an owned line and reuse any value decoded for its start.
fn start_line(
    out: &LineSink,
    state: &mut ParseState,
    (kind, text, attachment): (&str, &str, Raw),
    author: Author,
    (labels, named): (Option<bool>, bool),
    (compacted, copied): (bool, bool),
) -> Option<Value> {
    let at = out.place.as_ref().map(|place| place.at);
    let cwd = state.cwd.as_deref().map(Path::new);
    let ctx = out.ctx(state, cwd, state.has_rendered, author);
    let (starts, window) = out.start_counter(&mut state.counts, false)?;
    if copied || at.is_none() {
        // Not indexed, but a body after it still goes by its time.
    } else if compacted {
        starts.claude().open(true);
    } else if state.own_lines == 1 && window.is_some_and(|w| !w.divides_next()) {
        // Only a window read from its file's first own line has all of it.
        starts.claude().open(false);
    }
    starts.allow_names(labels.unwrap_or(named));
    let at = at.filter(|_| !copied && starts.reads_line(kind))?;
    starts
        .claude()
        .line(at, text, &ctx, labels, (kind, attachment))
}

/// Indexes the place of a request's body, which nothing else here counts.
/// It has no time of its own and goes by the line before it.
fn start_body(out: &LineSink, state: &mut ParseState, line: &[u8], named: bool) {
    const BODY: &str = "api-request-blob";
    let at = out.place.as_ref().map(|place| place.at);
    let ctx = out.ctx(state, None, state.has_rendered, Author::You);
    let Some((starts, _)) = out.start_counter(&mut state.counts, false) else {
        return;
    };
    let Some(at) = at.filter(|_| starts.reads_line(BODY)) else {
        return;
    };
    // A line not read as text gives the permission to nothing after it.
    if let Ok(text) = std::str::from_utf8(line) {
        starts.allow_names(named);
        starts
            .claude()
            .line(at, text, &ctx, None, (BODY, Raw::default()));
    }
}

/// Divides the window start its first measured reply answers.
fn start_reply(
    out: &mut LineSink,
    state: &mut ParseState,
    line: &str,
    author: Author,
    labels: bool,
) {
    let cwd = state.cwd.as_deref().map(Path::new);
    let ctx = out.ctx(state, cwd, state.has_rendered, author);
    let since = (state.counts.last()).and_then(|r| Some(r.names_since?.max(r.names_first)));
    let now = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
    let Some(record) = out.counting_record(&mut state.counts, false) else {
        return;
    };
    let (starts, Some(window)) = (&mut record.starts, record.window.as_deref_mut()) else {
        return;
    };
    if !starts.awaits_reply() {
        return;
    }
    let request = answered(line);
    let reply = Reply {
        connectors: &record.connectors,
        request: request.as_deref().unwrap_or(""),
        measured_input: 0,
        ctx,
        images: ImageRule::claude(window.model()),
        labels,
        names: since.unwrap_or(i128::MAX)..=now,
    };
    if let Some(place) = &mut out.place {
        // A request's lines are earlier in the file. One is read for its own
        // text and for the fields that cut another line's text, those once for
        // each list they cut. Twice the file so far leaves room for both.
        let mut left = 2 * place.at.offset;
        let read = |at: At| {
            left = left.checked_sub(at.len)?;
            place.read(at)
        };
        starts.replied(window, reply, read, |raw| out.names.repository_path(raw));
    }
}

pub(super) fn handle_line(out: &mut LineSink, state: &mut ParseState, line: &[u8]) {
    // Whatever makes this line return early, no body after it is named by an
    // older one: only `start_line` and `start_body` give it back.
    let named = take_names(out, state);
    if claude_never_counted(line) {
        if claude_request_copy(line) {
            start_body(out, state, line, named);
        }
        out.stats.prefix_skipped += 1;
        return;
    }
    let Ok(text) = std::str::from_utf8(line) else {
        out.bad_line(state);
        return;
    };
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !text.starts_with('{') {
        // Valid JSON that is not an object carries nothing the reader uses.
        if serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
            out.bad_line(state);
        }
        return;
    }
    let owned: Option<String>;
    let Some(view) = decode_view!(text, owned, ClaudeLine) else {
        out.bad_line(state);
        return;
    };
    // A malformed fork marker leaves the record's origin unknown: skipped.
    let fork = fork_provenance(view.forked_from);
    if fork == ClaudeForkLineProvenance::Invalid {
        out.bad_line(state);
        return;
    }
    out.stats.lines += 1;

    let ts = line_timestamp(view.timestamp, view.ts);
    let ts_secs = ts.map(|ts| ts.unix_timestamp());
    state.note_ts(ts_secs);
    let day: Day = ts.map_or(out.fallback_day, |ts| ts.date().to_julian_day());
    let line_type = view.kind.str();
    let line_type = line_type.as_deref().unwrap_or("");
    // A copy of messages already read, with its keys in another order.
    if line_type == "api-request-blob" {
        start_body(out, state, line, named);
        return;
    }

    // A branch or fork stamps each record it copies with `forkedFrom`. A
    // copy without the marker (a resume, a restored file) keeps its original
    // timestamp: a record dated before this transcript was born entered
    // context where it was first written.
    let older = matches!(
        (ts_secs, out.copied_before),
        (Some(ts), Some(before)) if ts < before
    );
    // A forked agent's file names its parent, then repeats the reply that
    // launched the agent, dated before the file.
    let ts_ms = ts.and_then(line_timestamp_ms);
    let launched = line_type == "assistant"
        && !state.request1_closed
        && state.own_lines == 1
        && ts_ms.is_some()
        && ts_ms < state.own_from
        && out.names_parent();
    let copied = fork == ClaudeForkLineProvenance::Inherited || older || launched;
    if copied {
        state.copied_lines += 1;
        // Counted only: how much of a file predates it shows on the pass line.
        if older && line_type == "assistant" {
            out.stats.reply_lines_older_than_file += 1;
        }
    } else {
        state.own_lines += 1;
    }
    let message_owned: Option<String>;
    let message: Option<MessageView> = match view.message.text() {
        Some(message_text) if view.message.is_object() => {
            decode_view!(message_text, message_owned, MessageView)
        }
        _ => None,
    };
    let synthetic = line_type == "assistant"
        && message.as_ref().and_then(|m| m.model.str()).as_deref() == Some("<synthetic>");
    let labels = out.counter_labels(state, ts);
    let window = !synthetic && out.counter(state, copied).is_some();
    if window
        && let Some(record) = out.counting_record(&mut state.counts, copied)
        && let Some(w) = record.window.as_deref_mut()
    {
        w.note_time(ts_ms);
        if line_type == "api-request-shape" {
            let known = &record.connectors;
            super::file::tool_list(w, [view.shape], labels, Source::Claude, known);
        }
    }
    if let Some(cwd) = view.cwd.str() {
        state.cwd_day = ts.map(|_| day);
        if state.cwd.as_deref() != Some(cwd.as_ref()) {
            state.cwd = Some(cwd.as_ref().into());
        }
    }

    // Keep the pair across checkpoint chunks: a linked summary belongs to
    // the boundary that already cleared residency, even far apart in time.
    let uuid = view.uuid.str();
    let parent = view.parent_uuid.str();
    let subtype = view.subtype.str();
    let timestamp = view.timestamp.str().or_else(|| view.ts.str());
    let compacted = state.compactions.observe(
        line_type,
        subtype.as_deref(),
        view.is_compact_summary.truthy(),
        uuid.as_deref(),
        parent.as_deref(),
        timestamp.as_deref(),
    );
    if compacted || line_type == "summary" {
        state.open.clear();
    }
    if compacted {
        out.stats.unanswered_calls += state.close_calls();
        let pre_tokens = view
            .compact_metadata
            .value()
            .and_then(|meta| meta["preTokens"].as_u64());
        out.compacted(state, copied, pre_tokens, ts_ms);
    }

    let author = if state.agent_author || view.is_sidechain.bool() == Some(true) {
        Author::Agent
    } else {
        Author::You
    };
    let indexed = start_line(
        out,
        state,
        (line_type, text, view.attachment),
        author,
        (ts.map(|_| labels), named),
        (compacted, copied),
    );

    let reply = window && line_type == "assistant";
    let mut new_request = false;
    let suspect;
    if line_type == "assistant" {
        state.request1_closed = true;
        let id: Option<Box<str>> = message
            .as_ref()
            .and_then(|message| message.id.str().map(|id| id.as_ref().into()));
        let counted = id.is_none()
            || match &state.last_assistant {
                LastAssistant::Sentinel => true,
                LastAssistant::Id(previous) => previous.as_deref() != id.as_deref(),
            };
        // Copied turns were requests of the session that wrote them.
        if counted && !copied {
            out.request(state);
            new_request = true;
        }
        state.last_assistant = LastAssistant::Id(id);
        if reply && counted {
            state.skill_links.clear();
        }
        suspect = out.replay.line(ts_secs.filter(|_| !copied), new_request);
        let own_from = state.own_from;
        let record = if synthetic {
            None
        } else {
            out.counting_record(&mut state.counts, copied)
        };
        let usage_value = record
            .as_ref()
            .and_then(|_| message.as_ref()?.usage.value());
        let measured = usage_value.as_ref().filter(|_| reply).and_then(usage);
        let bill = if let Some(r) = record
            && let Some(m) = &message
            && let Some(value) = usage_value
            && let Some(line) = crate::snapshots::claude_charged_line(
                m.id.str().as_deref(),
                view.request_id
                    .str()
                    .or_else(|| view.alternate_request_id.str())
                    .as_deref(),
                value,
            ) {
            let mut charges = r.claude_charged.take().unwrap_or_default();
            let admission = charges.line(line.reply.as_deref(), ts_ms, own_from, suspect);
            if counted && matches!(admission, ChargedLine::BeforeBirth) {
                out.stats.replies_before_birth += 1;
            }
            if charges.has_reply() {
                r.claude_charged = Some(charges);
            }
            Some((
                admission,
                Charge {
                    types: line.types,
                    output: line.output,
                    thinking: line.thinking,
                    at: ts_ms,
                    done: m.stop_reason.str().is_some(),
                },
            ))
        } else {
            None
        };
        if reply && let Some(w) = out.counter(state, copied) {
            if counted {
                let model = message.as_ref().and_then(|m| m.model.str());
                w.reply_starts(ts_ms, model.as_deref());
            }
            if suspect {
                w.suspect_request();
            }
            if let Some(usage) = measured {
                match bill {
                    Some((ChargedLine::First, charge)) => {
                        w.measured_with_charge(usage, Some(charge))
                    }
                    Some((ChargedLine::Later, charge)) => {
                        w.measured(usage);
                        w.recharged(charge);
                    }
                    Some((ChargedLine::BeforeBirth, _)) => {
                        w.repeated();
                        w.measured(usage);
                    }
                    Some((ChargedLine::No, _)) | None => {
                        // A declined usage line may hide a distinct request,
                        // even under the same message ID.
                        w.lost_interval();
                        w.measured(usage);
                    }
                }
            }
            start_reply(out, state, text, author, labels);
        }
    } else {
        suspect = out.replay.line(ts_secs.filter(|_| !copied), false);
    }
    if suspect {
        out.stats.replay_suspect_requests += 1;
    }
    if reply && let Some(message) = &message {
        cache_change(out, state, line, message);
    }
    let cwd = state.cwd.clone();
    let ctx = out.ctx(
        state,
        cwd.as_deref().map(Path::new),
        state.has_rendered,
        author,
    );

    let blocks: Vec<Raw> = message
        .as_ref()
        .and_then(|message| message.content.elements())
        .unwrap_or_default();
    let mut has_result = false;
    // Keep reply items in block order. Open calls before handling any results.
    for block in &blocks {
        let Some(block_text) = block.text() else {
            continue;
        };
        let block_owned: Option<String>;
        let Some(block) = decode_view!(block_text, block_owned, BlockView) else {
            continue;
        };
        match block.kind.str().as_deref() {
            Some("text") if reply => {
                if let Some(w) = out.counter(state, copied)
                    && let Some(text) = block.text.str()
                {
                    let key = Key::part("reply_text");
                    w.reply_item(key, tokens_for_chars(text.chars().count()));
                }
                continue;
            }
            Some("tool_use") => {}
            Some("tool_result") => {
                has_result = true;
                continue;
            }
            _ => continue,
        }
        let id = block.id.str();
        if id.is_none() && !reply {
            continue;
        }
        let name = block.name.str();
        let name = name.as_deref().unwrap_or("");
        let input = block.input.value().unwrap_or(Value::Null);
        let (class, command) = if window && name == "Bash" {
            kinds::claude_bash_named(&ctx, &input)
        } else {
            let known = out.counting_record(&mut state.counts, copied);
            let named = known
                .filter(|_| labels)
                .and_then(|record| connectors::tool(&[&record.connectors], name));
            let name = named.as_deref().unwrap_or(name);
            (kinds::claude_tool(&ctx, name, &input), None)
        };
        if reply && let Some(w) = out.counter(state, copied) {
            let mut key = result_key(&class, labels, command.clone(), 0);
            key.0 = "tool_call_text".into();
            key.3 = None;
            let chars =
                name.chars().count() + block.input.text().unwrap_or_default().chars().count();
            w.reply_item(key, tokens_for_chars(chars));
        }
        let Some(id) = id else { continue };
        if (copied || synthetic || (window && !reply))
            && state
                .open_calls
                .get(id.as_ref())
                .is_some_and(|c| c.skill.is_some())
        {
            continue;
        }
        if reply {
            state.skill_links.remove(id.as_ref());
        }
        state.open_call(id.as_ref().into(), class, labels, ts_secs.map(|_| day));
        if reply
            && name == "Skill"
            && let Some(call) = state.open_calls.get_mut(id.as_ref())
        {
            call.skill = Some(
                input["skill"]
                    .as_str()
                    .and_then(|s| kinds::names::skill_name(s, labels))
                    .unwrap_or_else(|| "Skill".into()),
            );
        }
        if let Some(command) = command
            && let Some(call) = state.open_calls.get_mut(id.as_ref())
        {
            call.command = Some(command);
        }
    }

    if line_type == "attachment" {
        let fields = (view.attachment, text, indexed, labels);
        attachment(out, state, &ctx, fields, day, ts_secs, copied);
        return;
    }

    // The carrying request is still ahead. Estimate with the current window model.
    let rule = ImageRule::claude(out.counter(state, copied).and_then(|w| w.model()));
    let counting = window && weighs_text(out.counter(state, copied));
    // Beside a result, a line's own text enters no row.
    let mut user_text = Joined::counting(counting && !has_result);
    let content_is_string = message
        .as_ref()
        .is_some_and(|message| message.content.str().is_some());
    for raw_block in &blocks {
        let Some(block_text) = raw_block.text() else {
            continue;
        };
        let block_owned: Option<String>;
        let Some(block) = decode_view!(block_text, block_owned, BlockView) else {
            continue;
        };
        match block.kind.str().as_deref().unwrap_or("") {
            "tool_result" => {
                // A result whose call is not in the file: the classifier's
                // class for a call with no name.
                let id = block.tool_use_id.str();
                let (call, command, origin_labels, skill, called) = id
                    .as_deref()
                    .filter(|id| {
                        window || state.open_calls.get(*id).is_none_or(|c| c.skill.is_none())
                    })
                    .and_then(|id| state.open_calls.remove(id))
                    .map(|call| (call.class, call.command, call.labels, call.skill, call.day))
                    .unwrap_or_else(|| {
                        (
                            kinds::claude_tool(&ctx, "", &Value::Null),
                            None,
                            false,
                            None,
                            None,
                        )
                    });
                // The definitions a search loads are not in its text.
                let search = call.tool.as_str() == "ToolSearch";
                let visible = Joined::counting(counting && !search);
                let (visible, images) = content_text_and_images(block.content, rule, visible);
                let tokens = tokens_for_chars(visible.chars());
                let lines = Some(visible.lines());
                // Not failed: the user turned the call down (second form: typed).
                let rejected = permission_rejected(view.permission_decision)
                    || view.tool_use_result.text() == Some(r#""User rejected tool use""#);
                let allowed =
                    labels && origin_labels && !rejected && block.is_error.bool() != Some(true);
                let counted = window && out.counter(state, copied).is_some();
                let mut files = Vec::new();
                // Split over the call's shares (a command's segments, a read
                // of several files).
                let cells =
                    kinds::cell_parts(&call, &[], tokens, lines, |_, share, size, first| {
                        if counted
                            && let Some(name) =
                                out.file_share(share.part, share.file.as_deref(), allowed)
                        {
                            let file = (name, size, u64::from(first));
                            files.push((share.part, share.command.clone(), file));
                        }
                    });
                if window {
                    // Claude Code leaves `is_error` off a result that did not fail.
                    let status = match block.is_error.bool() {
                        Some(true) if !rejected => CallStatus::Failed,
                        _ => CallStatus::Ok,
                    };
                    let key = result_key(&call, labels && origin_labels, command, images.count);
                    let hidden = persisted_output(block.content, tokens);
                    let weight = Weight::new(visible, RESULT_FRAME, images.tokens, search);
                    let (named, status) = if let (Some(skill), Some(id)) = (skill, id) {
                        let (named, status) = skill_result(
                            &skill,
                            view.tool_use_result,
                            block.is_error,
                            rejected,
                            labels && origin_labels,
                        );
                        if status == CallStatus::Ok
                            && let Some(Key(_, Some(tool), ..)) = &named
                        {
                            state.skill_links.insert(id.as_ref().into(), tool.clone());
                        }
                        (named, status)
                    } else {
                        (None, status)
                    };
                    if let Some(w) = out.counter(state, copied) {
                        // Only the text is divided. An image stays with the call.
                        let image = Weight(split_weight(0, None, images.tokens, false), None);
                        let whole = weight.tokens();
                        let text = whole.saturating_sub(image.tokens());
                        // Several rows divide the step, so the text is weighed.
                        let (weight, held) = if divides(&call) {
                            (weight.now(), None)
                        } else {
                            (weight.0, Some(weight))
                        };
                        let sizes = [tokens, weight.saturating_sub(image.0), text];
                        let mut rows = result_rows(&call, key.clone(), lines, sizes, files);
                        rows[0].length = rows[0].length.saturating_add(images.tokens);
                        rows[0].weight = rows[0].weight.saturating_add(image.0);
                        rows[0].tokens = rows[0].tokens.saturating_add(image.tokens());
                        for row in rows.iter().filter(|row| row.beside) {
                            w.beside(&row.key);
                        }
                        let shares = rows.into_iter().map(|row| ResultShare {
                            key: row.key,
                            length: row.length,
                            weight: row.weight,
                            tokens: row.tokens,
                            whole,
                            main: row.main,
                            // An image is none of a file's text.
                            files: (!row.files.is_empty()).then_some(ResultFiles {
                                weight: row.weight,
                                overhead: if row.main { image.0 } else { 0 },
                                files: row.files,
                            }),
                        });
                        w.tool_result_weighted(named, shares, status, hidden, false, images.count);
                        if let Some(weight) = held {
                            weight.hold(w, &key);
                        }
                    }
                }
                out.result(
                    state, day, called, &call, cells, ts_secs, copied, &ctx, images,
                );
            }
            "image" => {
                if let Verdict::Count { kind, part } = kinds::image(&ctx, None) {
                    let slot = Slot::plain(kind, part);
                    let tokens = raw_block.image_tokens(rule);
                    if window && let Some(w) = out.counter(state, copied) {
                        let weight = split_weight(0, None, tokens, false);
                        w.entered_weighted(Key::part(part.as_str()), tokens, weight);
                    }
                    out.composition(state, day, slot, tokens, 1, None, ts_secs, copied);
                }
            }
            "text" if !reply => {
                if let Some(text) = block.text.str() {
                    user_text.push(&text);
                }
            }
            _ => {}
        }
    }

    // A user record's own text (prompts, notifications, summaries): the
    // classifier decides.
    if line_type == "user" && !has_result && (content_is_string || !user_text.is_empty()) {
        if let Some(line_value) = indexed.or_else(|| serde_json::from_str(text).ok()) {
            if let Verdict::Count { kind, part } = kinds::claude_user_text(&ctx, &line_value) {
                if let Some(content) = message.as_ref().and_then(|message| message.content.str()) {
                    user_text = Joined::counting(counting);
                    user_text.push(&content);
                }
                let slot = Slot::plain(kind, part);
                let mut tokens = tokens_for_chars(user_text.chars());
                // The app's reminders in front of a message are their own item.
                let divided = part != Part::StartNotMeasured
                    && kinds::claude_behind_reminders(&line_value).is_some();
                if divided {
                    let mut reminders = Joined::counting(counting);
                    user_text = Joined::counting(counting);
                    for text in kinds::message_texts(&line_value["message"]["content"]) {
                        let (front, behind) = kinds::split_reminders(text);
                        if !front.is_empty() {
                            reminders.push(front);
                        }
                        if !behind.is_empty() {
                            user_text.push(behind);
                        }
                    }
                    let lengths = [reminders.chars() as u64, user_text.chars() as u64];
                    let shares = kinds::split_tokens(tokens, &lengths);
                    let key = Key::part(Part::Reminders.as_str());
                    let weight = Weight::new(reminders, 0, 0, false);
                    entered(out, state, copied, key, shares[0], weight);
                    let slot = Slot::plain(Kind::AutomaticAdditions, Part::Reminders);
                    out.composition(state, day, slot, shares[0], 0, None, ts_secs, copied);
                    tokens = shares[1];
                }
                let weight = Weight::new(user_text, ADDED_FRAME, 0, false);
                let linked = if window
                    && line_value["isMeta"] == true
                    && !view.is_compact_summary.truthy()
                {
                    match line_value.get("sourceToolUseID") {
                        Some(id) => id.as_str().and_then(|id| state.skill_links.remove(id)),
                        // Loaded without a call: only its folder can name it.
                        None if part == Part::SkillFile => {
                            kinds::claude_loaded_skill(&ctx, &line_value)
                        }
                        None => None,
                    }
                } else {
                    None
                };
                let key = match linked {
                    Some(tool) => skill_key(kinds::names::skill_tool(&tool, labels)),
                    None => Key::part(part.as_str()),
                };
                if let Some(w) = out.counter(state, copied) {
                    let part = if divided { Part::Reminders } else { part };
                    arrival(w, part, &line_value, &line_value["message"]["content"]);
                }
                entered(out, state, copied, key, tokens, weight);
                out.composition(state, day, slot, tokens, 0, None, ts_secs, copied);
            }
        }
    }
}

/// Only metadata on the receiving item can establish who sent it.
fn arrival(w: &mut Window, part: Part, item: &Value, content: &Value) {
    let origin = &item["origin"];
    match origin["kind"].as_str() {
        Some(kinds::CLAUDE_FROM_SESSION) => w.arrived(WakeReason::OtherSession),
        Some("task-notification") if origin["producer"] == "session-task" => {
            let text = kinds::message_texts(content).next();
            if part == Part::BackgroundReports && text.is_some_and(command_notice) {
                w.arrived(WakeReason::BackgroundCommand);
            }
        }
        Some("human") => w.arrived(WakeReason::User),
        None if matches!(part, Part::ByYou | Part::ByAgent) && item["humanTurn"] == true => {
            w.arrived(WakeReason::User);
        }
        _ => {}
    }
}

/// A task notice can also be an agent's answer. Check only the outer
/// status and summary, never a quotation in the output.
fn command_notice(text: &str) -> bool {
    let mut lines = text.lines();
    lines.next() == Some("<task-notification>")
        && [
            ("<task-id>", "</task-id>"),
            ("<tool-use-id>", "</tool-use-id>"),
            ("<output-file>", "</output-file>"),
        ]
        .into_iter()
        .all(|(open, close)| {
            lines
                .next()
                .and_then(|line| line.strip_prefix(open)?.strip_suffix(close))
                .is_some_and(|value| !value.is_empty() && !value.contains('<'))
        })
        && matches!(
            lines.next(),
            Some(
                "<status>completed</status>"
                    | "<status>failed</status>"
                    | "<status>killed</status>"
                    | "<status>stopped</status>"
            )
        )
        && lines
            .next()
            .is_some_and(|line| line.starts_with("<summary>Background command "))
}

fn entered(
    out: &mut LineSink,
    state: &mut ParseState,
    copied: bool,
    key: Key,
    tokens: u64,
    weight: Weight,
) {
    if let Some(w) = out.counter(state, copied) {
        w.entered_weighted(key.clone(), tokens, weight.0);
        weight.hold(w, &key);
    }
}

fn attachment(
    out: &mut LineSink,
    state: &mut ParseState,
    ctx: &LineCtx,
    (raw, line, indexed, labels): (Raw, &str, Option<Value>, bool),
    day: Day,
    ts: Option<i64>,
    copied: bool,
) {
    let att = if raw.is_present() {
        indexed.or_else(|| raw.value()).unwrap_or(Value::Null)
    } else {
        Value::Object(Default::default())
    };
    let att_type = att.get("type").and_then(Value::as_str).unwrap_or("");
    if claude_never_counted_type(att_type) {
        out.stats.prefix_skipped += 1;
        return;
    }
    let filename = att.get("filename").and_then(Value::as_str);
    let has_rendered = att.get("rendered").is_some();
    if has_rendered {
        state.has_rendered = true;
    }
    // An instructions attachment's first `files[]` type, or a queued
    // command's `commandMode` (a typed prompt or a background report).
    let file_type = att
        .get("files")
        .and_then(Value::as_array)
        .and_then(|files| files.first())
        .and_then(|file| file.get("type"))
        .or_else(|| att.get("commandMode"))
        .and_then(Value::as_str);
    let facts = ClaudeAttachment {
        att_type,
        file_type,
        has_rendered,
    };
    // A measured opening can establish the file format even when it owns the weight.
    let outer = serde_json::from_str::<Rendering>(line).ok();
    if labels
        && att_type == "mcp_instructions_delta"
        && connectors::written_by(outer.as_ref().and_then(|v| v.version.str()).as_deref())
        && let Some(record) = out.counting_record(&mut state.counts, copied)
    {
        record.connectors.learn(&att);
    }
    let counting = weighs_text(out.counter(state, copied));
    let rendered = outer
        .as_ref()
        .and_then(|v| rendered_text(v.rendered, Joined::counting(counting)));
    state.has_outer_rendering |= !copied && rendered.is_some();
    let cancelled = state.has_outer_rendering
        && !copied
        && outer.is_some_and(|v| !v.rendered.is_present())
        && att_type == "hook_cancelled"
        && att["command"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
        && att.as_object().is_some_and(|fields| {
            fields.iter().all(|(key, value)| match key.as_str() {
                "type" | "command" | "hookName" | "hookEvent" | "toolUseID" => value.is_string(),
                "durationMs" | "timeoutMs" => value.is_number(),
                "timedOut" => value.is_boolean(),
                _ => false,
            })
        });
    let ctx = out.ctx(state, ctx.cwd, state.has_rendered || cancelled, ctx.author);
    match kinds::claude_attachment(&ctx, &facts) {
        Verdict::Count { kind, part } => {
            let mut images = Images::default();
            // Only a rendering is text the model saw. Fields keep their length.
            let visible = if att_type == "queued_command"
                && let Some(blocks) = att["prompt"].as_array()
            {
                let rule = ImageRule::claude(out.counter(state, copied).and_then(|w| w.model()));
                let mut joined = Joined::default();
                for block in blocks {
                    // Rendered text replaces the prompt text. Each image still counts once.
                    match (block["type"].as_str(), block["text"].as_str()) {
                        (Some("image"), _) => images.add(image_tokens(block, rule)),
                        (Some("text"), Some(text)) if rendered.is_none() => joined.push(text),
                        _ => {}
                    }
                }
                rendered.unwrap_or(joined)
            } else {
                rendered.unwrap_or_else(|| {
                    let mut fields = Joined::default();
                    fields.push_chars(serialize_attachment(&att).chars().count());
                    fields
                })
            };
            let text = tokens_for_chars(visible.chars());
            let tokens = text.saturating_add(images.tokens);
            let weight = Weight::new(visible, ADDED_FRAME, images.tokens, false);
            if att_type == "instructions" {
                if let Some(shares) = instruction_shares(&ctx, &att, &facts) {
                    let weights: Vec<u64> = shares.iter().map(|(_, _, weight)| *weight).collect();
                    for (((kind, part, _), tokens), weight) in shares
                        .into_iter()
                        .zip(kinds::split_tokens(tokens, &weights))
                        .zip(kinds::split_tokens(weight.now(), &weights))
                    {
                        let slot = Slot::plain(kind, part);
                        let key = Key::part(part.as_str());
                        entered(out, state, copied, key, tokens, Weight(weight, None));
                        out.composition(state, day, slot, tokens, 0, None, ts, copied);
                    }
                    return;
                }
            }
            if att_type == "queued_command"
                && let Some(w) = out.counter(state, copied)
            {
                arrival(w, part, &att, &att["prompt"]);
            }
            // Only files read are listed (the top-file parts); a mentioned
            // or changed file is context, not a read. A line without a time
            // names none.
            let file = filename.filter(|_| kind == Kind::FilesRead && ts.is_some());
            let slot = Slot::plain(kind, part);
            let key = Key::part(part.as_str());
            entered(out, state, copied, key, tokens, weight);
            out.composition(state, day, slot, tokens, images.count, file, ts, copied);
        }
        Verdict::Skip(_) => out.stats.classifier_skipped += 1,
    }
}

/// An instructions attachment's `files[]` entries, each classified with its
/// own `type` (project instructions and auto-memory reload together) and
/// weighted by its size; equal parts merge. `None` when it lists at most one
/// kind of entry (the attachment counts whole).
fn instruction_shares(
    ctx: &LineCtx,
    att: &Value,
    facts: &ClaudeAttachment,
) -> Option<Vec<(Kind, Part, u64)>> {
    let files = att.get("files")?.as_array()?;
    let mut shares: Vec<(Kind, Part, u64)> = Vec::new();
    for entry in files {
        let entry_facts = ClaudeAttachment {
            file_type: entry.get("type").and_then(Value::as_str),
            ..*facts
        };
        let Verdict::Count { kind, part } = kinds::claude_attachment(ctx, &entry_facts) else {
            continue;
        };
        let weight = python_json_dumps(entry).chars().count() as u64;
        match shares
            .iter_mut()
            .find(|(known, known_part, _)| (*known, *known_part) == (kind, part))
        {
            Some((_, _, total)) => *total += weight,
            None => shares.push((kind, part, weight)),
        }
    }
    (shares.len() > 1).then_some(shares)
}
