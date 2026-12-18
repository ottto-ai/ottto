//! Claude Code lines, one at a time.
//!
//! Each call handles one complete line with the file's parse state, so a
//! transcript can be read in any number of pieces with the same result as
//! one read. A result's call is looked up among calls seen earlier in the
//! file (and used once), the session id is fixed by the first lines, an
//! undated line counts on the day it is read, the client's prompt-snapshot
//! and deferred-tools records are never counted, and copied history is found
//! by its `forkedFrom` marker, else by its timestamp, not its record id.

use super::super::measure::{basename_stem, python_json_dumps, serialize_attachment};
use super::super::IMAGE_NOMINAL_TOKENS;
use super::aggregate::{Day, Slot};
use super::checkpoint::{LastAssistant, ParseState};
use super::decode::{
    claude_never_counted, claude_never_counted_type, content_chars_and_images, decode_view,
    line_timestamp, line_timestamp_ms, tokens_for_chars, BlockView, ClaudeLine, Joined,
    MessageView, Raw, ToolView,
};
use super::file::{result_key, LineSink};
use crate::composition_kinds::{
    self as kinds, Author, ClaudeAttachment, Kind, LineCtx, Part, Verdict,
};
use crate::context_counter::{CallStatus, Key, Usage};
use crate::snapshots::{claude_fork_line_provenance, ClaudeForkLineProvenance};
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

fn usage(raw: Raw) -> Option<Usage> {
    let value = raw.value().filter(Value::is_object)?;
    let number = |key: &str| value[key].as_u64();
    let cache_read = number("cache_read_input_tokens");
    let cache_write = number("cache_creation_input_tokens");
    let cached = u64::saturating_add(cache_read.unwrap_or(0), cache_write.unwrap_or(0));
    Some(Usage {
        input: number("input_tokens").map(|tokens| tokens.saturating_add(cached)),
        output: number("output_tokens"),
        thinking: value["output_tokens_details"]["thinking_tokens"].as_u64(),
    })
}

fn tool_list(raw: Raw, labels: bool) -> Option<Vec<(Box<str>, u64)>> {
    let owned;
    let shape = decode_view!(raw.text()?, owned, ToolView)?;
    let mut list = Vec::new();
    for element in shape.tools.elements()? {
        let text = element.text()?;
        let tool_owned;
        let Some(tool) = decode_view!(text, tool_owned, ToolView) else {
            continue;
        };
        if tool.defer_loading.bool() == Some(true) {
            continue;
        }
        let name = tool.name.str().unwrap_or_default();
        let name: Box<str> = match kinds::split_mcp_name(&name) {
            Some((server, tool)) if crate::hex::is_uuid(server) => {
                kinds::names::connector_name(tool, tool)
            }
            _ => name.as_ref().into(),
        };
        list.push((
            kinds::names::visible(&name, labels),
            tokens_for_chars(text.chars().count()),
        ));
    }
    Some(list)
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

/// Handle one Claude Code line.
pub(super) fn handle_line(out: &mut LineSink, state: &mut ParseState, line: &[u8]) {
    if claude_never_counted(line) {
        out.stats.prefix_skipped += 1;
        return;
    }
    let Ok(text) = std::str::from_utf8(line) else {
        out.stats.bad_lines += 1;
        return;
    };
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !text.starts_with('{') {
        // Valid JSON that is not an object carries nothing the reader uses.
        if serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
            out.stats.bad_lines += 1;
        }
        return;
    }
    let owned: Option<String>;
    let Some(view) = decode_view!(text, owned, ClaudeLine) else {
        out.stats.bad_lines += 1;
        return;
    };
    // A malformed fork marker leaves the record's origin unknown: skipped.
    let fork = fork_provenance(view.forked_from);
    if fork == ClaudeForkLineProvenance::Invalid {
        out.stats.bad_lines += 1;
        return;
    }
    out.stats.lines += 1;

    let ts = line_timestamp(view.timestamp, view.ts);
    let ts_secs = ts.map(|ts| ts.unix_timestamp());
    state.note_ts(ts_secs);
    let day: Day = ts.map_or(out.fallback_day, |ts| ts.date().to_julian_day());
    let line_type = view.kind.str();
    let line_type = line_type.as_deref().unwrap_or("");

    // A branch or fork stamps each record it copies with `forkedFrom`. A
    // copy without the marker (a resume, a restored file) keeps its original
    // timestamp: a record dated before this transcript was born entered
    // context where it was first written.
    let copied = fork == ClaudeForkLineProvenance::Inherited
        || matches!(
            (ts_secs, out.copied_before),
            (Some(ts), Some(before)) if ts < before
        );
    if copied {
        state.copied_lines += 1;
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
    let labels = out.counter_labels(state);
    let window =
        !synthetic && line_type != "api-request-blob" && out.counter(state, copied).is_some();
    let ts_ms = ts.and_then(line_timestamp_ms);
    if window && let Some(w) = out.counter(state, copied) {
        w.note_time(ts_ms);
        if line_type == "api-request-shape"
            && let Some(list) = tool_list(view.shape, labels)
        {
            w.tool_list(list);
        }
    }
    if let Some(cwd) = view.cwd.str() {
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

    let reply = window && line_type == "assistant";
    let mut new_request = false;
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
        if reply && let Some(w) = out.counter(state, copied) {
            if counted {
                let model = message.as_ref().and_then(|m| m.model.str());
                w.reply_starts(ts_ms, model.as_deref());
            }
            if let Some(usage) = message.as_ref().and_then(|m| usage(m.usage)) {
                w.measured(usage);
            }
        }
    }

    if out.replay.line(ts_secs.filter(|_| !copied), new_request) {
        out.stats.replay_suspect_requests += 1;
        if reply {
            out.suspect_request(state, copied);
        }
    }
    let author = if state.agent_author || view.is_sidechain.bool() == Some(true) {
        Author::Agent
    } else {
        Author::You
    };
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
            _ => continue,
        }
        let id = block.id.str();
        if id.is_none() && !reply {
            continue;
        }
        let name = block.name.str();
        let name = name.as_deref().unwrap_or("");
        let input = block.input.value().unwrap_or(Value::Null);
        let class = kinds::claude_tool(&ctx, name, &input);
        let command = if window && name == "Bash" {
            input["command"].as_str().map(kinds::names::command_name)
        } else {
            None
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
        state.open_call(id.as_ref().into(), class);
        if let Some(command) = command
            && let Some(call) = state.open_calls.get_mut(id.as_ref())
        {
            call.command = Some(command);
        }
    }

    if line_type == "attachment" {
        attachment(out, state, &ctx, view.attachment, day, ts_secs, copied);
        return;
    }

    let mut user_text = Joined::default();
    let mut has_result = false;
    let content_is_string = message
        .as_ref()
        .is_some_and(|message| message.content.str().is_some());
    for block in &blocks {
        let Some(block_text) = block.text() else {
            continue;
        };
        let block_owned: Option<String>;
        let Some(block) = decode_view!(block_text, block_owned, BlockView) else {
            continue;
        };
        match block.kind.str().as_deref().unwrap_or("") {
            "tool_result" => {
                has_result = true;
                // A result whose call is not in the file: the classifier's
                // class for a call with no name.
                let (call, command) = block
                    .tool_use_id
                    .str()
                    .and_then(|id| state.open_calls.remove(id.as_ref()))
                    .map(|call| (call.class, call.command))
                    .unwrap_or_else(|| (kinds::claude_tool(&ctx, "", &Value::Null), None));
                let (chars, images) = content_chars_and_images(block.content);
                let tokens = tokens_for_chars(chars);
                // Split over the call's shares (a command's segments, a read
                // of several files).
                let cells = kinds::codex_cell(&call, &[], tokens);
                if window && let Some(w) = out.counter(state, copied) {
                    // Not failed: the user turned the call down (second form: typed).
                    let rejected = view
                        .permission_decision
                        .value()
                        .is_some_and(|permission| permission["decision"] == "reject")
                        || view.tool_use_result.text() == Some(r#""User rejected tool use""#);
                    // Claude Code leaves `is_error` off a result that did not fail.
                    let status = match block.is_error.bool() {
                        Some(true) if !rejected => CallStatus::Failed,
                        _ => CallStatus::Ok,
                    };
                    let key = result_key(&call, labels, command, images);
                    w.tool_result(
                        [(key, tokens + images * IMAGE_NOMINAL_TOKENS)],
                        status,
                        persisted_output(block.content, tokens),
                        false,
                        images,
                    );
                }
                out.result(state, day, &call, cells, ts_secs, copied);
                if images > 0 {
                    if let Verdict::Count { kind, part } = kinds::image(&ctx, Some(&call)) {
                        let tokens = images * IMAGE_NOMINAL_TOKENS;
                        let slot = Slot::new(kind, part, call.tool.as_str());
                        out.composition(state, day, slot, tokens, images, None, ts_secs, copied);
                        if !copied {
                            out.tool(
                                day,
                                call.tool.as_str(),
                                call.kind,
                                &state.session,
                                tokens,
                                false,
                            );
                        }
                    }
                }
            }
            "image" => {
                if let Verdict::Count { kind, part } = kinds::image(&ctx, None) {
                    let slot = Slot::plain(kind, part);
                    if window && let Some(w) = out.counter(state, copied) {
                        w.entered(Key::part(part.as_str()), IMAGE_NOMINAL_TOKENS);
                    }
                    out.composition(
                        state,
                        day,
                        slot,
                        IMAGE_NOMINAL_TOKENS,
                        1,
                        None,
                        ts_secs,
                        copied,
                    );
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
        if let Ok(line_value) = serde_json::from_str::<Value>(text) {
            if let Verdict::Count { kind, part } = kinds::claude_user_text(&ctx, &line_value) {
                let chars = match message.as_ref().and_then(|message| message.content.str()) {
                    Some(content) => content.chars().count(),
                    None => user_text.chars(),
                };
                let slot = Slot::plain(kind, part);
                out.record(
                    state,
                    day,
                    slot,
                    tokens_for_chars(chars),
                    0,
                    None,
                    ts_secs,
                    copied,
                );
            }
        }
    }
}

fn attachment(
    out: &mut LineSink,
    state: &mut ParseState,
    ctx: &LineCtx,
    raw: Raw,
    day: Day,
    ts: Option<i64>,
    copied: bool,
) {
    let att = if raw.is_present() {
        raw.value().unwrap_or(Value::Null)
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
    // This line may be the file's first with `rendered` text.
    let ctx = out.ctx(state, ctx.cwd, state.has_rendered, ctx.author);
    match kinds::claude_attachment(&ctx, &facts) {
        Verdict::Count { kind, part } => {
            let text = serialize_attachment(&att);
            let tokens = tokens_for_chars(text.chars().count());
            if att_type == "instructions" {
                if let Some(shares) = instruction_shares(&ctx, &att, &facts) {
                    let weights: Vec<u64> = shares.iter().map(|(_, _, weight)| *weight).collect();
                    for ((kind, part, _), tokens) in shares
                        .into_iter()
                        .zip(kinds::split_tokens(tokens, &weights))
                    {
                        let slot = Slot::plain(kind, part);
                        out.record(state, day, slot, tokens, 0, None, ts, copied);
                    }
                    return;
                }
            }
            // Only files read are listed (the top-file parts); a mentioned
            // or changed file is context, not a read.
            let file = filename.filter(|_| kind == Kind::FilesRead);
            let slot = Slot::plain(kind, part);
            out.record(state, day, slot, tokens, 0, file, ts, copied);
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
