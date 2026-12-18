//! Codex lines, one at a time.
//!
//! Resumable like the Claude handler. The inner items Codex writes while a
//! call runs (`item_completed`: commands with their parsed reads, add-on
//! calls, web searches) are kept with the open call and handed to the
//! classifier with the call's output.
//! A compaction checkpoint ends the previous window and enters the measured
//! replacement history, classifying retained messages by content.

use super::super::codex::codex_mcp_result_text_and_images;
use super::super::measure::{basename_stem, estimate_text_tokens, python_json_dumps};
use super::super::IMAGE_NOMINAL_TOKENS;
use super::aggregate::{Day, Slot};
use super::checkpoint::{CopiedMode, ParseState, SavedItem};
use super::decode::{
    codex_never_counted, codex_usage_record, content_chars_and_images, decode_view, line_timestamp,
    line_timestamp_ms, output_chars_and_images, tokens_for_chars, BlockView, CodexLine,
    CodexPayload, CodexWindowView, ItemView, ItemWindowView, Joined, Raw, SessionMetaView,
    ToolView,
};
use super::file::{result_key, LineSink};
use crate::composition_kinds::{
    self as kinds, Author, ContentLabel, InnerItem, Kind, LineCtx, ParsedCommand, Part, Verdict,
};
use crate::context_counter::{CallStatus, Key, Usage, Window};
use serde_json::Value;
use std::borrow::Cow;
use std::path::Path;

/// Session identity and copied-history mode from the first `session_meta`
/// record (as the session sink reads it).
pub(super) struct HeadIdentity {
    pub(super) session: String,
    pub(super) copied: CopiedMode,
    pub(super) agent_author: bool,
    pub(super) cwd: Option<String>,
    /// This thread's own agent path, when the session has one.
    pub(super) agent_path: Option<String>,
}

pub(super) fn head_identity(lines: &[&str], path: &Path) -> HeadIdentity {
    for text in lines {
        let owned: Option<String>;
        let Some(view) = decode_view!(text, owned, CodexLine) else {
            continue;
        };
        if view.kind.str().as_deref() != Some("session_meta") {
            continue;
        }
        let Some(meta_text) = view.payload.text() else {
            break;
        };
        let meta_owned: Option<String>;
        let meta = if view.payload.is_object() {
            decode_view!(meta_text, meta_owned, SessionMetaView)
        } else {
            None
        };
        let Some(meta) = meta else {
            break;
        };
        let session = meta
            .id
            .str()
            .or_else(|| meta.session_id.str())
            .map(Cow::into_owned)
            .unwrap_or_else(|| basename_stem(path));
        let thread_source = meta.thread_source.str();
        let thread_source = thread_source.as_deref();
        let is_subagent = thread_source == Some("subagent")
            || meta
                .source
                .value()
                .and_then(|source| {
                    source
                        .as_object()
                        .map(|source| source.contains_key("subagent"))
                })
                .unwrap_or(false);
        let forked = meta
            .forked_from_id
            .str()
            .is_some_and(|id| !id.trim().is_empty());
        let history_base = meta.history_base.is_present() && !meta.history_base.is_null();
        let start = meta.subagent_history_start_ordinal.u64();
        let copied =
            if thread_source == Some("agent_created_thread") || (start.is_none() && history_base) {
                // Inherited history stays outside the file.
                CopiedMode::Own
            } else if let Some(start) = start {
                CopiedMode::BeforeOrdinal(start)
            } else if !forked {
                CopiedMode::Own
            } else if !is_subagent {
                CopiedMode::Excluded
            } else {
                CopiedMode::UntilTrigger
            };
        return HeadIdentity {
            session: crate::snapshots::snapshot_source_session_id(
                crate::snapshots::SnapshotSource::Codex,
                path,
                session,
            ),
            copied,
            agent_author: is_subagent || thread_source == Some("agent_created_thread"),
            cwd: meta.cwd.str().map(Cow::into_owned),
            agent_path: meta.agent_path.str().map(Cow::into_owned),
        };
    }
    HeadIdentity {
        session: crate::snapshots::snapshot_source_session_id(
            crate::snapshots::SnapshotSource::Codex,
            path,
            basename_stem(path),
        ),
        copied: CopiedMode::Own,
        agent_author: false,
        cwd: None,
        agent_path: None,
    }
}

/// Ask the shared prelude parser only about rows that can close input.
/// Developer/world-state text can be large; borrowed views avoid building
/// a Value tree for content the prefix path will intentionally skip.
/// `agent_path` is this thread's own agent path: a message another agent
/// sent it is input and leaves request 1 open.
pub(super) fn request1_input_closed(line: &[u8], agent_path: Option<&str>) -> bool {
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    let owned: Option<String>;
    let Some(view) = decode_view!(text, owned, CodexLine) else {
        return false;
    };
    let kind = view.kind.str();
    let kind = kind.as_deref().unwrap_or("");
    let minimal = match kind {
        "response_item" => {
            let Some(text) = view.payload.text() else {
                return false;
            };
            let payload_owned: Option<String>;
            let Some(payload) = decode_view!(text, payload_owned, CodexPayload) else {
                return false;
            };
            let payload_type = payload.kind.str();
            let payload_type = payload_type.as_deref().unwrap_or("");
            if payload_type == "agent_message" {
                return agent_message(&payload, agent_path) != AgentMessage::Inbound;
            }
            serde_json::json!({"type":kind,"payload":{"type":payload_type,"role":payload.role.str()}})
        }
        "token_usage_record" | "event_msg" => {
            // Usage records are small. Other event messages can contain
            // large outputs and never close the prelude.
            let Some(text) = view.payload.text() else {
                return false;
            };
            let payload_owned: Option<String>;
            let Some(payload) = decode_view!(text, payload_owned, CodexPayload) else {
                return false;
            };
            if kind == "event_msg" && payload.kind.str().as_deref() != Some("token_count") {
                return false;
            }
            let Ok(row) = serde_json::from_slice::<Value>(line) else {
                return false;
            };
            row
        }
        _ => return false,
    };
    let mut parser = crate::codex_prelude_footprint::CodexPreludeParser::matching_only(0);
    parser.observe(&minimal);
    parser.prelude().input_closed
}

/// Handle one Codex line.
pub(super) fn handle_line(out: &mut LineSink, state: &mut ParseState, line: &[u8]) {
    if !state.request1_closed {
        state.request1_closed = request1_input_closed(line, state.agent_path.as_deref());
    }
    if codex_never_counted(line) {
        out.stats.prefix_skipped += 1;
        if !state.counts.is_empty() && codex_usage_record(line) {
            usage_record(out, state, line);
        }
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
        if serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
            out.stats.bad_lines += 1;
        }
        return;
    }
    let owned: Option<String>;
    let Some(view) = decode_view!(text, owned, CodexLine) else {
        out.stats.bad_lines += 1;
        return;
    };
    out.stats.lines += 1;
    let ts = line_timestamp(view.timestamp, view.ts);
    let ts_secs = ts.map(|ts| ts.unix_timestamp());
    let ts_ms = ts.and_then(line_timestamp_ms);
    state.note_ts(ts_secs);
    if state.copied == CopiedMode::Excluded {
        state.copied_lines += 1;
        return;
    }
    let line_type = view.kind.str();
    let compacted = line_type.as_deref() == Some("compacted");
    if compacted {
        state.open.clear();
        out.stats.unanswered_calls += state.close_calls();
        // The compaction's own request was measured by the record before.
        let copied = is_copied(state.copied, view.ordinal);
        out.compacted(state, copied, None, ts_ms);
    }
    let payload_owned: Option<String>;
    let payload: Option<CodexPayload> = match view.payload.text() {
        Some(payload_text) if view.payload.is_object() => {
            decode_view!(payload_text, payload_owned, CodexPayload)
        }
        _ => None,
    };
    let payload_type = payload.as_ref().and_then(|payload| payload.kind.str());
    let payload_type = payload_type.as_deref().unwrap_or("");
    if payload_type == "context_compacted" {
        // The event message follows the checkpoint that installed the new
        // history. The response-item marker is itself a boundary.
        if line_type.as_deref() != Some("event_msg") {
            state.open.clear();
            out.stats.unanswered_calls += state.close_calls();
            let copied = is_copied(state.copied, view.ordinal);
            out.compacted(state, copied, None, ts_ms);
        }
        return;
    }
    let Some(payload) = payload else {
        return;
    };
    if state.copied == CopiedMode::UntilTrigger
        && line_type.as_deref() == Some("inter_agent_communication_metadata")
        && payload.trigger_turn.bool() == Some(true)
    {
        // The session's own records start at the trigger turn.
        state.copied = CopiedMode::Own;
    }
    let copied = is_copied(state.copied, view.ordinal);
    if copied {
        state.copied_lines += 1;
    } else {
        state.own_lines += 1;
    }
    // The window counter is on for this line, and the line is the session's own.
    let counting = out.counter(state, copied).is_some();
    let labels = out.counter_labels(state);
    if counting
        && line_type.as_deref() == Some("turn_context")
        && let Some(model) = view
            .payload
            .value()
            .and_then(|v| v["model"].as_str().map(Into::into))
    {
        state.counts.last_mut().unwrap().next_model = Some(model);
    }
    let model = state.counts.last().and_then(|r| r.next_model.clone());
    // An event repeats what a response item already said.
    let reply_line = counting && line_type.as_deref() != Some("event_msg");
    if let Some(w) = out.counter(state, copied) {
        w.note_time(ts_ms);
        // A late type field can put a usage record past the line-head check.
        if line_type.as_deref() == Some("token_usage_record")
            && let Some(usage) = usage(view.payload)
        {
            reply(w, ts_ms, model.as_deref()).measured(usage);
        }
        if compacted {
            let history = payload.replacement_history.elements().unwrap_or_default();
            tool_list(w, history, labels);
        } else if payload_type == "additional_tools" {
            tool_list(w, [view.payload], labels);
        }
    }
    let day: Day = ts.map_or(out.fallback_day, |ts| ts.date().to_julian_day());
    if !compacted
        && let Some(cwd) = payload.cwd.str()
        && state.cwd.as_deref() != Some(cwd.as_ref())
    {
        state.cwd = Some(cwd.as_ref().into());
    }
    let cwd = state.cwd.clone();
    let author = if state.agent_author {
        Author::Agent
    } else {
        Author::You
    };
    let ctx = out.ctx(state, cwd.as_deref().map(Path::new), false, author);
    if compacted {
        compaction(out, state, &ctx, &payload, day, ts_secs, copied);
        return;
    }
    if matches!(payload_type, "task_complete" | "turn_aborted") {
        // The turn is over: a call still open gets no result.
        out.stats.unanswered_calls += state.close_calls();
    }
    match payload_type {
        "function_call" | "custom_tool_call" | "local_shell_call" => {
            if let Some(call_id) = payload.call_id.str() {
                let name = payload.name.str().or_else(|| {
                    (payload_type == "local_shell_call").then_some(Cow::Borrowed("local_shell"))
                });
                let input = call_input(payload_type, &payload);
                let class = kinds::codex_call(&ctx, name.as_deref(), &input);
                let mut command = None;
                if reply_line && let Some(w) = out.counter(state, copied) {
                    // An add-on call names its server apart from its tool.
                    let named = view.payload.text().and_then(|text| {
                        let owned;
                        let extra = decode_view!(text, owned, CodexWindowView)?;
                        mcp_name(extra.namespace.str().as_deref(), name.as_deref()?)
                    });
                    let tool = named.as_deref().unwrap_or(class.tool.as_str());
                    command = kinds::names::codex_command(tool, &input);
                    let key = Key(
                        "tool_call_text".into(),
                        Some(kinds::names::visible(tool, labels)),
                        command.clone(),
                        None,
                    );
                    let weight = tokens_for_chars(input.chars().count());
                    reply(w, ts_ms, model.as_deref()).reply_item(key, weight);
                }
                let id: Box<str> = call_id.as_ref().into();
                state.open_call(id.clone(), class);
                state.open_calls.get_mut(&id).unwrap().command = command;
                state.last_call = Some(id);
            }
            // Copied turns were requests of the session that wrote them.
            if !copied {
                out.request(state);
            }
        }
        "agent_message"
            if agent_message(&payload, state.agent_path.as_deref()) == AgentMessage::Inbound =>
        {
            // Another agent's message to this thread is input to its next
            // request, never a response of its own.
            let (chars, images) = text_and_image_blocks(payload.content);
            if chars > 0 {
                if let Verdict::Count { kind, part } = kinds::codex_agent_message(&ctx) {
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
            if images > 0 {
                if let Verdict::Count { kind, part } = kinds::image(&ctx, None) {
                    let slot = Slot::plain(kind, part);
                    let tokens = images * IMAGE_NOMINAL_TOKENS;
                    out.record(state, day, slot, tokens, images, None, ts_secs, copied);
                }
            }
        }
        "agent_message" => {
            if reply_line && let Some(w) = out.counter(state, copied) {
                reply_text(w, payload.content, ts_ms, model.as_deref());
            }
            if !copied {
                out.request(state);
            }
        }
        "function_call_output" | "custom_tool_call_output" | "local_shell_call_output" => {
            let call_id = payload.call_id.str();
            let call = call_id
                .as_deref()
                .and_then(|id| state.open_calls.remove(id));
            if call_id.is_some() && state.last_call.as_deref() == call_id.as_deref() {
                state.last_call = None;
            }
            let (class, items, command) = match call {
                Some(call) => (call.class, call.items, call.command),
                // A result whose call is not in the file: the classifier's
                // class for a call with no name.
                None => (kinds::codex_call(&ctx, None, ""), Vec::new(), None),
            };
            let (chars, images) = output_chars_and_images(payload.output);
            let tokens = tokens_for_chars(chars);
            let parsed: Vec<Vec<ParsedCommand>> = items
                .iter()
                .map(|item| match item {
                    SavedItem::Command { parsed, .. } => parsed
                        .iter()
                        .map(|(kind, path)| ParsedCommand {
                            kind,
                            path: path.as_deref(),
                        })
                        .collect(),
                    _ => Vec::new(),
                })
                .collect();
            let inner: Vec<InnerItem> = items
                .iter()
                .zip(&parsed)
                .map(|(item, parsed)| inner_item(item, parsed))
                .collect();
            if let Some(w) = out.counter(state, copied) {
                let (hidden, whole) = inspect_output(payload.output, &items);
                let mut shares = Vec::new();
                let mut status = CallStatus::Unknown;
                for ((item, part), length) in items
                    .iter()
                    .zip(&inner)
                    .zip(kinds::codex_item_tokens(&inner, tokens))
                {
                    let class = part.class(&class);
                    let command = match item {
                        SavedItem::Command { command, .. } => {
                            Some(kinds::names::command_name(command))
                        }
                        _ => None,
                    };
                    let mut key = result_key(&class, labels, command, images);
                    if let SavedItem::Mcp {
                        app: Some(app),
                        tool,
                        ..
                    } = item
                    {
                        key.0 = "connector".into();
                        let name = kinds::names::connector_name(app, connector_tool(app, tool));
                        key.1 = Some(kinds::names::visible(&name, labels));
                    }
                    if shares.is_empty()
                        && let SavedItem::Mcp { status: s, .. }
                        | SavedItem::Command { status: s, .. } = item
                    {
                        status = *s;
                    }
                    shares.push((key, length));
                }
                if shares.is_empty() {
                    let mut key = result_key(&class, labels, command, images);
                    if key.1.is_none()
                        && let Some(name) = payload.name.str()
                    {
                        let extra = view.payload.value().unwrap_or_default();
                        let tool = mcp_name(extra["namespace"].as_str(), &name)
                            .unwrap_or_else(|| name.into_owned());
                        key.1 = Some(kinds::names::visible(&tool, labels));
                    }
                    shares.push((key, tokens));
                }
                shares[0].1 += images * IMAGE_NOMINAL_TOKENS;
                w.tool_result(shares, status, hidden, whole, images);
            }
            // Split over the inner items (a code cell's commands, add-on
            // calls and searches), else the call's own shares; an add-on
            // call inside a cell counts under its own tool.
            let cells = kinds::codex_cell(&class, &inner, tokens);
            out.result(state, day, &class, cells, ts_secs, copied);
            if images > 0 {
                if let Verdict::Count { kind, part } = kinds::image(&ctx, Some(&class)) {
                    let tokens = images * IMAGE_NOMINAL_TOKENS;
                    let slot = Slot::new(kind, part, class.tool.as_str());
                    out.composition(state, day, slot, tokens, images, None, ts_secs, copied);
                    if !copied {
                        out.tool(
                            day,
                            class.tool.as_str(),
                            class.kind,
                            &state.session,
                            tokens,
                            false,
                        );
                    }
                }
            }
        }
        "mcp_tool_call_end" => {
            let invocation = payload.invocation.value();
            let class = kinds::codex_mcp(&ctx, invocation.as_ref());
            let result = payload.result.value();
            let (text, images) = codex_mcp_result_text_and_images(result.as_ref());
            let tokens = estimate_text_tokens(&text);
            let cells = kinds::codex_cell(&class, &[], tokens);
            if let Some(w) = out.counter(state, copied) {
                let key = result_key(&class, labels, None, images);
                w.tool_result(
                    [(key, tokens + images * IMAGE_NOMINAL_TOKENS)],
                    CallStatus::Unknown,
                    None,
                    false,
                    images,
                );
            }
            out.result(state, day, &class, cells, ts_secs, copied);
            if images > 0 {
                if let Verdict::Count { kind, part } = kinds::image(&ctx, Some(&class)) {
                    let tokens = images * IMAGE_NOMINAL_TOKENS;
                    let slot = Slot::new(kind, part, class.tool.as_str());
                    out.composition(state, day, slot, tokens, images, None, ts_secs, copied);
                    if !copied {
                        out.tool(
                            day,
                            class.tool.as_str(),
                            class.kind,
                            &state.session,
                            tokens,
                            false,
                        );
                    }
                }
            }
        }
        "message" => {
            if reply_line
                && payload.role.str().as_deref() == Some("assistant")
                && let Some(w) = out.counter(state, copied)
            {
                reply_text(w, payload.content, ts_ms, model.as_deref());
            }
            message(out, state, &ctx, &payload, day, ts_secs, copied);
        }
        "item_completed" => {
            if let Some(item) = saved_item(payload.item, counting, labels) {
                match state
                    .last_call
                    .as_deref()
                    .and_then(|id| state.open_calls.get_mut(id))
                {
                    Some(call) => call.items.push(item),
                    None => out.stats.dropped_items += 1,
                }
            }
        }
        "session_meta" | "compacted" | "additional_tools" | "" => {}
        // A search run inside an open call is in that call's output (an
        // in-cell `web.search` item): count it once, there.
        "web_search_end"
            if state
                .last_call
                .as_deref()
                .is_some_and(|id| state.open_calls.contains_key(id)) =>
        {
            out.stats.web_search_in_call += 1;
        }
        other => {
            if let Verdict::Count { kind, part } = kinds::codex_event(&ctx, other) {
                let chars = view
                    .payload
                    .value()
                    .map_or(0, |value| python_json_dumps(&value).chars().count());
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
    let _ = owned;
}

/// The handler's test for copied history.
fn is_copied(mode: CopiedMode, ordinal: Raw) -> bool {
    match mode {
        CopiedMode::Own => false,
        CopiedMode::BeforeOrdinal(start) => ordinal.u64().is_none_or(|ordinal| ordinal < start),
        CopiedMode::UntilTrigger | CopiedMode::Excluded => true,
    }
}

/// Read the measurement even when the daily reader skips the line by prefix.
fn usage_record(out: &mut LineSink, state: &mut ParseState, line: &[u8]) {
    let Ok(text) = std::str::from_utf8(line) else {
        return;
    };
    let owned: Option<String>;
    let Some(view) = decode_view!(text, owned, CodexLine) else {
        return;
    };
    let copied = is_copied(state.copied, view.ordinal);
    let ts_ms = line_timestamp(view.timestamp, view.ts).and_then(line_timestamp_ms);
    let model = state.counts.last().and_then(|r| r.next_model.clone());
    if let Some(w) = out.counter(state, copied) {
        w.note_time(ts_ms);
        if let Some(usage) = usage(view.payload) {
            reply(w, ts_ms, model.as_deref()).measured(usage);
        }
    }
}

fn usage(payload: Raw) -> Option<Usage> {
    let owned;
    let raw = decode_view!(payload.text()?, owned, CodexWindowView)?.usage;
    let usage = raw.value().filter(Value::is_object)?;
    Some(Usage {
        input: usage["input_tokens"].as_u64(),
        output: usage["output_tokens"].as_u64(),
        thinking: usage["reasoning_output_tokens"].as_u64(),
    })
}

/// Codex writes a reply's items before its measurement. The first item
/// after a measurement belongs to the next request.
fn reply<'a>(w: &'a mut Window, ts_ms: Option<i64>, model: Option<&str>) -> &'a mut Window {
    if w.current_reply_measured() {
        w.reply_starts(ts_ms, model);
    }
    w
}

fn reply_text(w: &mut Window, content: Raw, ts_ms: Option<i64>, model: Option<&str>) {
    let (chars, _) = text_and_image_blocks(content);
    if chars > 0 {
        let key = Key::part("reply_text");
        reply(w, ts_ms, model).reply_item(key, tokens_for_chars(chars));
    }
}

fn mcp_name(space: Option<&str>, name: &str) -> Option<String> {
    let space = space.filter(|s| s.starts_with("mcp__"))?;
    Some(format!("{space}/{name}"))
}

/// A standalone tool list or all the lists installed by a compaction.
fn tool_list<'a>(w: &mut Window, records: impl IntoIterator<Item = Raw<'a>>, labels: bool) {
    let mut list = Vec::new();
    for record in records {
        let owned;
        let Some(text) = record.text() else { continue };
        let Some(view) = decode_view!(text, owned, ToolView) else {
            continue;
        };
        if view.kind.str().as_deref() == Some("additional_tools") {
            for entry in view.tools.elements().unwrap_or_default() {
                definition(entry, None, &mut list);
            }
        }
    }
    if !list.is_empty() {
        w.tool_list(
            list.into_iter()
                .map(|(name, size)| (kinds::names::visible(&name, labels), size)),
        );
    }
}

/// Groups nest one level. Measure each loaded definition in its original bytes.
fn definition(entry: Raw, parent: Option<&str>, list: &mut Vec<(Box<str>, u64)>) {
    let owned;
    let Some(text) = entry.text() else { return };
    let Some(view) = decode_view!(text, owned, ToolView) else {
        return;
    };
    if view.defer_loading.bool() == Some(true) {
        return;
    }
    let Some(name) = view.name.str() else { return };
    if parent.is_none()
        && let Some(tools) = view.tools.elements()
    {
        for tool in tools {
            definition(tool, Some(&name), list);
        }
    } else {
        let name = mcp_name(parent, &name).unwrap_or_else(|| name.into_owned());
        list.push((name.into(), tokens_for_chars(entry.raw_len())));
    }
}

/// How Codex marks an output it cut short: a line of its own near the start
/// of a text block.
const CUT_MARKER: &str = "Warning: truncated output (original token count: ";
/// The marker counts only within this many bytes of a block's start.
const CUT_MARKER_WITHIN: usize = 512;

/// Tokens a cut-short output left out: the original count each cut block
/// states, less what that block still holds. `None` when nothing was cut.
fn inspect_output(output: Raw, items: &[SavedItem]) -> (Option<u64>, bool) {
    let mut text_blocks = String::new();
    let mut hidden = None;
    let mut block = |text: &str| {
        if items.len() > 1 {
            if !text_blocks.is_empty() {
                text_blocks.push('\n');
            }
            text_blocks.push_str(text);
        }
        let head = &text[..text.floor_char_boundary(CUT_MARKER_WITHIN)];
        let at = head
            .match_indices(CUT_MARKER)
            .map(|(at, _)| at)
            .find(|at| *at == 0 || head.as_bytes()[*at - 1] == b'\n');
        let Some(at) = at else {
            return;
        };
        let digits = &text[at + CUT_MARKER.len()..];
        let stated = digits
            .find(')')
            .and_then(|end| digits[..end].parse::<u64>().ok());
        if let Some(stated) = stated {
            let left = stated.saturating_sub(tokens_for_chars(text.chars().count()));
            hidden = Some(hidden.unwrap_or(0u64).saturating_add(left));
        }
    };
    if let Some(text) = output.str() {
        block(&text);
    }
    for raw in output.elements().unwrap_or_default() {
        let Some(raw_text) = raw.text() else {
            continue;
        };
        let owned: Option<String>;
        let text = decode_view!(raw_text, owned, BlockView).and_then(|view| view.text.str());
        if let Some(text) = text {
            block(&text);
        }
    }
    let mut ranges = Vec::new();
    let whole = items.len() > 1
        && items.iter().all(|item| match item {
            SavedItem::Command {
                fingerprint: Some(f),
                ..
            }
            | SavedItem::Mcp {
                fingerprint: Some(f),
                ..
            } => f.find(&text_blocks, &mut ranges),
            _ => false,
        });
    (hidden, whole)
}

/// Match a complete output across a checkpoint without keeping its text.
/// A rolling hash filters candidates before checking the full digest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Fingerprint(usize, u64, String);

impl Fingerprint {
    fn new(text: &str) -> Self {
        let hash = text
            .bytes()
            .fold(0u64, |h, b| h.wrapping_mul(257).wrapping_add(u64::from(b)));
        Self(
            text.len(),
            hash,
            crate::context_footprint::sha256_hex(&[text]),
        )
    }

    fn find(&self, text: &str, used: &mut Vec<(usize, usize)>) -> bool {
        if self.0 == 0 || self.0 > text.len() {
            return false;
        }
        let factor = 257u64.wrapping_pow(self.0 as u32);
        let mut hash = 0u64;
        for (i, b) in text.bytes().enumerate() {
            hash = hash.wrapping_mul(257).wrapping_add(u64::from(b));
            if i >= self.0 {
                hash =
                    hash.wrapping_sub(factor.wrapping_mul(u64::from(text.as_bytes()[i - self.0])));
            }
            if hash != self.1 || i + 1 < self.0 {
                continue;
            }
            let (start, end) = (i + 1 - self.0, i + 1);
            if used.iter().all(|&(a, b)| start >= b || end <= a)
                && let Some(candidate) = text.get(start..end)
                && crate::context_footprint::sha256_hex(&[candidate]) == self.2
            {
                used.push((start, end));
                return true;
            }
        }
        false
    }
}

/// A connector tool without its product's name in front (Codex writes
/// `<product>_<tool>`), so only the fixed product name is kept.
fn connector_tool<'a>(app: &str, tool: &'a str) -> &'a str {
    let mut rest = tool;
    for word in app.split([' ', '_', '-']).filter(|word| !word.is_empty()) {
        let matches = rest
            .get(..word.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(word));
        if !matches {
            return tool;
        }
        rest = rest[word.len()..].trim_start_matches(['_', '.', '-']);
    }
    if rest.is_empty() {
        tool
    } else {
        rest
    }
}

/// Which way an `agent_message` record goes. One with a sender or addressee
/// is a message between agents: it is this thread's own output only when this
/// thread wrote it to another agent, and otherwise input another agent sent
/// it (a thread with no agent path of its own, the root, receives). One with
/// neither is the older record of the model's own reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AgentMessage {
    Undirected,
    Inbound,
    Outbound,
}

pub(super) fn agent_message(payload: &CodexPayload, agent_path: Option<&str>) -> AgentMessage {
    let author = payload.author.str();
    let recipient = payload.recipient.str();
    if author.is_none() && recipient.is_none() {
        return AgentMessage::Undirected;
    }
    match agent_path {
        Some(own) if author.as_deref() == Some(own) && recipient.as_deref() != Some(own) => {
            AgentMessage::Outbound
        }
        _ => AgentMessage::Inbound,
    }
}

/// Enter the installed history, which includes the summary.
fn compaction(
    out: &mut LineSink,
    state: &mut ParseState,
    ctx: &LineCtx,
    payload: &CodexPayload,
    day: Day,
    ts: Option<i64>,
    copied: bool,
) {
    let Verdict::Count { kind, part } = kinds::codex_event(ctx, "compacted") else {
        return;
    };
    let slot = Slot::plain(kind, part);
    let Some(history) = payload.replacement_history.elements() else {
        // Older Codex checkpoints wrote only `message`.
        if let Some(message) = payload.message.str().filter(|message| !message.is_empty()) {
            let tokens = estimate_text_tokens(&message);
            out.record(state, day, slot, tokens, 0, None, ts, copied);
        }
        return;
    };
    let mut tokens = 0;
    let mut images = 0;
    for item in history {
        let Some(text) = item.text() else {
            continue;
        };
        let item_owned: Option<String>;
        let Some(item) = decode_view!(text, item_owned, CodexPayload) else {
            continue;
        };
        let (chars, item_images) = match item.kind.str().as_deref() {
            Some("message") => compaction_message(out, state, ctx, &item, day, ts, copied),
            Some("agent_message") => text_and_image_blocks(item.content),
            Some("function_call_output" | "custom_tool_call_output") => {
                output_chars_and_images(item.output)
            }
            Some("compaction" | "context_compaction") => {
                // Codex's estimate_compaction_content_length divides out the
                // roughly threefold ciphertext and replay-cache overhead.
                let encrypted = item.encrypted_content.str();
                (encrypted.map_or(0, |text| text.len().div_ceil(3)), 0)
            }
            _ => continue,
        };
        tokens += tokens_for_chars(chars) + item_images * IMAGE_NOMINAL_TOKENS;
        images += item_images;
    }
    if tokens > 0 {
        out.record(state, day, slot, tokens, images, None, ts, copied);
    }
}

/// Enter classified message content and return the unclassified remainder.
fn compaction_message(
    out: &mut LineSink,
    state: &mut ParseState,
    ctx: &LineCtx,
    payload: &CodexPayload,
    day: Day,
    ts: Option<i64>,
    copied: bool,
) -> (usize, u64) {
    let (chars, mut images) = text_and_image_blocks(payload.content);
    let role = payload.role.str();
    let role = role.as_deref().unwrap_or("");
    if !matches!(role, "developer" | "user") {
        return (chars, images);
    }
    let groups = text_groups(ctx, role, payload);
    // Split the whole message estimate so rounding each group cannot change it.
    let weights: Vec<_> = groups
        .iter()
        .map(|(_, _, text)| text.chars() as u64)
        .collect();
    let shares = kinds::split_tokens(tokens_for_chars(chars), &weights);
    let unclassified_chars = if groups.is_empty() { chars } else { 0 };
    for ((kind, part, _), tokens) in groups.into_iter().zip(shares) {
        if tokens > 0 {
            let slot = Slot::plain(kind, part);
            out.record(state, day, slot, tokens, 0, None, ts, copied);
        }
    }
    if images > 0
        && let Verdict::Count { kind, part } = kinds::image(ctx, None)
    {
        let slot = Slot::plain(kind, part);
        let tokens = images * IMAGE_NOMINAL_TOKENS;
        out.record(state, day, slot, tokens, images, None, ts, copied);
        images = 0;
    }
    (unclassified_chars, images)
}

/// Readable text and images in Codex content blocks.
fn text_and_image_blocks(content: Raw) -> (usize, u64) {
    let Some(blocks) = content.elements() else {
        return (0, 0);
    };
    let mut joined = Joined::default();
    let mut images = 0u64;
    for block in blocks {
        let Some(block_text) = block.text() else {
            continue;
        };
        let block_owned: Option<String>;
        let Some(view) = decode_view!(block_text, block_owned, BlockView) else {
            continue;
        };
        match view.kind.str().as_deref() {
            Some("input_text" | "text" | "output_text") => {
                if let Some(text) = view.text.str() {
                    joined.push(&text);
                }
            }
            Some("input_image" | "image") => images += 1,
            _ => {}
        }
    }
    (joined.chars(), images)
}

fn message(
    out: &mut LineSink,
    state: &mut ParseState,
    ctx: &LineCtx,
    payload: &CodexPayload,
    day: Day,
    ts: Option<i64>,
    copied: bool,
) {
    let role = payload.role.str();
    let role = role.as_deref().unwrap_or("");
    if role != "developer" && role != "user" {
        return;
    }
    let (_, images) = content_chars_and_images(payload.content);
    // Every text block of both roles is classified.
    for (kind, part, joined) in text_groups(ctx, role, payload) {
        if !joined.is_empty() {
            let slot = Slot::plain(kind, part);
            out.record(
                state,
                day,
                slot,
                tokens_for_chars(joined.chars()),
                0,
                None,
                ts,
                copied,
            );
        }
    }
    if images > 0 {
        if let Verdict::Count { kind, part } = kinds::image(ctx, None) {
            let slot = Slot::plain(kind, part);
            let tokens = images * IMAGE_NOMINAL_TOKENS;
            out.record(state, day, slot, tokens, images, None, ts, copied);
        }
    }
}

/// The counted text blocks of a message, joined per kind and part in
/// first-seen order. Codex's per-block `content_item_kinds` labels apply only
/// when they line up with the blocks.
fn text_groups(ctx: &LineCtx, role: &str, payload: &CodexPayload) -> Vec<(Kind, Part, Joined)> {
    let Some(blocks) = payload.content.elements() else {
        return Vec::new();
    };
    let label_texts: Option<Vec<Option<String>>> = payload
        .internal_chat_message_metadata_passthrough
        .value()
        .and_then(|meta| {
            let labels = meta.get("content_item_kinds")?.as_array()?;
            Some(
                labels
                    .iter()
                    .map(|label| label.as_str().map(str::to_string))
                    .collect(),
            )
        })
        .filter(|labels: &Vec<Option<String>>| labels.len() == blocks.len());
    let mut groups: Vec<(Kind, Part, Joined)> = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let Some(block_text) = block.text() else {
            continue;
        };
        let block_owned: Option<String>;
        let Some(view) = decode_view!(block_text, block_owned, BlockView) else {
            continue;
        };
        let Some(text) = view.text.str() else {
            continue;
        };
        let label = match &label_texts {
            Some(labels) => ContentLabel::Present(labels[index].as_deref()),
            None => ContentLabel::Absent,
        };
        let Verdict::Count { kind, part } = kinds::codex_message(ctx, role, label, &text) else {
            continue;
        };
        match groups
            .iter_mut()
            .find(|(group, group_part, _)| *group == kind && *group_part == part)
        {
            Some((_, _, joined)) => joined.push(&text),
            None => {
                let mut joined = Joined::default();
                joined.push(&text);
                groups.push((kind, part, joined));
            }
        }
    }
    groups
}

/// A call's own input text: `input` (custom-tool calls), else `arguments`
/// (function calls), else the local-shell action's command words joined by
/// spaces; "" when it has none.
fn call_input<'a>(payload_type: &str, payload: &CodexPayload<'a>) -> Cow<'a, str> {
    if let Some(input) = payload.input.str() {
        return input;
    }
    match payload_type {
        "function_call" => payload.arguments.str().unwrap_or_default(),
        "local_shell_call" => payload
            .action
            .value()
            .and_then(|action| {
                let words = action.get("command")?.as_array()?;
                let words: Vec<&str> = words.iter().filter_map(Value::as_str).collect();
                Some(Cow::Owned(words.join(" ")))
            })
            .unwrap_or_default(),
        _ => Cow::Borrowed(""),
    }
}

/// The window counter's part of an inner item: how the item says it ended,
/// and a connector call's product name.
fn item_status(text: &str) -> (CallStatus, Option<String>) {
    let owned: Option<String>;
    let Some(view) = decode_view!(text, owned, ItemWindowView) else {
        return (CallStatus::Unknown, None);
    };
    // Failed only when the item says so. A declined call did not fail. No
    // status, or one not known here, is no statement either way.
    let status = match view.status.str().as_deref() {
        Some("completed" | "declined") => CallStatus::Ok,
        Some("failed") => CallStatus::Failed,
        _ => CallStatus::Unknown,
    };
    (status, view.app_name.str().map(Cow::into_owned))
}

/// Keep status and product only when counting this item's call.
fn saved_item(raw: Raw, counting: bool, labels: bool) -> Option<SavedItem> {
    let text = raw.text()?;
    if !raw.is_object() {
        return None;
    }
    let owned: Option<String>;
    let item = decode_view!(text, owned, ItemView)?;
    let kind = item.kind.str();
    let words = |raw: Raw| -> String {
        if let Some(text) = raw.str() {
            return text.into_owned();
        }
        raw.elements()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|word| word.str().map(Cow::into_owned))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (status, app) = if counting {
        item_status(text)
    } else {
        (CallStatus::Unknown, None)
    };
    let output = item.aggregated_output.str();
    let saved = match kind.as_deref()? {
        "CommandExecution" => SavedItem::Command {
            fingerprint: output.as_deref().filter(|_| counting).map(Fingerprint::new),
            status,
            cwd: item.cwd.str().map(Cow::into_owned),
            command: words(item.command),
            parsed: item
                .parsed_cmd
                .elements()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|entry| {
                    let entry = entry.value()?;
                    Some((
                        entry.get("type")?.as_str()?.to_string(),
                        entry
                            .get("path")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    ))
                })
                .collect(),
            output_chars: output.map_or(0, |output| output.chars().count() as u64),
        },
        "McpToolCall" => {
            let (output, _) = item
                .result
                .value()
                .and_then(|result| result.get("content").cloned())
                .map(|content| {
                    super::super::measure::extract_blocks_text_and_images(Some(&content))
                })
                .unwrap_or_default();
            SavedItem::Mcp {
                fingerprint: (counting && !output.is_empty()).then(|| Fingerprint::new(&output)),
                status,
                app: app.filter(|_| labels),
                server: item.server.str().map(Cow::into_owned).unwrap_or_default(),
                tool: item.tool.str().map(Cow::into_owned).unwrap_or_default(),
                output_chars: output.chars().count() as u64,
            }
        }
        "Extension" => {
            let name = item
                .extension_kind
                .str()
                .map(Cow::into_owned)
                .unwrap_or_default();
            let output_chars = item.results.raw_len() as u64;
            if name == "web.search" {
                SavedItem::WebSearch { output_chars }
            } else {
                SavedItem::Extension { name, output_chars }
            }
        }
        _ => return None,
    };
    Some(saved)
}

fn inner_item<'a>(item: &'a SavedItem, parsed: &'a [ParsedCommand<'a>]) -> InnerItem<'a> {
    match item {
        SavedItem::Command {
            cwd,
            command,
            output_chars,
            ..
        } => InnerItem::Command {
            cwd: cwd.as_deref(),
            command,
            parsed,
            output_chars: *output_chars,
        },
        SavedItem::Mcp {
            server,
            tool,
            output_chars,
            ..
        } => InnerItem::Mcp {
            server,
            tool,
            output_chars: *output_chars,
        },
        SavedItem::Extension { name, output_chars } => InnerItem::Extension {
            name,
            output_chars: *output_chars,
        },
        SavedItem::WebSearch { output_chars } => InnerItem::WebSearch {
            output_chars: *output_chars,
        },
    }
}
