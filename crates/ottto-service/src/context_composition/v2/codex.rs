//! Codex lines, one at a time.
//!
//! Resumable like the Claude handler. The inner items Codex writes while a
//! call runs (`item_completed`: commands with their parsed reads, add-on
//! calls, web searches) are kept with the open call and handed to the
//! classifier with the call's output. Resuming preserves the same shares as
//! an uninterrupted read given the same meter outcomes. A fresh page can
//! retry a failed build. Earlier length fallbacks stay committed.
//! A compaction checkpoint ends the previous window and enters the measured
//! replacement history, classifying retained messages by content.

use super::super::codex::codex_mcp_result_text_and_images;
use super::super::image_size::{ImageRule, Images};
use super::super::measure::{basename_stem, estimate_text_tokens, python_json_dumps};
use super::aggregate::{Day, Slot};
use super::checkpoint::{CopiedMode, ItemCall, ParseState, SavedItem};
use super::connectors::Connectors;
use super::decode::{
    codex_never_counted, codex_usage_record, content_chars_and_images, content_text_and_images,
    decode_view, line_count, line_timestamp, line_timestamp_ms, tokens_for_chars, BlockView,
    CodexLine, CodexPayload, ItemView, Joined, Raw, SessionMetaView,
};
use super::file::{result_key, result_rows, tool_list, LineSink, ResultRow, Source};
use super::window_start::codex::Input;
use crate::composition_kinds::{
    self as kinds, Author, CallClass, ContentLabel, InnerItem, Kind, LineCtx, Part, Verdict,
};
use crate::context_counter::files::ResultFiles;
use crate::context_counter::{CallStatus, Charge, Key, ResultShare, Usage, Window};
use crate::start_token_meter;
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
    let skipped = codex_never_counted(line);
    let usage = skipped && codex_usage_record(line);
    if skipped {
        out.stats.prefix_skipped += 1;
        if state.counts.is_empty()
            || (!usage
                && !out
                    .start_counter(&mut state.counts, false)
                    .is_some_and(|(starts, _)| starts.waiting()))
        {
            return;
        }
    }
    let Ok(text) = std::str::from_utf8(line) else {
        unreadable(out, state, skipped, usage);
        return;
    };
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !text.starts_with('{') {
        if serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
            unreadable(out, state, skipped, usage);
        }
        return;
    }
    let owned: Option<String>;
    let Some(view) = decode_view!(text, owned, CodexLine) else {
        unreadable(out, state, skipped, usage);
        return;
    };
    out.stats.lines += u64::from(!skipped);
    let ts = line_timestamp(view.timestamp, view.ts);
    let ts_secs = ts.map(|ts| ts.unix_timestamp());
    let ts_ms = ts.and_then(line_timestamp_ms);
    let line_type = view.kind.str();
    if skipped {
        // Reasoning still closes a pending start. Usage must follow the
        // same acceptance path regardless of field order.
        let copied = is_copied(state.copied, view.ordinal);
        match line_type.as_deref() {
            Some("response_item") => {
                start_line(out, state, copied, "response_item", view.payload, ts)
            }
            Some("token_usage_record") => usage_record(out, state, copied, ts_ms, view.payload),
            _ => {}
        }
        return;
    }
    state.note_ts(ts_secs);
    if state.copied == CopiedMode::Excluded {
        state.copied_lines += 1;
        return;
    }
    let compacted = line_type.as_deref() == Some("compacted");
    if compacted {
        state.open.clear();
        out.stats.unanswered_calls += state.close_calls();
        // The compaction's own request was measured by the record before.
        let copied = is_copied(state.copied, view.ordinal);
        out.compacted(state, copied, None, ts_ms);
    }
    if let Some(kind @ ("session_meta" | "response_item" | "compacted")) = line_type.as_deref() {
        let copied = is_copied(state.copied, view.ordinal);
        start_line(out, state, copied, kind, view.payload, ts);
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
            if !copied {
                discard_start(out, state);
            }
        }
        return;
    }
    let Some(payload) = payload else {
        let copied = is_copied(state.copied, view.ordinal);
        if line_type.as_deref() == Some("token_usage_record")
            && let Some(w) = out.counter(state, copied)
        {
            w.lost_interval();
        }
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
    if line_type.as_deref() == Some("event_msg")
        && matches!(
            payload_type,
            "task_started" | "task_complete" | "turn_aborted"
        )
        && let Some(r) = out.counting_record(&mut state.counts, copied)
    {
        r.codex_charges()
            .turn_line(payload_type, payload.turn_id.str().as_deref());
    }
    // The window counter is on for this line, and the line is the session's own.
    let counting = out.counter(state, copied).is_some();
    let labels = out.counter_labels(state, ts);
    if counting && line_type.as_deref() == Some("turn_context") {
        let record = state.counts.last_mut().unwrap();
        let model = view
            .payload
            .value()
            .and_then(|v| v["model"].as_str().map(Into::into));
        record.turn_model_missing = model.is_none() && record.next_model.is_some();
        if model.is_some() {
            record.next_model = model;
        }
    }
    let model = state.counts.last().and_then(|r| r.next_model.clone());
    // An event repeats what a response item already said.
    let reply_line = counting && line_type.as_deref() != Some("event_msg");
    // A late type field can put a usage record past the line-head check.
    if line_type.as_deref() == Some("token_usage_record") {
        usage_record(out, state, copied, ts_ms, view.payload);
    }
    if let Some(w) = out.counter(state, copied) {
        w.note_time(ts_ms);
        if compacted {
            let history = payload.replacement_history.elements().unwrap_or_default();
            tool_list(w, history, labels, Source::Codex, &Connectors::default());
        } else if payload_type == "additional_tools" {
            tool_list(
                w,
                [view.payload],
                labels,
                Source::Codex,
                &Connectors::default(),
            );
        }
    }
    let day: Day = ts.map_or(out.fallback_day, |ts| ts.date().to_julian_day());
    if !compacted && let Some(cwd) = payload.cwd.str() {
        state.cwd_day = ts.map(|_| day);
        if state.cwd.as_deref() != Some(cwd.as_ref()) {
            state.cwd = Some(cwd.as_ref().into());
        }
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
                    let named = mcp_name(payload.namespace.str().as_deref(), class.tool.as_str());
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
                state.open_call(id.clone(), class, labels, ts_secs.map(|_| day));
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
            let rule = image_rule(out, state, copied);
            let (chars, images) = text_and_image_blocks(payload.content, rule);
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
            if images.count > 0 {
                if let Verdict::Count { kind, part } = kinds::image(&ctx, None) {
                    let slot = Slot::plain(kind, part);
                    let Images { tokens, count } = images;
                    out.record(state, day, slot, tokens, count, None, ts_secs, copied);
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
            let called = call.as_ref().and_then(|call| call.day);
            // A result can restrict the saved permission, never restore it.
            let labels = labels && call.as_ref().is_none_or(|call| call.labels);
            let (class, items, command, view_type) = match call {
                Some(call) => (call.class, call.items, call.command, call.view_type),
                // A result whose call is not in the file: the classifier's
                // class for a call with no name.
                None => (kinds::codex_call(&ctx, None, ""), Vec::new(), None, None),
            };
            let rule = image_rule(out, state, copied);
            let text = Joined::default();
            let (text, images) = content_text_and_images(payload.output, rule, text);
            let (chars, lines) = (text.chars(), Some(text.lines()));
            let tokens = tokens_for_chars(chars);
            let inner: Vec<InnerItem> = items.iter().map(inner_item).collect();
            let producer = items
                .iter()
                .position(|i| matches!(i, SavedItem::Mcp { image: true, .. }));
            // Split over the inner items (a code cell's commands, add-on
            // calls and searches), else the call's own shares; an add-on
            // call inside a cell counts under its own tool.
            let window = out.counter(state, copied);
            let allowed = labels && items.iter().all(SavedItem::labels);
            let mut files = vec![Vec::new(); items.len().max(1)];
            let cells = kinds::cell_parts(
                &class,
                &inner,
                tokens,
                lines,
                |index, share, size, first| {
                    if window.is_some()
                        && let Some(name) =
                            out.file_share(share.part, share.file.as_deref(), allowed)
                    {
                        let file = (name, size, u64::from(first));
                        files[index].push((share.part, share.command.clone(), file));
                    }
                },
            );
            if let Some(w) = window {
                let (hidden, mut whole, weight, within) =
                    inspect_output(payload.output, &items, chars);
                let lengths = kinds::codex_item_tokens(&inner, tokens);
                let weights = if within.iter().any(|&n| n > 0) {
                    kinds::split_tokens(weight, &within)
                } else if weight == tokens {
                    lengths.clone()
                } else {
                    kinds::codex_item_tokens(&inner, weight)
                };
                // Each row with its item, and the size of that item's output.
                let mut shares: Vec<(ResultRow, usize, u64)> = Vec::new();
                // The programs beside the main one of the first share's item.
                let mut ran: Vec<Key> = Vec::new();
                let mut status = CallStatus::Unknown;
                // The call of the first share's item, and the item of this result's call.
                let (mut first, mut own) = (ItemCall::Result, None);
                // Without items the files are the call's own.
                let mut own_files = if items.is_empty() {
                    std::mem::take(&mut files[0])
                } else {
                    Vec::new()
                };
                let sizes = lengths.into_iter().zip(weights).zip(files);
                for (i, ((item, part), ((length, weight), files))) in
                    items.iter().zip(&inner).zip(sizes).enumerate()
                {
                    let labels = labels && item.labels();
                    let (class, key) = item_key(item, part, &class, labels, images.count);
                    let screen = images.count > 0
                        && producer.map_or(&*key.0 == "screenshots", |producer| producer == i);
                    let lines = part.output_lines();
                    let sizes = [length, weight, weight];
                    let rows = result_rows(&class, key, lines, sizes, files);
                    // Rows that divide one output are not measured on their own.
                    whole &= rows.len() == 1;
                    if shares.is_empty() || screen {
                        (first, status) = (item.call(), item.status());
                        ran = beside(&rows).collect();
                    }
                    if own.is_none() && item.call() == ItemCall::Result {
                        let ran = beside(&rows).collect();
                        own = Some((rows[0].key.clone(), item.status(), ran));
                    }
                    let at = if screen { 0 } else { shares.len() };
                    shares.splice(at..at, rows.into_iter().map(|row| (row, i, weight)));
                }
                let view_type = view_type.filter(|_| images.count > 0);
                let viewed = view_type.is_some();
                if let Some(ext) = view_type {
                    let mut key = Key::part("file_tool");
                    key.1 = Some("view_image".into());
                    key.3 = Some(ext);
                    let (length, weight) = if shares.is_empty() {
                        (tokens, weight)
                    } else {
                        (0, 0)
                    };
                    let row = ResultRow {
                        key,
                        length,
                        weight,
                        tokens: weight,
                        main: true,
                        beside: false,
                        files: own_files.drain(..).map(|(.., file)| file).collect(),
                    };
                    shares.insert(0, (row, items.len(), weight));
                    (first, status) = (ItemCall::Result, CallStatus::Unknown);
                }
                let own_key = || {
                    let mut key = result_key(&class, labels, command.clone(), images.count);
                    if key.1.is_none()
                        && let Some(name) = payload.name.str()
                    {
                        let tool = mcp_name(payload.namespace.str().as_deref(), &name)
                            .unwrap_or_else(|| name.into_owned());
                        key.1 = Some(kinds::names::visible(&tool, labels));
                    }
                    key
                };
                // The command in the cell's text has not ended: it counts when it does.
                let running = is_cell(&class)
                    && items.is_empty()
                    && command.is_some()
                    && view.ordinal.u64().is_some();
                let counted = items.iter().any(|item| item.call() == ItemCall::Counted);
                // The first share has the call, unless its item is another one. The
                // programs beside the main one count with the call.
                let (status, apart, ran) = if viewed {
                    (Some(status), None, Vec::new())
                } else if is_cell(&class) && counted {
                    (None, None, Vec::new())
                } else if running || (is_cell(&class) && first != ItemCall::Result) {
                    let cell = kinds::codex_call(&ctx, Some("exec"), "");
                    let key = result_key(&cell, labels, None, 0);
                    (None, Some((key, CallStatus::Unknown)), Vec::new())
                } else if first != ItemCall::Result {
                    let (key, status, ran) = own.unwrap_or_else(|| {
                        let key = own_key();
                        let ran = programs(&class, &key);
                        (key, CallStatus::Unknown, ran)
                    });
                    (None, Some((key, status)), ran)
                } else if items.is_empty() {
                    (Some(status), None, programs(&class, &own_key()))
                } else {
                    (Some(status), None, ran)
                };
                if shares.is_empty() {
                    let sizes = [tokens, weight, weight];
                    let rows = result_rows(&class, own_key(), lines, sizes, own_files);
                    shares.extend(rows.into_iter().map(|row| (row, 0, weight)));
                }
                // The first share of each key carries the files of all.
                let mut results = std::collections::BTreeMap::new();
                if shares.iter().any(|(row, ..)| !row.files.is_empty()) {
                    for (row, ..) in &mut shares {
                        let result = results.entry(row.key.clone()).or_insert(ResultFiles {
                            weight: 0,
                            overhead: 0,
                            files: Vec::new(),
                        });
                        result.weight += row.weight;
                        result.overhead += if row.files.is_empty() { row.weight } else { 0 };
                        result.files.append(&mut row.files);
                    }
                    if let Some(result) = results.get_mut(&shares[0].0.key) {
                        result.weight = result.weight.saturating_add(images.tokens);
                        result.overhead = result.overhead.saturating_add(images.tokens);
                    }
                }
                let (row, imaged, _) = &mut shares[0];
                for tokens in [&mut row.length, &mut row.weight, &mut row.tokens] {
                    *tokens = tokens.saturating_add(images.tokens);
                }
                let imaged = *imaged;
                for (.., whole) in shares.iter_mut().filter(|(_, item, _)| *item == imaged) {
                    *whole = whole.saturating_add(images.tokens);
                }
                let shares = shares.into_iter().map(|(row, _, whole)| ResultShare {
                    files: (results.remove(&row.key)).filter(|result| !result.files.is_empty()),
                    key: row.key,
                    length: row.length,
                    weight: row.weight,
                    tokens: row.tokens,
                    whole,
                    main: row.main,
                });
                w.tool_result_weighted(None, shares, status, hidden, whole, images.count);
                for key in ran {
                    w.beside(&key);
                }
                if let Some((key, status)) = apart {
                    w.call(key, status);
                }
            }
            let class = producer
                .or((inner.len() == 1).then_some(0))
                .and_then(|i| match inner[i] {
                    InnerItem::Mcp { surface, .. } => surface.map(|_| inner[i].class(&class).0),
                    _ => None,
                })
                .unwrap_or(class);
            out.result(
                state, day, called, &class, cells, ts_secs, copied, &ctx, images,
            );
        }
        "mcp_tool_call_end" => {
            let invocation = payload.invocation.value().unwrap_or_default();
            let result = payload.result.value();
            let meta = result.as_ref().and_then(|r| r.pointer("/Ok/_meta"));
            let (class, surface) = kinds::codex_mcp(&invocation, meta);
            let rule = image_rule(out, state, copied);
            let (text, images) = codex_mcp_result_text_and_images(result.as_ref(), rule);
            let tokens = estimate_text_tokens(&text);
            let cells = kinds::codex_cell(&class, &[], tokens);
            if let Some(w) = out.counter(state, copied) {
                let mut key = result_key(&class, labels, None, images.count);
                if let Some(family) = surface {
                    key.1 = Some(family.id().into());
                }
                w.tool_result(
                    [(key, tokens.saturating_add(images.tokens))],
                    CallStatus::Unknown,
                    None,
                    false,
                    images.count,
                );
            }
            // The call and its result are this one line.
            let called = Some(day);
            out.result(
                state, day, called, &class, cells, ts_secs, copied, &ctx, images,
            );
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
            let mut view_type = None;
            let owned;
            let text = payload.item.text().unwrap_or_default();
            let Some(view) = decode_view!(text, owned, ItemView) else {
                return;
            };
            // Attachment follows the transcript. Only tag eligibility depends on the ID.
            let last = state.last_call.as_deref();
            let call = last.and_then(|id| state.open_calls.get(id));
            let cell = call.filter(|c| is_cell(&c.class)).map(|c| c.class.clone());
            let own = call.is_some() && view.id.str().as_deref() == last;
            let tagged = own || cell.is_some();
            // The item keeps its own line's permission: the result's rows need it.
            // Its own call is named only if each call it can belong to may be.
            let named = labels && state.open_calls.values().all(|c| c.labels);
            let counts = if counting {
                item_call(&view, own)
            } else {
                ItemCall::Result
            };
            let item = saved_item(&view, counting, labels, counts, tagged, &mut view_type);
            if counts == ItemCall::Counted
                && let (Some(w), Some(item)) = (out.counter(state, copied), &item)
            {
                let class = cell.unwrap_or_else(|| kinds::codex_call(&ctx, Some("exec"), ""));
                let image = matches!(item, SavedItem::Mcp { image: true, .. });
                let part = inner_item(item);
                let (class, key) = item_key(item, &part, &class, named, image.into());
                for key in programs(&class, &key) {
                    w.beside(&key);
                }
                w.call(key, item_status(&view));
            }
            let last = state.last_call.as_deref();
            if let Some(call) = last.and_then(|id| state.open_calls.get_mut(id)) {
                // Its names go out with the call, so they need the same day.
                call.day = call.day.filter(|called| ts.is_some() && *called == day);
                call.items.extend(item);
                if view_type.is_some() {
                    call.view_type = view_type;
                }
            } else if item.is_some() && counts != ItemCall::Counted {
                out.stats.dropped_items += 1;
            }
        }
        "session_meta" | "compacted" | "" => {}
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

fn start_line(
    out: &mut LineSink,
    state: &mut ParseState,
    copied: bool,
    kind: &str,
    raw: Raw,
    ts: Option<time::OffsetDateTime>,
) {
    let Some((starts, Some(window))) = out.start_counter(&mut state.counts, copied) else {
        return;
    };
    if kind == "session_meta" {
        if !window.divides_next()
            && state.own_lines == 0
            && state.copied_lines == 0
            && !state.request1_closed
        {
            // Only the outer header may open a session start.
            starts.first(raw);
        }
        return;
    }
    if kind != "compacted" && !starts.waiting() {
        return;
    }
    let author = if state.agent_author {
        Author::Agent
    } else {
        Author::You
    };
    let images = image_rule(out, state, copied);
    let labels = out.counter_labels(state, ts);
    let ctx = out.ctx(state, state.cwd.as_deref().map(Path::new), false, author);
    let input = Input {
        ctx,
        images,
        labels,
        agent_path: state.agent_path.as_deref(),
    };
    if let Some((starts, _)) = out.start_counter(&mut state.counts, copied) {
        if kind == "compacted" {
            starts.compacted(raw, &input);
        } else {
            starts.observe(raw, &input);
        }
    }
}

// A gap can hide input or the receipt that preceded a compaction.
fn discard_start(out: &LineSink, state: &mut ParseState) {
    if let Some((starts, _)) = out.start_counter(&mut state.counts, false) {
        starts.discard_pending();
    }
}

/// A line that cannot be read. One the daily reader skips by prefix is not
/// a bad line, and it resets the pause clock only when it is a usage record.
fn unreadable(out: &mut LineSink, state: &mut ParseState, skipped: bool, usage: bool) {
    if !skipped {
        out.bad_line(state);
    } else if usage && let Some(w) = out.counter(state, false) {
        w.lost_interval();
    }
    discard_start(out, state);
}

fn usage_record(
    out: &mut LineSink,
    state: &mut ParseState,
    copied: bool,
    ts_ms: Option<i64>,
    payload: Raw,
) {
    let Some(r) = out.counting_record(&mut state.counts, copied) else {
        return;
    };
    let value = payload.value().unwrap_or_default();
    r.starts.receipt(&value);
    if let Some(w) = r.window.as_deref_mut() {
        w.note_time(ts_ms);
    }
    let Some(usage) = value.get("usage").and_then(Value::as_object) else {
        if let Some(w) = r.window.as_deref_mut() {
            w.lost_interval();
        }
        return;
    };
    let number = |key: &str| usage.get(key).and_then(Value::as_u64);
    let input = number("input_tokens");
    let output = number("output_tokens");
    let thinking = number("reasoning_output_tokens");
    let read = number("cached_input_tokens").unwrap_or(0);
    let written = number("cache_write_input_tokens").unwrap_or(0);
    let coverage = r.codex_charges();
    let (charged, continuous) = coverage.admission(value, &state.session);
    if coverage.is_empty() {
        r.codex_charged = None;
    }
    if let Some(w) = r.window.as_deref_mut() {
        // As before, the ordinary size includes the full reported cache,
        // even if an inconsistent input field is smaller.
        let input = input.map(|n| n.max(read.saturating_add(written)));
        let bill = charged.then(|| {
            // Codex includes reads and writes in the whole input count.
            let fresh = input
                .unwrap_or_default()
                .saturating_sub(read)
                .saturating_sub(written);
            Charge {
                types: [read, 0, written, fresh],
                output: output.unwrap_or_default(),
                thinking: thinking.unwrap_or_default(),
                at: ts_ms,
                done: true,
            }
        });
        let w = reply(w, ts_ms, r.next_model.as_deref());
        if !continuous {
            w.lost_interval();
        } else if !charged {
            w.repeated();
        }
        w.measured_with_charge(
            Usage {
                input,
                output,
                thinking,
            },
            bill,
        );
        r.starts.measured(w);
    }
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
    let (chars, _) = text_and_image_blocks(content, ImageRule::codex(None));
    if chars > 0 {
        let key = Key::part("reply_text");
        reply(w, ts_ms, model).reply_item(key, tokens_for_chars(chars));
    }
}

fn mcp_name(space: Option<&str>, name: &str) -> Option<String> {
    let space = space.filter(|s| s.starts_with("mcp__"))?;
    Some(format!("{space}/{name}"))
}

/// How Codex marks an output it cut short: a line of its own near the start
/// of a text block.
const CUT_MARKER: &str = "Warning: truncated output (original token count: ";
/// The marker counts only within this many bytes of a block's start.
const CUT_MARKER_WITHIN: usize = 512;

const MAX_WEIGHT_BYTES: usize = 1024 * 1024;

fn supported_text(text: &str) -> bool {
    !text.match_indices(':').any(|(at, _)| {
        at >= 4
            && text.as_bytes()[at - 4..]
                .get(..11)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"data:image/"))
    })
}

/// Fingerprints are in item order, but the meter needs spans in byte order.
fn output_weight(text: &str, ranges: &[(usize, usize)]) -> Option<(u64, Vec<u64>)> {
    // Bound the index, span and two count vectors together.
    if ranges.is_empty() || ranges.len() > MAX_WEIGHT_BYTES / 40 {
        return Some((start_token_meter::count(text)? + 10, Vec::new()));
    }
    let mut order: Vec<_> = (0..ranges.len()).collect();
    order.sort_unstable_by_key(|&i| ranges[i].0);
    let spans: Vec<_> = order.iter().map(|&i| ranges[i].0..ranges[i].1).collect();
    let (total, counts) = start_token_meter::count_within(text, &spans)?;
    let mut within = vec![0; ranges.len()];
    for (i, count) in order.into_iter().zip(counts) {
        within[i] = count;
    }
    Some((total + 10, within))
}

/// Preserve the cut scan and whole-output proof independently of weighting.
fn inspect_output(
    output: Raw,
    items: &[SavedItem],
    chars: usize,
) -> (Option<u64>, bool, u64, Vec<u64>) {
    let mut hidden = None;
    let mut scan_cut = |text: &str| {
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
    let direct = output.str();
    if let Some(text) = &direct {
        scan_cut(text);
    }
    let mut supported = chars > 0;
    let mut joined = String::new();
    // Reuse the original multi-item fingerprint buffer and separator rule.
    let proof = items.len() > 1 && output.is_array();
    let mut separator = false;
    let mut append = |text: &str| {
        if proof || joined.len() + text.len() + usize::from(separator) <= MAX_WEIGHT_BYTES {
            if separator {
                joined.push('\n');
            }
            joined.push_str(text);
            separator = !proof || !joined.is_empty();
        }
    };
    let blocks = if output.is_object() && output.raw_len() <= MAX_WEIGHT_BYTES {
        vec![output]
    } else {
        output.elements().unwrap_or_default()
    };
    for raw in blocks {
        let Some(raw_text) = raw.text() else {
            continue;
        };
        // Plain array strings contribute length but no fingerprint evidence.
        if raw_text.starts_with('"') {
            if !proof
                && raw.raw_len() <= MAX_WEIGHT_BYTES
                && let Some(text) = raw.str()
            {
                append(&text);
            } else {
                supported = false;
            }
            continue;
        }
        let owned: Option<String>;
        let Some(view) = decode_view!(raw_text, owned, BlockView) else {
            supported = false;
            continue;
        };
        let text = view.text.str();
        supported &= match view.kind.str().as_deref() {
            Some("text" | "input_text" | "output_text") => text.is_some(),
            Some("image" | "input_image" | "output_image") => text.is_none(),
            _ => false,
        };
        if let Some(text) = text {
            if output.is_array() {
                scan_cut(&text);
            }
            append(&text);
        }
    }
    let text = direct.as_deref().unwrap_or(&joined);
    let mut ranges = Vec::new();
    let whole = items.len() > 1
        && !output.is_object()
        && items.iter().all(|item| match item {
            SavedItem::Command {
                fingerprint: Some(f),
                ..
            }
            | SavedItem::Mcp {
                fingerprint: Some(f),
                ..
            } => f.find(text, &mut ranges),
            _ => false,
        });
    let counted = if supported && text.chars().count() == chars && supported_text(text) {
        output_weight(text, if whole { &ranges } else { &[] })
    } else {
        None
    };
    let (weight, within) = counted.unwrap_or_else(|| (tokens_for_chars(chars), Vec::new()));
    (hidden, whole, weight, within)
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

fn connector_tool<'a>(app: &str, tool: &'a str) -> &'a str {
    let prefix = app.replace([' ', '-'], "_");
    match tool.split_at_checked(prefix.len()) {
        Some((head, tail))
            if head.eq_ignore_ascii_case(&prefix) && tail.starts_with(['_', '.', '-']) =>
        {
            tail.trim_start_matches(['_', '.', '-'])
        }
        _ => tool,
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

fn image_rule(out: &mut LineSink, state: &mut ParseState, copied: bool) -> ImageRule {
    let active = out.counter(state, copied).is_some();
    ImageRule::codex(match state.counts.last() {
        Some(r) if active && !r.turn_model_missing => r.next_model.as_deref(),
        _ => None,
    })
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
    let mut tokens = 0u64;
    let mut images = 0;
    let rule = image_rule(out, state, copied);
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
            Some("agent_message") => text_and_image_blocks(item.content, rule),
            Some("function_call_output" | "custom_tool_call_output") => {
                content_chars_and_images(item.output, rule)
            }
            Some("compaction" | "context_compaction") => {
                // Codex's estimate_compaction_content_length divides out the
                // roughly threefold ciphertext and replay-cache overhead.
                let encrypted = item.encrypted_content.str();
                (
                    encrypted.map_or(0, |text| text.len().div_ceil(3)),
                    Images::default(),
                )
            }
            _ => continue,
        };
        tokens = tokens
            .saturating_add(tokens_for_chars(chars))
            .saturating_add(item_images.tokens);
        images += item_images.count;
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
) -> (usize, Images) {
    let rule = image_rule(out, state, copied);
    let (chars, mut images) = text_and_image_blocks(payload.content, rule);
    let role = payload.role.str();
    let role = role.as_deref().unwrap_or("");
    if !matches!(role, "developer" | "user") {
        return (chars, images);
    }
    let groups = text_groups(ctx, role, payload, false);
    // Split the whole message estimate so rounding each group cannot change it.
    let weights: Vec<_> = groups
        .iter()
        .map(|(_, _, text, _)| text.chars() as u64)
        .collect();
    let shares = kinds::split_tokens(tokens_for_chars(chars), &weights);
    let unclassified_chars = if groups.is_empty() { chars } else { 0 };
    for ((kind, part, ..), tokens) in groups.into_iter().zip(shares) {
        if tokens > 0 {
            let slot = Slot::plain(kind, part);
            out.record(state, day, slot, tokens, 0, None, ts, copied);
        }
    }
    if images.count > 0
        && let Verdict::Count { kind, part } = kinds::image(ctx, None)
    {
        let slot = Slot::plain(kind, part);
        let Images { tokens, count } = std::mem::take(&mut images);
        out.record(state, day, slot, tokens, count, None, ts, copied);
    }
    (unclassified_chars, images)
}

/// Readable text and images in Codex content blocks.
fn text_and_image_blocks(content: Raw, rule: ImageRule) -> (usize, Images) {
    let Some(blocks) = content.elements() else {
        return (0, Images::default());
    };
    let mut joined = Joined::default();
    let mut images = Images::default();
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
            Some("input_image" | "image") => images.add(block.image_tokens(rule)),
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
    let rule = image_rule(out, state, copied);
    let (_, images) = content_chars_and_images(payload.content, rule);
    // Every text block of both roles is classified.
    let counting = out.counter(state, copied).is_some();
    let mut wrapper = if role == "user" { 6 } else { 4 };
    for (kind, part, joined, text) in text_groups(ctx, role, payload, counting) {
        if !joined.is_empty() {
            let slot = Slot::plain(kind, part);
            let length = tokens_for_chars(joined.chars());
            if let Some(w) = out.counter(state, copied) {
                let weight = text
                    .as_deref()
                    .filter(|s| supported_text(s))
                    .and_then(start_token_meter::count)
                    .map_or(length, |n| n + std::mem::take(&mut wrapper));
                w.entered_weighted(Key::part(part.as_str()), length, weight);
            }
            out.composition(state, day, slot, length, 0, None, ts, copied);
        }
    }
    if images.count > 0 {
        if let Verdict::Count { kind, part } = kinds::image(ctx, None) {
            let slot = Slot::plain(kind, part);
            let Images { tokens, count } = images;
            out.record(state, day, slot, tokens, count, None, ts, copied);
        }
    }
}

type Group = (Kind, Part, Joined, Option<String>);

/// Only aligned labels have a position in the content array.
pub(super) fn content_labels(payload: &CodexPayload, len: usize) -> Option<Vec<Option<String>>> {
    payload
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
        .filter(|labels: &Vec<Option<String>>| labels.len() == len)
}

/// The counted text blocks of a message, joined per kind and part in
/// first-seen order. Codex's per-block `content_item_kinds` labels apply only
/// when they line up with the blocks.
fn text_groups(ctx: &LineCtx, role: &str, payload: &CodexPayload, counting: bool) -> Vec<Group> {
    let Some(blocks) = payload.content.elements() else {
        return Vec::new();
    };
    let label_texts = content_labels(payload, blocks.len());
    let mut groups: Vec<Group> = Vec::new();
    let mut remaining = MAX_WEIGHT_BYTES;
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
        let prior = groups
            .iter()
            .position(|(k, p, ..)| (*k, *p) == (kind, part));
        let i = prior.unwrap_or_else(|| {
            groups.push((kind, part, Joined::default(), counting.then(String::new)));
            groups.len() - 1
        });
        let (_, _, joined, visible) = &mut groups[i];
        if let Some(buf) = visible {
            let bytes = text.len() + usize::from(prior.is_some());
            if bytes > remaining
                || !matches!(
                    view.kind.str().as_deref(),
                    Some("text" | "input_text" | "output_text")
                )
            {
                *visible = None;
            } else {
                remaining -= bytes;
                if prior.is_some() {
                    buf.push('\n');
                }
                buf.push_str(&text);
            }
        }
        joined.push(&text);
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

fn item_status(view: &ItemView<'_>) -> CallStatus {
    // Failed only when the item says so. A declined call did not fail. No
    // status, or one not known here, is no statement either way.
    match view.status.str().as_deref() {
        Some("completed" | "declined") => CallStatus::Ok,
        Some("failed") => CallStatus::Failed,
        _ => CallStatus::Unknown,
    }
}

/// A call made directly writes its item under the call's `own` ID, one made
/// inside a code cell under an `exec-` ID.
fn item_call(item: &ItemView<'_>, own: bool) -> ItemCall {
    match item.source.str().as_deref() {
        _ if own => ItemCall::Result,
        Some("user_shell" | "unified_exec_interaction") => ItemCall::Nobody,
        _ if item.id.str().is_some_and(|id| id.starts_with("exec-")) => ItemCall::Counted,
        _ => ItemCall::Result,
    }
}

/// The two calls whose result holds what a code cell ran.
fn is_cell(class: &CallClass) -> bool {
    matches!(class.tool.as_str(), "exec" | "wait")
}

const SEARCH_SERVICE: &str = "connector_openai_search_service";

/// One finished item's class and the row its call counts in.
fn item_key(
    item: &SavedItem,
    part: &InnerItem<'_>,
    class: &CallClass,
    labels: bool,
    images: u64,
) -> (CallClass, Key) {
    let (class, command) = part.class(class);
    let mut key = result_key(&class, labels, command, images);
    match item {
        SavedItem::Mcp {
            surface: Some(f), ..
        } => key.1 = Some(f.id().into()),
        SavedItem::Mcp { remote: true, .. } if matches!(part, InnerItem::Mcp { .. }) => {
            let name = "codex_apps/connector_openai_browser";
            key.1 = Some(kinds::names::visible(name, labels));
        }
        SavedItem::Mcp {
            app: Some(app),
            tool,
            ..
        } => {
            key.0 = "connector".into();
            let op = connector_tool(app, tool);
            let name = kinds::names::connector_name(app, op);
            key.1 = Some(kinds::names::visible(&name, labels));
        }
        _ => {}
    }
    (class, key)
}

/// The programs that ran beside a command's main one, each once.
fn beside(rows: &[ResultRow]) -> impl Iterator<Item = Key> + '_ {
    (rows.iter().filter(|row| row.beside)).map(|row| row.key.clone())
}

/// The same for a command whose output is not divided here.
fn programs(class: &CallClass, key: &Key) -> Vec<Key> {
    beside(&result_rows(class, key.clone(), None, [0; 3], Vec::new())).collect()
}

/// Keep status and product only when counting this item's call.
fn saved_item(
    item: &ItemView<'_>,
    counting: bool,
    labels: bool,
    call: ItemCall,
    tagged: bool,
    view_type: &mut Option<Box<str>>,
) -> Option<SavedItem> {
    let kind = item.kind.str();
    let status = if counting {
        item_status(item)
    } else {
        CallStatus::Unknown
    };
    if counting && kind.as_deref() == Some("ImageView") {
        *view_type = Some(super::file::file_type(item.path.str().as_deref()));
    }
    let output = item.aggregated_output.str();
    let saved = match kind.as_deref()? {
        "CommandExecution" => SavedItem::Command {
            labels,
            call,
            fingerprint: output.as_deref().filter(|_| counting).map(Fingerprint::new),
            status,
            cwd: item.cwd.str().map(Cow::into_owned),
            command: match item.command.value() {
                Some(Value::Array(words)) => kinds::command_words_script(&words),
                Some(Value::String(text)) => text,
                _ => String::new(),
            },
            parsed: Vec::new(),
            output_lines: (output.as_deref()).map(|output| line_count(output) as u64),
            output_chars: output.map_or(0, |output| output.chars().count() as u64),
        },
        "McpToolCall" => {
            let server = item.server.str().unwrap_or_default();
            let tool = item.tool.str().unwrap_or_default();
            let result = item.result.value();
            let meta = result.as_ref().and_then(|r| r.get("_meta"));
            let surface = kinds::codex_surface(&server, &tool, meta.filter(|_| tagged));
            let has_id = |expected: &str| {
                server == "codex_apps"
                    && [item.app_id, item.connector_id]
                        .iter()
                        .any(|id| id.str().as_deref() == Some(expected))
            };
            let search = has_id(SEARCH_SERVICE);
            let remote = search || has_id("connector_openai_browser");
            let (output, images) = result
                .map(|result| {
                    super::super::measure::extract_blocks_text_and_images(
                        result.get("content"),
                        ImageRule::codex(None),
                    )
                })
                .unwrap_or_default();
            let output_chars = output.chars().count() as u64;
            let fingerprint = (counting && !output.is_empty()).then(|| Fingerprint::new(&output));
            // Keep the MCP checkpoint when the result still needs evidence.
            // Only a verified remote can carry the search ID as its server.
            if search
                && fingerprint.is_none()
                && images.count == 0
                && (call == ItemCall::Counted || status == CallStatus::Unknown)
            {
                return Some(SavedItem::WebSearch {
                    labels,
                    call,
                    output_chars,
                });
            }
            SavedItem::Mcp {
                labels,
                call,
                fingerprint,
                status,
                app: (counting && labels && !remote)
                    .then(|| item.app_name.str().map(Cow::into_owned))
                    .flatten(),
                server: if search {
                    SEARCH_SERVICE.into()
                } else {
                    server.into_owned()
                },
                tool: tool.into_owned(),
                remote,
                surface,
                image: images.count > 0,
                output_chars,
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
                SavedItem::WebSearch {
                    labels,
                    call,
                    output_chars,
                }
            } else {
                SavedItem::Extension {
                    labels,
                    call,
                    name,
                    output_chars,
                }
            }
        }
        _ => return None,
    };
    Some(saved)
}

fn inner_item(item: &SavedItem) -> InnerItem<'_> {
    match item {
        SavedItem::Command {
            cwd,
            command,
            output_chars,
            output_lines,
            ..
        } => InnerItem::Command {
            cwd: cwd.as_deref(),
            command,
            output_lines: *output_lines,
            output_chars: *output_chars,
        },
        SavedItem::Mcp {
            remote: true,
            server,
            output_chars,
            ..
        } if server == SEARCH_SERVICE => InnerItem::WebSearch {
            output_chars: *output_chars,
        },
        SavedItem::Mcp {
            server,
            tool,
            surface,
            output_chars,
            ..
        } => InnerItem::Mcp {
            surface: *surface,
            server,
            tool,
            output_chars: *output_chars,
        },
        SavedItem::Extension {
            name, output_chars, ..
        } => InnerItem::Extension {
            name,
            output_chars: *output_chars,
        },
        SavedItem::WebSearch { output_chars, .. } => InnerItem::WebSearch {
            output_chars: *output_chars,
        },
    }
}
