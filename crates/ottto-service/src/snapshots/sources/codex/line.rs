//! Codex usage readers for one rollout line: the cumulative and last-response
//! token totals of a `token_count` event, the model context window, the line's
//! envelope time and its usage event identity.

use serde_json::Value;

use crate::composition_kinds::names::ends_as_codex_item;
use crate::snapshots::cache_observations::{self, OwnedRequest};
use crate::snapshots::scan::json_fields::{string_at, u64_at};
use crate::snapshots::scan_index::file_set_digest::sha256_hex;
use crate::snapshots::*;
use crate::snapshots::{
    raw_value_at, timestamp_is_after, usage_object_has_numeric_field, SnapshotAccumulator,
    UsageCosts, UsageTotals,
};

pub(in crate::snapshots) fn codex_total_usage(value: &Value) -> Option<UsageTotals> {
    let root = value
        .pointer("/token_count/info/total_token_usage")
        .or_else(|| value.pointer("/payload/info/total_token_usage"))
        .or_else(|| value.pointer("/payload/total_token_usage"))
        .or_else(|| value.pointer("/total_token_usage"))?;
    codex_usage_from_root(root, true)
}

pub(in crate::snapshots) fn codex_last_usage(value: &Value) -> Option<UsageTotals> {
    codex_usage_from_root(codex_last_usage_root(value)?, false)
}

/// The one `last_token_usage` root the parser admits (shared with the group
/// proof).
pub(in crate::snapshots) fn codex_last_usage_root(value: &Value) -> Option<&Value> {
    value
        .pointer("/token_count/info/last_token_usage")
        .or_else(|| value.pointer("/payload/info/last_token_usage"))
        .or_else(|| value.pointer("/payload/last_token_usage"))
        .or_else(|| value.pointer("/last_token_usage"))
}

pub(in crate::snapshots) fn codex_model_context_window(value: &Value) -> Option<u64> {
    raw_value_at(value, &["token_count", "info", "model_context_window"])
        .or_else(|| raw_value_at(value, &["payload", "info", "model_context_window"]))
        .or_else(|| raw_value_at(value, &["info", "model_context_window"]))
        .and_then(Value::as_u64)
        .filter(|window| *window > 0)
}

/// A Codex line's own envelope time, the same on every read route.
pub(in crate::snapshots) fn codex_line_timestamp(value: &Value) -> Option<String> {
    string_at(value, &["timestamp"])
        .or_else(|| string_at(value, &["time"]))
        .or_else(|| string_at(value, &["created_at"]))
}

pub(in crate::snapshots) fn codex_usage_event_identity(value: &Value) -> Option<String> {
    // The digest is never uploaded; it is persisted only in the local
    // durable-tail store. Hash the complete
    // content-free token_count record so an exact duplicated physical line is
    // idempotent without pretending that equal cumulative counters identify a
    // provider response. Native ordinals naturally participate when present.
    codex_last_usage(value)?;
    let event = value.to_string();
    Some(sha256_hex(&["codex_usage_event:v1", event.as_str()]))
}

fn codex_usage_from_root(root: &Value, cumulative: bool) -> Option<UsageTotals> {
    if !usage_object_has_numeric_field(
        root,
        &[
            "input_tokens",
            "inputTokens",
            "output_tokens",
            "outputTokens",
            "cache_read_tokens",
            "cached_input_tokens",
            "cachedInputTokens",
            "cache_write_tokens",
            "cache_write_input_tokens",
            "cacheWriteTokens",
            "cache_creation_tokens",
            "cacheCreationInputTokens",
            "reasoning_output_tokens",
            "request_count",
            "requests",
        ],
    ) {
        return None;
    }
    let input_details = root
        .get("input_tokens_details")
        .or_else(|| root.get("prompt_tokens_details"));
    // Keep Codex input inclusive here. Snapshot provenance declares
    // `input_token_scope=inclusive_cached`, and backend ingest subtracts the
    // observed read/write subsets exactly once. Normalizing in both places
    // would undercount fresh input.
    let mut usage = UsageTotals {
        input_tokens: u64_at(root, &["input_tokens"])
            .or_else(|| u64_at(root, &["inputTokens"]))
            .unwrap_or_default(),
        output_tokens: u64_at(root, &["output_tokens"])
            .or_else(|| u64_at(root, &["outputTokens"]))
            .unwrap_or_default(),
        cache_read_tokens: u64_at(root, &["cache_read_tokens"])
            .or_else(|| u64_at(root, &["cached_input_tokens"]))
            .or_else(|| u64_at(root, &["cachedInputTokens"]))
            .or_else(|| input_details.and_then(|details| u64_at(details, &["cached_tokens"])))
            .unwrap_or_default(),
        // Current Codex JSONL exposes reads but not writes. Accept OpenAI's
        // newer cache-write aliases now so a future CLI can become complete
        // without another wire-contract change.
        cache_creation_5m_tokens: u64_at(root, &["cache_write_tokens"])
            .or_else(|| u64_at(root, &["cache_write_input_tokens"]))
            .or_else(|| u64_at(root, &["cacheWriteTokens"]))
            .or_else(|| u64_at(root, &["cache_creation_tokens"]))
            .or_else(|| u64_at(root, &["cacheCreationInputTokens"]))
            .or_else(|| {
                input_details.and_then(|details| {
                    u64_at(details, &["cache_write_tokens"])
                        .or_else(|| u64_at(details, &["cache_write_input_tokens"]))
                })
            })
            .unwrap_or_default(),
        cache_creation_1h_tokens: 0,
        reasoning_output_tokens: u64_at(root, &["reasoning_output_tokens"]).unwrap_or_default(),
        unattributed_total_tokens: 0,
        request_count: u64_at(root, &["request_count"])
            .or_else(|| u64_at(root, &["requests"]))
            .unwrap_or_default(),
        costs: UsageCosts::default(),
    };
    if usage.request_count == 0 && (cumulative || !usage.is_zero()) {
        usage.request_count = 1;
    }
    Some(usage)
}

/// This response's effective input context from a Codex `token_count` event:
/// `last_token_usage.input_tokens`, the usage of the single API response the
/// event reports (the sibling `total_token_usage` is the session-wide running
/// sum). Already includes the cached prefix — `cached_input_tokens` is a subset
/// of `input_tokens`, not an addend — so it is the window-comparable context on
/// its own. `None` for lines carrying no per-response usage, and 0 for the
/// zero-usage event Codex emits at a compaction.
///
/// Pointer fallbacks mirror `codex_total_usage` so both survive the same
/// rollout-shape variations.
pub(in crate::snapshots) fn codex_last_turn_input_context(value: &Value) -> Option<u64> {
    let root = value
        .pointer("/token_count/info/last_token_usage")
        .or_else(|| value.pointer("/payload/info/last_token_usage"))
        .or_else(|| value.pointer("/payload/last_token_usage"))
        .or_else(|| value.pointer("/last_token_usage"))?;
    u64_at(root, &["input_tokens"]).or_else(|| u64_at(root, &["inputTokens"]))
}

pub(in crate::snapshots) fn codex_total_usage_has_request_count(value: &Value) -> bool {
    let Some(root) = value
        .pointer("/token_count/info/total_token_usage")
        .or_else(|| value.pointer("/payload/info/total_token_usage"))
        .or_else(|| value.pointer("/payload/total_token_usage"))
        .or_else(|| value.pointer("/total_token_usage"))
    else {
        return false;
    };
    u64_at(root, &["request_count"])
        .or_else(|| u64_at(root, &["requests"]))
        .is_some()
}

pub(in crate::snapshots) fn codex_cache_request(
    value: &Value,
    accumulator: &SnapshotAccumulator,
) -> Option<OwnedRequest> {
    let slot = cache_observations::codex_slot(
        value,
        accumulator.latest_model.clone(),
        accumulator.latest_reasoning_effort.clone(),
    )?;
    let compaction_before = accumulator
        .compaction_timestamps
        .last()
        .is_some_and(|timestamp| {
            accumulator.cache_requests.last().map_or(true, |prior| {
                timestamp_is_after(timestamp, &prior.slot.occurred_at)
            })
        });
    Some(OwnedRequest {
        slot,
        ordering: if accumulator.cache_active_turns.len() > 1 {
            "ambiguous"
        } else {
            "sequential"
        }
        .into(),
        compaction_before,
        configuration_changed: false,
        configuration_witness: accumulator.cache_configuration_witness.clone(),
        idle_seconds: accumulator.cache_pending_idle,
    })
}

#[cfg(test)]
pub(in crate::snapshots) fn apply_codex_line(value: &Value, accumulator: &mut SnapshotAccumulator) {
    apply_codex_line_with_raw(value, accumulator, None);
}

pub(in crate::snapshots) fn apply_codex_line_with_raw(
    value: &Value,
    accumulator: &mut SnapshotAccumulator,
    raw: Option<&str>,
) {
    apply_codex_envelope_line(value, accumulator);
    if let Some(meta) = codex_session_meta_payload(value) {
        accumulator
            .session_start
            .fence_repeated_codex_tools_header(meta);
    }
    if string_eq_at(value, &["type"], "session_meta") {
        accumulator.session_start.note_codex_session_meta(value);
    }
    accumulator.configure_codex_ownership(value);
    // The start's token state opens at the file's first header once its
    // fork classification is known, whether or not ownership is decided yet,
    // so every route (legacy bootstrap or not) opens it the same way.
    if string_eq_at(value, &["type"], "session_meta") {
        let fork = accumulator.codex_is_fork;
        accumulator
            .session_start
            .observe_codex_tokens_row(value, fork, None);
    }
    if !accumulator.codex_record_is_owned(value) {
        return;
    }
    let bootstrap = std::mem::take(&mut accumulator.codex_legacy_bootstrap_buffer);
    for bootstrap_value in &bootstrap {
        apply_codex_owned_line(bootstrap_value, accumulator, None);
    }
    apply_codex_owned_line(value, accumulator, raw);
}

fn apply_codex_owned_line(value: &Value, accumulator: &mut SnapshotAccumulator, raw: Option<&str>) {
    // The start's token state sees the row before its opening content (so
    // the input rules run before a block is counted) and seals after the
    // row's usage admission.
    let listening = accumulator.session_start.codex_tokens_listening();
    if listening {
        let fork = accumulator.codex_is_fork;
        // Pairing reads the session id before this row's id fallback below;
        // the usage decode reads it after, so the two decodes stay separate.
        let session = string_eq_at(value, &["type"], "token_usage_record")
            .then(|| accumulator.source_session_id.clone())
            .flatten();
        accumulator
            .session_start
            .observe_codex_tokens_row(value, fork, session.as_deref());
    }
    apply_codex_owned_row(value, accumulator, raw);
    if listening {
        let first_turn = accumulator.first_turn_context_tokens;
        accumulator.session_start.seal_codex_tokens(first_turn);
    }
}

/// Only owned rows reach this point. An absent clock is never restarted.
fn note_active_event(acc: &mut SnapshotAccumulator, value: &Value, at: Option<i128>) {
    let Some(clock) = acc.codex_active.as_mut() else {
        return;
    };
    let kind = value.get("type").and_then(Value::as_str);
    let payload = value.get("payload");
    let event = payload.and_then(|p| p.get("type")).and_then(Value::as_str);
    let reply_or_result = kind == Some("token_usage_record")
        || (kind == Some("response_item")
            && matches!(
                event,
                Some(
                    "function_call_output" | "custom_tool_call_output" | "local_shell_call_output"
                )
            ));
    if !clock.started() {
        let user = kind == Some("user_message")
            || event == Some("user_message")
            || (event == Some("message") && string_eq_at(value, &["payload", "role"], "user"));
        if !user {
            if reply_or_result {
                acc.codex_active = None;
            }
            return;
        }
    } else if !reply_or_result {
        return;
    }
    if let Some(at) = at.and_then(|n| i64::try_from(n).ok()) {
        clock.note(at);
    } else {
        acc.codex_active = None;
    }
}

fn apply_codex_owned_row(value: &Value, accumulator: &mut SnapshotAccumulator, raw: Option<&str>) {
    let first_turn_unset = accumulator.first_turn_context_tokens.is_none();
    if accumulator.origin.originator.as_deref() == Some("codex_sdk_ts") {
        crate::snapshots::scan::host_dispatch::conductor::user_item(accumulator, value);
    }
    codex_opening_content(value, accumulator, raw);
    if string_eq_at(value, &["type"], "turn_context") {
        if let Some(payload) = value.get("payload").and_then(Value::as_object) {
            let metadata = payload
                .iter()
                .filter(|(field, _)| {
                    !matches!(
                        field.as_str(),
                        "turn_id" | "root_turn_id" | "summary" | "timestamp" | "usage"
                    )
                })
                .map(|(field, value)| (field.clone(), value.clone()))
                .collect::<serde_json::Map<_, _>>();
            if !metadata.is_empty() {
                // Domain-separated SHA-256 (an H value in the durable store).
                accumulator.cache_configuration_witness = Some(sha256_hex(&[
                    "ottto-cache-configuration-witness:v1",
                    Value::Object(metadata).to_string().as_str(),
                ]));
            }
        }
    }
    let task_complete = string_eq_at(value, &["payload", "type"], "task_complete");
    if task_complete || string_eq_at(value, &["payload", "type"], "turn_aborted") {
        let closed = string_at(value, &["payload", "turn_id"])
            .is_some_and(|turn| accumulator.cache_active_turns.remove(&turn));
        // A request consumes the pending pause. Before the very first request
        // there is no pause to consume, so an empty first turn needs both checks.
        if task_complete
            || (closed
                && accumulator.cache_pending_idle.is_none()
                && !accumulator.cache_requests.is_empty())
        {
            accumulator.cache_task_complete_at = string_at(value, &["timestamp"]);
        }
    }
    if string_eq_at(value, &["payload", "type"], "task_started") {
        codex_user_turn_content(value, accumulator);
        if let Some(turn) = string_at(value, &["payload", "turn_id"]) {
            accumulator.codex_dictionary_slots.active_turns.note(&turn);
            accumulator.cache_active_turns.insert(turn);
        }
        accumulator.cache_pending_idle = accumulator
            .cache_task_complete_at
            .as_deref()
            .zip(value.get("timestamp").and_then(Value::as_str))
            .and_then(|(end, start)| cache_observations::elapsed_seconds(end, start));
    }
    if let Some(request) = codex_cache_request(value, accumulator) {
        accumulator.cache_requests.push(request);
        accumulator.cache_pending_idle = None;
    }
    // Usage decodes after this fallback; the start's pairing read the id
    // before it, so the two decodes stay separate.
    if accumulator.source_session_id.is_none() {
        accumulator.source_session_id = resolve_codex_identity_option(
            codex_identity_at(value, &["session_meta", "payload", "id"])
                .or_else(|| codex_identity_at(value, &["payload", "id"]))
                .or_else(|| codex_identity_at(value, &["session_id"]))
                .or_else(|| codex_identity_at(value, &["sessionId"])),
        );
    }
    // Raw session-origin (siblings of `id` in session_meta.payload). The
    // session_meta line carries these; other lines yield None, so first-seen
    // (guarded by is_none) keeps the authoritative session_meta values.
    if accumulator.origin.thread_source.is_none() {
        accumulator.origin.thread_source =
            string_at(value, &["session_meta", "payload", "thread_source"])
                .or_else(|| string_at(value, &["payload", "thread_source"]));
    }
    if accumulator.origin.source.is_none() && accumulator.origin.source_subagent.is_none() {
        if let Some(src) = raw_value_at(value, &["session_meta", "payload", "source"])
            .or_else(|| raw_value_at(value, &["payload", "source"]))
        {
            if let Some(text) = src.as_str() {
                accumulator.origin.source = Some(text.to_string());
            } else if src.is_object() {
                // Codex subagent form: source = { "subagent": { "thread_spawn": .. } }.
                accumulator.origin.source_subagent = Some(src.get("subagent").is_some());
                accumulator.origin.parent_session_ref = resolve_codex_identity_option(
                    codex_identity_at(src, &["subagent", "thread_spawn", "parent_thread_id"]),
                );
            }
        }
    }
    if accumulator.origin.originator.is_none() {
        accumulator.origin.originator =
            string_at(value, &["session_meta", "payload", "originator"])
                .or_else(|| string_at(value, &["payload", "originator"]));
    }
    if accumulator.origin.agent_role.is_none() {
        accumulator.origin.agent_role =
            string_at(value, &["session_meta", "payload", "agent_role"])
                .or_else(|| string_at(value, &["payload", "agent_role"]));
    }
    let timestamp = codex_line_timestamp(value);
    let at = accumulator.note_time(timestamp.clone());
    note_active_event(accumulator, value, at);
    codex_prompt_content(value, accumulator);
    accumulator.set_model(
        string_at(value, &["turn_context", "payload", "model"])
            .or_else(|| string_at(value, &["payload", "model"]))
            .or_else(|| string_at(value, &["model"])),
    );
    codex_workspace_content(value, accumulator);
    let selector = codex_selector_from_line(value);
    accumulator.set_selector(selector.clone());
    accumulator.note_codex_thread_settings(value);
    if let Some(effort) = codex_reasoning_effort(value) {
        accumulator.latest_reasoning_effort = Some(effort);
    }
    // Track the running turn id from `turn_context` (the token_count event that
    // emits usage carries none). It keys each usage row's protected tier
    // replay. Lines without a turn id leave the running value intact.
    if let Some(turn_id) = string_at(value, &["turn_context", "payload", "turn_id"])
        .or_else(|| string_at(value, &["payload", "turn_id"]))
    {
        accumulator.latest_turn_id = Some(turn_id);
    }
    // Codex compaction (auto or manual `/compact`) writes a top-level
    // `type=compacted` rollout record carrying the `replacement_history` that
    // supersedes the compacted turns. Codex also emits an
    // `event_msg`/`context_compacted` UI event for the same compaction a few
    // milliseconds later; the two are strictly paired, so count the rollout
    // record only — counting both would double every compaction. The rollout
    // record is the state mutation itself, which makes it the Codex analogue of
    // the `isCompactSummary` record the Claude parser counts.
    if string_eq_at(value, &["type"], "compacted") {
        accumulator.compaction_count += 1;
        if let Some(timestamp) = timestamp.clone() {
            // `before` is the session's current "last" value: the last owned
            // non-zero request before this marker, in the posture measure.
            // Its counted position only when that size is the last counted one.
            let request_index = accumulator
                .counted_requests
                .and_then(|counted| counted.marker_index());
            accumulator.codex_compaction_sizes.note_marker(
                &timestamp,
                accumulator.last_turn_context_tokens,
                request_index,
            );
            accumulator.compaction_timestamps.push(timestamp);
        }
    }
    // Context posture watermarks for this response. Codex states the per-turn
    // usage directly in `last_token_usage`, so read it off the event rather
    // than reusing the cumulative delta computed below. The delta agrees with
    // `last_token_usage` on a healthy sequence, but not on the two cases that
    // matter here: a duplicated `token_count` event (Codex emits these) yields
    // a zero delta while `last_token_usage` still states the turn's true
    // context, and a non-monotonic cumulative (session restart) makes the delta
    // the whole session's input rather than one turn's — which would post a
    // wildly inflated peak.
    //
    // The value needs no cache adjustment: unlike Claude's `message.usage`,
    // Codex `input_tokens` is INCLUSIVE of `cached_input_tokens` (hence
    // `input_token_scope=inclusive_cached` in this snapshot's provenance), so
    // it already IS the prompt volume the model saw. Adding cache reads on top
    // — the Claude-side `effective_input_context()` formula — would nearly
    // double a cache-heavy turn and report a long session as filling more than
    // its own context window.
    let context_tokens = codex_last_turn_input_context(value);
    let posture_before = accumulator.last_turn_context_tokens;
    if let Some(context_tokens) = context_tokens {
        // The `token_count` event Codex emits at a compaction reports zero
        // usage; it observed no context, so it must not become the baseline.
        if context_tokens > 0 {
            // The window that bounded THIS prompt, read off the same record,
            // so each watermark keeps its own window when Codex changes it
            // mid-session. One lookup on the already parsed record.
            let window = codex_model_context_window(value);
            if accumulator.first_turn_context_tokens.is_none() {
                accumulator.first_turn_context_tokens = Some(context_tokens);
                accumulator.first_turn_context_window_tokens = window;
            }
            // Peak ties: the first record that reached the peak keeps its
            // window; a later equal record only fills a window that is still
            // missing, and never replaces a known one.
            if context_tokens > accumulator.peak_context_fill_tokens
                || (context_tokens == accumulator.peak_context_fill_tokens
                    && accumulator.peak_context_fill_window_tokens.is_none())
            {
                accumulator.peak_context_fill_window_tokens = window;
            }
            accumulator.peak_context_fill_tokens =
                accumulator.peak_context_fill_tokens.max(context_tokens);
            accumulator.last_turn_context_tokens = Some(context_tokens);
            // As-is, including None: a later record without a window must not
            // keep an older record's window under its own watermark.
            accumulator.last_turn_context_window_tokens = window;
            accumulator
                .local_context_points
                .push(timestamp.as_deref(), context_tokens);
        }
    }
    // Usage-counting V2 (configured parsers only): version decision on the
    // first owned record, turn lifecycle and native `token_usage_record`s.
    accumulator.observe_codex_counting_line(value, timestamp.as_deref(), &selector);
    let mut counted = false;
    if let Some(usage) = codex_total_usage(value) {
        // Codex cumulative totals carry request_count as a session-wide count.
        // When the field is missing the parser defaults it to 1 so deltas
        // would yield 0 requests. Track the implicit case and override the
        // delta's request_count to 1 so the bucket row reflects "one turn
        // observed at this hour" — matching v5's note_activity behavior.
        let implicit_request_count = if codex_total_usage_has_request_count(value) {
            None
        } else {
            Some(1)
        };
        // Tier stamps go onto THIS turn's usage row only — the per-line
        // selector, never merged into current_selector — so they never leak
        // into later turns of the same session.
        let mut usage_selector = selector;
        #[cfg(test)]
        crate::snapshots::older_build_logs_tier(
            &mut usage_selector,
            accumulator.latest_turn_id.as_deref(),
        );
        let model = string_at(value, &["token_count", "info", "model"])
            .or_else(|| string_at(value, &["payload", "info", "model"]))
            .or_else(|| string_at(value, &["turn_context", "payload", "model"]))
            .or_else(|| string_at(value, &["payload", "model"]));
        let applied_tier = accumulator.codex_tier_replay.as_mut().and_then(|replay| {
            replay.selector(
                value,
                &mut usage_selector,
                &accumulator.current_selector,
                model.as_deref().or(accumulator.latest_model.as_deref()),
                accumulator.latest_reasoning_effort.as_deref(),
                accumulator.latest_turn_id.as_deref(),
            )
        });
        accumulator.stamp_codex_thread_tier(&mut usage_selector);
        // Stamp this response's long-context price bucket on the same per-line
        // selector, after the tier replay key above (which must not change): a
        // prompt over the model's provider line bills the whole request at the
        // long rate. The size is the already-parsed per-response
        // `last_token_usage.input_tokens`; no price line, no stamp.
        if !usage_selector.context.contains_key("context_bucket") {
            let bucket = model
                .as_deref()
                .or(accumulator.latest_model.as_deref())
                .zip(context_tokens)
                .and_then(|(model, prompt_tokens)| provider_context_bucket(model, prompt_tokens));
            if let Some(bucket) = bucket {
                usage_selector.insert(
                    "context_bucket",
                    bucket.to_string(),
                    "derived_from_last_token_usage",
                );
            }
        }
        let last_usage = codex_last_usage(value);
        let usage_event_identity = codex_usage_event_identity(value);
        let admitted = accumulator.set_cumulative_usage_with_selector(
            model.clone(),
            usage,
            last_usage.clone(),
            usage_event_identity.clone(),
            usage_selector,
            timestamp.as_deref(),
            implicit_request_count,
            accumulator.latest_reasoning_effort.clone(),
        );
        if admitted.is_some() {
            if let Some(replay) = accumulator.codex_tier_replay.as_mut() {
                replay.admitted(applied_tier);
                // The group proof sees only actually admitted usage.
                replay.admitted_usage(
                    value,
                    last_usage.is_some(),
                    usage_event_identity.as_deref(),
                    accumulator.latest_turn_id.as_deref(),
                );
            }
        }
        if let (Some(_), Some(last_usage)) = (admitted.as_ref(), last_usage.as_ref()) {
            // Request 1's UI half: the literal pair, and whether this row
            // is the one that set the first-turn total.
            let literal = codex_last_usage_root(value)
                .and_then(crate::snapshots::codex_usage_occurrence::codex_pairing_literal);
            let set_first_turn =
                first_turn_unset && accumulator.first_turn_context_tokens.is_some();
            // The row's own model as usage admission reads it.
            let model = string_at(value, &["token_count", "info", "model"])
                .or_else(|| string_at(value, &["payload", "info", "model"]))
                .or_else(|| string_at(value, &["payload", "model"]))
                .map(|model| crate::snapshots::session_start::codex_model_index(&model));
            accumulator.session_start.note_codex_request(
                last_usage,
                crate::snapshots::session_start::CodexUiHalf {
                    literal,
                    set_first_turn,
                    model,
                },
            );
        }
        // A compaction's "after" is the first COUNTED request after it: exact
        // duplicates and re-emissions are not admitted. Same measure as
        // `before` (the posture read of `last_token_usage`).
        if admitted.is_some() {
            if let Some(context_tokens) = context_tokens {
                accumulator
                    .codex_compaction_sizes
                    .note_counted_request(context_tokens);
                CountedRequests::note(&mut accumulator.counted_requests, context_tokens);
                counted = context_tokens > 0;
            }
        }
    }
    // A positive size moved the posture's "last" above. Counted, it is the
    // last counted request's; a different size the counter refused is not,
    // so a marker's `before` loses its index until the next counted request.
    // A refused repeat of the same size leaves `before` on the counted one.
    if let Some(counted_requests) = accumulator.counted_requests.as_mut() {
        if counted {
            counted_requests.aligned = true;
        } else if context_tokens.is_some_and(|size| size > 0 && Some(size) != posture_before) {
            counted_requests.aligned = false;
        }
    }
    // Paginated history, whose lines carry an ordinal, records each command and
    // MCP call as an item when it finishes, and the item is what counts.
    let items = u64_at(value, &["ordinal"]).is_some();
    if string_eq_at(value, &["type"], "response_item") {
        let payload_type = string_at(value, &["payload", "type"]);
        if matches!(
            payload_type.as_deref(),
            Some("function_call" | "custom_tool_call")
        ) {
            if let Some(name) = string_at(value, &["payload", "name"]) {
                let is_function_call = payload_type.as_deref() == Some("function_call");
                let call_id = is_function_call
                    .then(|| string_at(value, &["payload", "call_id"]))
                    .flatten();
                let mcp_tool = is_function_call
                    .then(|| codex_namespaced_mcp_tool(value, &name))
                    .flatten();
                if call_id
                    .as_ref()
                    .is_some_and(|call_id| accumulator.activity_mcp_call_ids.contains_key(call_id))
                {
                    // Already counted as MCP by its completion event.
                } else if let Some((server, tool)) = mcp_tool {
                    accumulator.activity_mcp_calls += 1;
                    accumulator.note_activity_mcp_tool(&server, &tool);
                    if let Some(call_id) = call_id {
                        accumulator.codex_dictionary_slots.open_calls.note(&call_id);
                        accumulator.activity_mcp_call_ids.insert(call_id, false);
                    }
                } else if !(items && ends_as_codex_item(&name)) {
                    accumulator.note_activity_tool(&name);
                    if let Some(call_id) = call_id {
                        accumulator.codex_dictionary_slots.open_calls.note(&call_id);
                        accumulator
                            .activity_call_tools
                            .insert(ActivityCallId { id: call_id }, ActivityCallTool { name });
                    }
                }
            }
            if let Some(material) = string_at(value, &["payload", "arguments"])
                .or_else(|| string_at(value, &["payload", "input"]))
            {
                accumulator.note_activity_tools(&material, items);
                accumulator.note_activity_skills(&material);
            }
        }
        if payload_type.as_deref() == Some("function_call_output") {
            if let Some(call_id) = string_at(value, &["payload", "call_id"]) {
                accumulator.activity_call_tools.remove(call_id.as_str());
                accumulator.activity_mcp_call_ids.remove(&call_id);
            }
        }
    }
    if matches!(
        string_at(value, &["type"]).as_deref(),
        Some("event_msg" | "response_item")
    ) {
        match string_at(value, &["payload", "type"]).as_deref() {
            Some("patch_apply_end") => {
                note_codex_patch(accumulator, raw_value_at(value, &["payload", "changes"]));
            }
            Some("web_search_end") => accumulator.activity_web_searches += 1,
            Some("mcp_tool_call_end") => note_codex_mcp_completion(
                accumulator,
                timestamp.as_deref(),
                string_at(value, &["payload", "call_id"]),
                codex_tool_surface_capability(value),
                string_at(value, &["payload", "app_name"])
                    .or_else(|| string_at(value, &["payload", "invocation", "server"])),
                string_at(value, &["payload", "action_name"])
                    .or_else(|| string_at(value, &["payload", "invocation", "tool"])),
            ),
            Some("sub_agent_activity") if string_eq_at(value, &["payload", "kind"], "started") => {
                accumulator.activity_subagent_spawns += 1;
            }
            // Paginated history records these completions as items in place
            // of the end events above, which it no longer writes.
            Some("item_completed") => {
                if let Some(item) = raw_value_at(value, &["payload", "item"]) {
                    note_codex_completed_item(accumulator, timestamp.as_deref(), item, items);
                }
            }
            _ => {}
        }
    }
    // Per-turn latency from the rollout `task_complete` event. Codex emits
    // `duration_ms` + `time_to_first_token_ms` only here (never over OTLP), so
    // accumulate them per session for the session-level latency average.
    if task_complete {
        if let Some(duration_ms) = u64_at(value, &["payload", "duration_ms"]) {
            accumulator.latency_duration_ms_sum = accumulator
                .latency_duration_ms_sum
                .saturating_add(duration_ms);
            accumulator.latency_duration_ms_count += 1;
            accumulator.latency_duration_ms_max =
                accumulator.latency_duration_ms_max.max(duration_ms);
        }
        if let Some(ttft_ms) = u64_at(value, &["payload", "time_to_first_token_ms"]) {
            accumulator.latency_ttft_ms_sum =
                accumulator.latency_ttft_ms_sum.saturating_add(ttft_ms);
            accumulator.latency_ttft_ms_count += 1;
            accumulator.latency_ttft_ms_max = accumulator.latency_ttft_ms_max.max(ttft_ms);
        }
    }
}

/// The explicit MCP server and tool of a Codex `function_call` that names its
/// server in `payload.namespace` (`mcp__<server>`), as current Codex writes for
/// MCP tools (for example `js` under `mcp__cua_repl`). The server comes only
/// from that field: a bare name, a non-MCP namespace or a malformed one yields
/// `None`, and so does a name already qualified for a different server.
fn codex_namespaced_mcp_tool(value: &Value, name: &str) -> Option<(String, String)> {
    let namespace = string_at(value, &["payload", "namespace"])?;
    let server = namespace.strip_prefix("mcp__")?;
    if server.is_empty() || server.contains("__") {
        return None;
    }
    let tool = match name.strip_prefix("mcp__") {
        Some(qualified) => qualified.strip_prefix(server)?.strip_prefix("__")?,
        None => name
            .strip_prefix(server)
            .and_then(|rest| rest.strip_prefix("__"))
            .unwrap_or(name),
    };
    let qualified = format!("mcp__{server}__{tool}");
    (!tool.is_empty()
        && qualified.len() <= MAX_TOOL_USAGE_NAME_LENGTH
        && bounded_tool_usage_name(&qualified).is_some())
    .then(|| (server.to_string(), tool.to_string()))
}

/// One applied patch: its changed files and the `+`/`-` lines of each
/// update's unified diff.
fn note_codex_patch(accumulator: &mut SnapshotAccumulator, changes: Option<&Value>) {
    accumulator.activity_patch_operations += 1;
    let Some(changes) = changes.and_then(Value::as_object) else {
        return;
    };
    for (path, change) in changes {
        accumulator
            .activity_changed_file_hashes
            .insert(sha256_hex(&["ottto-activity-changed-file:v1", path]));
        if let Some(diff) = change.get("unified_diff").and_then(Value::as_str) {
            for line in diff.lines() {
                if line.starts_with('+') && !line.starts_with("+++") {
                    accumulator.activity_lines_added += 1;
                } else if line.starts_with('-') && !line.starts_with("---") {
                    accumulator.activity_lines_deleted += 1;
                }
            }
        }
    }
}

/// One completed MCP call, counted once whichever of its namespaced
/// `function_call` and its completion comes first.
fn note_codex_mcp_completion(
    accumulator: &mut SnapshotAccumulator,
    timestamp: Option<&str>,
    call_id: Option<String>,
    capability: Option<(&'static str, &'static str)>,
    server: Option<String>,
    tool: Option<String>,
) {
    let prior = call_id
        .as_ref()
        .and_then(|call_id| accumulator.activity_mcp_call_ids.get(call_id).copied());
    // `Some(true)`: a repeated completion for a counted call.
    if prior != Some(true) {
        if let Some((capability_id, raw_origin)) = capability {
            accumulator.note_capability_call(timestamp, capability_id, raw_origin);
        }
        if let Some(call_id) = &call_id {
            accumulator.codex_dictionary_slots.open_calls.note(call_id);
            accumulator
                .activity_mcp_call_ids
                .insert(call_id.clone(), true);
        }
    }
    // `Some(false)`: the namespaced function_call already counted it.
    if prior.is_none() {
        if let Some(call_id) = &call_id {
            accumulator.reclassify_activity_call_as_mcp(call_id);
        }
        accumulator.activity_mcp_calls += 1;
        if let (Some(server), Some(tool)) = (server, tool) {
            accumulator.note_activity_mcp_tool(&server, &tool);
        }
    }
}

/// A paginated `item_completed` item that replaces a legacy end event: an MCP
/// call (`McpToolCall`), a patch (`FileChange`), a web search (`WebSearch`, or
/// the `web.search` extension) or a started subagent. Legacy history keeps
/// none of these items, so nothing is counted twice.
fn note_codex_completed_item(
    accumulator: &mut SnapshotAccumulator,
    timestamp: Option<&str>,
    item: &Value,
    items: bool,
) {
    let text = |key: &str| item.get(key).and_then(Value::as_str);
    match text("type") {
        // The agent's commands only: not one the person typed, and not input
        // written to a command that is already running.
        Some("CommandExecution")
            if items
                && !matches!(
                    text("source"),
                    Some("user_shell" | "unified_exec_interaction")
                ) =>
        {
            accumulator.note_activity_tool("exec_command");
        }
        Some("McpToolCall") => {
            let mut names = [("appName", "server"), ("actionName", "tool")]
                .map(|(label, name)| text(label).or_else(|| text(name)).map(str::to_owned));
            let refused = |name: &String| bounded_tool_usage_name(name).is_none();
            // The counts take no name with, for example, a space. Such a call
            // goes by its server and tool, spelled as a call's text has them.
            if let (true, Some(server), Some(tool)) = (
                items && names.iter().flatten().any(refused),
                text("server"),
                text("tool"),
            ) {
                names = [server, tool].map(|name| {
                    Some(name.replace(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'), "_"))
                });
            }
            let [server, tool] = names;
            note_codex_mcp_completion(
                accumulator,
                timestamp,
                text("id").map(str::to_owned),
                item.pointer("/result/_meta")
                    .and_then(codex_tool_surface_from_meta),
                server,
                tool,
            );
        }
        Some("FileChange") => note_codex_patch(accumulator, item.get("changes")),
        Some("WebSearch") => accumulator.activity_web_searches += 1,
        Some("Extension") if text("kind") == Some("web.search") => {
            accumulator.activity_web_searches += 1;
        }
        Some("SubAgentActivity") if text("kind") == Some("started") => {
            accumulator.activity_subagent_spawns += 1;
        }
        _ => {}
    }
}

fn codex_tool_surface_capability(value: &Value) -> Option<(&'static str, &'static str)> {
    value
        .pointer("/payload/result/Ok/_meta")
        .or_else(|| value.pointer("/result/Ok/_meta"))
        .and_then(codex_tool_surface_from_meta)
}

pub(crate) fn codex_tool_surface_from_meta(meta: &Value) -> Option<(&'static str, &'static str)> {
    let surface = meta.get("codex/toolSurface")?;
    match (
        surface.get("kind").and_then(Value::as_str),
        surface.get("backend").and_then(Value::as_str),
    ) {
        (Some("browserUse"), Some("chrome")) => Some(("browser.chrome", "browser:chrome")),
        (Some("browserUse"), Some("iab")) => Some(("browser.in_app", "browser:iab")),
        (Some("computerUse"), _) => Some(("computer.use", "computer-use")),
        _ => None,
    }
}

pub(in crate::snapshots) fn codex_plan_window_bucket(value: &Value) -> Option<u64> {
    let rate_limit_paths: &[&[&str]] = &[
        &["payload", "rate_limits"],
        &["token_count", "info", "rate_limits"],
    ];
    for path in rate_limit_paths {
        if let Some(rate_limits) = raw_value_at(value, path) {
            if let Some(resets_at) = u64_at(rate_limits, &["secondary", "resets_at"]) {
                return Some(resets_at / 86_400);
            }
        }
    }
    None
}

pub(in crate::snapshots) fn codex_extract_quota_window_selectors(
    value: &Value,
    selector: &mut SelectorCapture,
) {
    let rate_limits = raw_value_at(value, &["payload", "rate_limits"])
        .or_else(|| raw_value_at(value, &["token_count", "info", "rate_limits"]));
    let Some(rate_limits) = rate_limits else {
        return;
    };
    for window_name in &["primary", "secondary"] {
        let Some(window) = raw_value_at(rate_limits, &[*window_name]) else {
            continue;
        };
        for (field_suffix, source_key, raw) in [
            (
                "used_percent",
                "used_percent",
                window.get("used_percent").cloned(),
            ),
            (
                "window_minutes",
                "window_minutes",
                window.get("window_minutes").cloned(),
            ),
            ("resets_at", "resets_at", window.get("resets_at").cloned()),
        ] {
            let Some(raw) = raw else {
                continue;
            };
            let field = format!("agent_quota_{window_name}_{field_suffix}");
            let source = format!("payload.rate_limits.{window_name}.{source_key}");
            insert_selector_raw(selector, field.as_str(), source.as_str(), &raw);
        }
    }
    if let Some(credits) = raw_value_at(rate_limits, &["credits"]) {
        for (field_suffix, source_key) in [
            ("has_credits", "has_credits"),
            ("unlimited", "unlimited"),
            ("balance", "balance"),
        ] {
            let Some(raw) = credits.get(source_key) else {
                continue;
            };
            let field = format!("agent_quota_credits_{field_suffix}");
            let source = format!("payload.rate_limits.credits.{source_key}");
            insert_selector_raw(selector, field.as_str(), source.as_str(), raw);
        }
    }
}

pub(in crate::snapshots) fn codex_transcript_title(value: &Value) -> Option<String> {
    if string_eq_at(value, &["payload", "type"], "thread_name_updated") {
        return string_at(value, &["payload", "thread_name"])
            .or_else(|| string_at(value, &["payload", "name"]))
            .or_else(|| string_at(value, &["payload", "title"]));
    }
    if string_eq_at(value, &["type"], "thread_name_updated") {
        return string_at(value, &["thread_name"])
            .or_else(|| string_at(value, &["name"]))
            .or_else(|| string_at(value, &["title"]));
    }
    string_at(value, &["thread_name_updated", "payload", "name"])
        .or_else(|| string_at(value, &["thread_name_updated", "name"]))
}

pub(in crate::snapshots) fn codex_first_user_prompt(value: &Value) -> Option<String> {
    codex_user_text(value, true)
}

pub(in crate::snapshots) fn codex_user_text(value: &Value, truncate: bool) -> Option<String> {
    if string_eq_at(value, &["payload", "type"], "user_message") {
        return string_at(value, &["payload", "message"])
            .or_else(|| string_at(value, &["payload", "text"]))
            .or_else(|| prompt_text_from_array(value.pointer("/payload/text_elements"), truncate));
    }
    if string_eq_at(value, &["type"], "user_message") {
        return string_at(value, &["message"])
            .or_else(|| string_at(value, &["text"]))
            .or_else(|| prompt_text_from_array(value.get("text_elements"), truncate));
    }
    if string_eq_at(value, &["payload", "type"], "message")
        && string_eq_at(value, &["payload", "role"], "user")
    {
        return prompt_text_from_array(value.pointer("/payload/content"), truncate);
    }
    None
}

fn prompt_text_from_array(value: Option<&Value>, truncate: bool) -> Option<String> {
    let value = value?;
    if let Value::String(text) = value {
        if !truncate {
            return Some(text.clone());
        }
    }
    let Value::Array(items) = value else {
        return None;
    };
    let parts = items.iter().filter_map(|item| {
        let text = match item {
            Value::String(text) => Some(text.as_str()),
            Value::Object(_) => item
                .get("text")
                .and_then(Value::as_str)
                .or_else(|| item.get("input_text").and_then(Value::as_str)),
            _ => None,
        }?;
        let text = if truncate {
            crate::session_attribution::prompt_without_injected_scaffolding(text)
        } else {
            text
        };
        (!text.is_empty()).then_some(text)
    });
    let text = parts.collect::<Vec<_>>().join("\n");
    if truncate {
        normalize_title(text)
    } else {
        Some(text)
    }
}
