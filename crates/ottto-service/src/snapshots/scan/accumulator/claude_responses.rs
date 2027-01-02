//! Retaining Claude usage records and resolving them into responses.

use super::active_clock::ActiveClock;
use super::{SelectorCapture, SnapshotAccumulator};
use crate::snapshots::{
    cache_observations, claude_advisor_key, claude_advisor_selector, claude_cache_request_slot,
    claude_request_identity, claude_request_money, claude_response_key, claude_response_tool_uses,
    provider_context_bucket, rfc3339_unix_nanos, rfc3339_unix_seconds, string_at,
    ClaudeAdvisorPart, ClaudeAdvisorUsage, ClaudeResolveFailure, ClaudeResponseObservation,
    ClaudeTranscriptUsageOccurrence, CountedRequests, OwnedRequest, RequestSlot, UsageTotals,
    CLAUDE_RECORDS_PER_FILE_ALARM,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

impl SnapshotAccumulator {
    /// Retain one Claude usage-bearing record for response-level resolution.
    /// No session-exclusive metric is mutated here; `finalize_claude_responses`
    /// admits exactly one terminal observation after the full file is read.
    /// Each advisor model's usage is retained beside it as its own observation
    /// (`claude_advisor_key`), with the response's sequence.
    #[expect(clippy::too_many_arguments, reason = "10 args; no options struct yet")]
    pub(in crate::snapshots) fn observe_claude_response(
        &mut self,
        value: &Value,
        usage: UsageTotals,
        model: Option<String>,
        selector: SelectorCapture,
        timestamp: Option<String>,
        reasoning_effort: Option<String>,
        computed_effective_input_context: Option<u64>,
        advisor: Vec<ClaudeAdvisorUsage>,
        unnamed_advisor: bool,
    ) {
        let tool_uses = claude_response_tool_uses(value);
        let cache_slot = claude_cache_request_slot(
            value,
            model.clone(),
            reasoning_effort.clone(),
            timestamp.clone(),
        );
        let request_id =
            string_at(value, &["requestId"]).or_else(|| string_at(value, &["request_id"]));
        let key = claude_response_key(value, self.claude_response_sequence);
        self.claude_response_record_count = self.claude_response_record_count.saturating_add(1);
        let Some((usage, advisor)) =
            self.claude_response_basis(&key, usage, advisor, unnamed_advisor)
        else {
            // An advisor entry naming no model on a split response: its
            // tokens may repeat the response's advisor part. Never counted
            // twice; the response keeps its earlier records.
            self.note_dropped_usage();
            return;
        };
        let advisor_selector = (!advisor.is_empty()).then(|| claude_advisor_selector(&selector));
        let advisor_inputs =
            (!advisor.is_empty()).then(|| (key.clone(), request_id.clone(), timestamp.clone()));
        let selector = self.claude_responses.selectors.intern(selector);
        let sequence = if let Some(mut existing) = self.claude_responses.get_mut(&key) {
            let sequence = existing.sequence;
            existing.push(
                usage,
                model,
                selector,
                reasoning_effort,
                request_id,
                timestamp,
                computed_effective_input_context,
                tool_uses,
                cache_slot,
            );
            sequence
        } else {
            let sequence = self.claude_response_sequence;
            self.claude_response_sequence = self.claude_response_sequence.saturating_add(1);
            let response = ClaudeResponseObservation::new(
                sequence,
                usage,
                model,
                selector,
                reasoning_effort,
                request_id,
                timestamp,
                self.claude_last_user_ts.clone(),
                computed_effective_input_context,
                tool_uses,
                cache_slot,
            );
            let inserted = self.claude_responses.insert(key, response);
            if !inserted {
                self.note_dropped_usage();
                return;
            }
            sequence
        };
        let (Some(selector), Some((key, request_id, timestamp))) =
            (advisor_selector, advisor_inputs)
        else {
            return;
        };
        for part in advisor {
            self.observe_claude_advisor_part(
                &key,
                sequence,
                part,
                &selector,
                request_id.clone(),
                timestamp.clone(),
            );
        }
    }

    /// The record's usage and advisor parts on the basis its response
    /// already uses, so one response never mixes the two. A response first
    /// admitted before `ADVISOR_SPLIT_EPOCH` (saved by an older build) keeps
    /// advisor tokens in its own usage; so does one whose retained records
    /// already hold them there (an unsplit first record). None for a record
    /// whose advisor entry names no model on a response holding an advisor
    /// part: its tokens could repeat that part.
    fn claude_response_basis(
        &self,
        key: &str,
        usage: UsageTotals,
        advisor: Vec<ClaudeAdvisorUsage>,
        unnamed_advisor: bool,
    ) -> Option<(UsageTotals, Vec<ClaudeAdvisorUsage>)> {
        if advisor.is_empty() {
            let repeats = unnamed_advisor && self.claude_responses.has_advisor_part(key);
            return (!repeats).then_some((usage, advisor));
        }
        let Some(existing) = self.claude_responses.get(key) else {
            return Some((usage, advisor));
        };
        let mut whole = usage.clone();
        for part in &advisor {
            let added = whole.add(&part.usage);
            debug_assert!(added);
        }
        if existing.rule_epoch < claude_request_money::e2::ADVISOR_SPLIT_EPOCH
            || existing.holds_whole_basis(&usage, &whole)
        {
            return Some((whole, Vec::new()));
        }
        Some((usage, advisor))
    }

    /// Retain one advisor model's usage of the response under `key`: an
    /// ordinary observation (ordinary records and codec) whose book key names
    /// the advisor model and the response, with the response's sequence. The
    /// response sequence does not advance: the advisor ran inside the request.
    fn observe_claude_advisor_part(
        &mut self,
        key: &str,
        sequence: u64,
        part: ClaudeAdvisorUsage,
        selector: &SelectorCapture,
        request_id: Option<String>,
        timestamp: Option<String>,
    ) {
        let ClaudeAdvisorUsage {
            model,
            usage,
            effective_input_context,
        } = part;
        let advisor_key = claude_advisor_key(&model, key);
        let cache_slot = RequestSlot {
            request_ref: request_id.clone().unwrap_or_default(),
            occurred_at: timestamp.clone().unwrap_or_default(),
            model: Some(model.clone()),
            effort: None,
            ..RequestSlot::default()
        };
        let selector = self.claude_responses.selectors.intern(selector.clone());
        if let Some(mut existing) = self.claude_responses.get_mut(&advisor_key) {
            existing.push(
                usage,
                Some(model),
                selector,
                None,
                request_id,
                timestamp,
                Some(effective_input_context),
                BTreeMap::new(),
                cache_slot,
            );
            return;
        }
        let response = ClaudeResponseObservation::new(
            sequence,
            usage,
            Some(model),
            selector,
            None,
            request_id,
            timestamp,
            None,
            Some(effective_input_context),
            BTreeMap::new(),
            cache_slot,
        );
        if !self.claude_responses.insert(advisor_key, response) {
            self.note_dropped_usage();
        }
    }

    /// Resolve every Claude response in transcript order, then admit its final
    /// cumulative usage exactly once. Conflicting provider records are dropped
    /// and make the enclosing file retryable through the existing diagnostics.
    #[cfg(test)]
    pub(in crate::snapshots) fn finalize_claude_responses(&mut self) {
        self.finalize_claude_responses_e2(None);
    }

    pub(in crate::snapshots) fn finalize_claude_responses_e2(
        &mut self,
        money_context: Option<claude_request_money::e2::ReadContext<'_>>,
    ) -> Option<u64> {
        let (mut responses, advisor_parts, selectors) =
            std::mem::take(&mut self.claude_responses).into_parts();
        responses.sort_by_key(|response| response.sequence);
        // Gate off, the fold keys by hour only: it never reads the selector.
        let base_selector = self.current_selector.clone();
        // Gate on, a family revision 3 keeps on ordinary money gets no fold:
        // its file is read exactly as gate off publishes it (fold-absent).
        let mut money = (money_context
            .as_ref()
            .map_or(true, claude_request_money::e2::file_applies))
        .then(|| {
            claude_request_money::e2::FileFold::new(
                self.claude_file_birth,
                money_context.as_ref(),
                base_selector,
                self.fallback_bucket_timestamp(None),
            )
        });
        crate::local_resource_diagnostics::claude_record_counts(
            self.claude_response_record_count,
            responses
                .iter()
                .map(|response| response.records.len())
                .max()
                .unwrap_or(0),
            CLAUDE_RECORDS_PER_FILE_ALARM,
        );
        let first_sequence = responses.first().map(|response| response.sequence);
        // Resolve the sorted book first: org lines govern from the first
        // response whose provider time is from `ACCOUNT_RULE_FROM`.
        // Advisor parts resolve like their responses and join them by
        // sequence. A part that cannot resolve fails its response closed; a
        // part whose response is gone is dropped usage.
        let mut advisor = BTreeMap::<u64, Result<Vec<_>, ClaudeResolveFailure>>::new();
        for part in advisor_parts {
            let sequence = part.sequence;
            let resolved = part.resolve_classified(&selectors);
            let entry = advisor.entry(sequence).or_insert_with(|| Ok(Vec::new()));
            match resolved {
                Ok(part) => {
                    if let Ok(parts) = entry {
                        parts.push(part);
                    }
                }
                Err(failure) => {
                    if entry.is_ok() {
                        *entry = Err(failure);
                    }
                }
            }
        }
        let responses = responses
            .into_iter()
            .map(|response| -> Result<_, ClaudeResolveFailure> {
                let parts = advisor.remove(&response.sequence);
                let response = response.resolve_classified(&selectors)?;
                Ok((response, parts.transpose()?.unwrap_or_default()))
            })
            .collect::<Vec<Result<_, ClaudeResolveFailure>>>();
        for _orphan in advisor.into_values() {
            self.note_dropped_usage();
        }
        if let Some(money) = money.as_mut() {
            let trust_from = responses
                .iter()
                .flatten()
                .map(|(response, _)| response)
                .find(|response| {
                    claude_request_identity::from_account_rule(
                        response
                            .terminal_timestamp
                            .as_deref()
                            .and_then(rfc3339_unix_seconds),
                    )
                })
                .map(|response| response.sequence);
            money.set_identity(
                self.claude_org_markers.as_deref(),
                self.account_identifier_hash.as_deref(),
                self.source_session_id.as_deref(),
                money_context.as_ref(),
                first_sequence,
                trust_from,
            );
        }
        let mut shared_selectors = BTreeSet::<Arc<SelectorCapture>>::new();
        // The previous resolved response's end when it ended a turn (no tool
        // use); `None` after a tool use or an unresolved response. A response
        // whose prompt follows it starts a turn: the time between is idle.
        let mut turn_end: Option<String> = None;
        // The last cache request's sequence.
        let mut last_cached: Option<u64> = None;
        // The whole retained book, in order: never a count from a Tail offset.
        self.counted_requests = Some(CountedRequests::default());
        let mut active = ActiveClock::default();
        // A complete book begins at sequence zero, including on a continued read.
        let mut complete = first_sequence == Some(0)
            && responses.len() as u64 == self.claude_response_sequence
            && !self.claude_context_curve_owned_start_proven;
        let mut needs_input_time = true;
        for response in responses {
            complete &= response.is_ok();
            let (mut response, advisor_parts) = match response {
                Ok(response) => response,
                // With the `e2` gate on, a resolver conflict is counted
                // and disclosed on the body (resolver_conflict_count) and the
                // root publishes; it is not drop residue held for retry. Gate
                // off (dark): unchanged drop residue, still counted.
                Err(ClaudeResolveFailure::Conflict) => {
                    turn_end = None;
                    if let Some(money) = money.as_mut() {
                        money.note_resolver_conflict();
                    }
                    if money.is_none() {
                        self.note_dropped_usage();
                    }
                    continue;
                }
                // An undecodable compact record is loss held for retry, never
                // a resolver conflict.
                Err(ClaudeResolveFailure::Decode) => {
                    turn_end = None;
                    self.note_dropped_usage();
                    continue;
                }
            };
            let at = response
                .terminal_timestamp
                .as_deref()
                .and_then(rfc3339_unix_nanos);
            // A response with no tokens (Claude Code's own message after a
            // stopped or failed turn, or a report without usage) is no cache
            // request and ends no turn: the next one is compared with the
            // request before it. This is the one test for the detector, the
            // pause counts and the size counts.
            let counted = !response.usage.is_zero();
            // Same one-minute copy slack as ClaudeFileBirth::observe_response_at.
            complete &= self
                .claude_file_birth
                .copied_with_slack(at, time::Duration::minutes(1).whole_nanoseconds())
                != Some(true);
            if complete && counted {
                // A typed message just after a tool call can count a pause twice, by up to five minutes.
                if needs_input_time {
                    if let Some(start) = response
                        .preceding_user_timestamp
                        .as_deref()
                        .and_then(rfc3339_unix_nanos)
                        .and_then(|t| i64::try_from(t).ok())
                    {
                        active.note(start);
                    } else {
                        complete = false;
                    }
                }
                if let Some(end) = at.and_then(|t| i64::try_from(t).ok()) {
                    active.note(end);
                } else {
                    complete = false;
                }
                complete &= response.event_clock_complete;
                needs_input_time = !response.tool_uses.is_empty();
            }
            if counted && !response.cache_slot.request_ref.is_empty() {
                self.cache_requests.push(OwnedRequest {
                    slot: response.cache_slot.clone(),
                    ordering: "sequential".into(),
                    // Also across responses in between that are no request.
                    compaction_before: self.claude_compaction_observations.iter().any(|b| {
                        b.response_count_before <= response.sequence
                            && last_cached.is_none_or(|last| b.response_count_before > last)
                    }),
                    configuration_changed: false,
                    configuration_witness: None,
                    idle_seconds: turn_end
                        .as_deref()
                        .zip(response.preceding_user_timestamp.as_deref())
                        .and_then(|(end, prompt)| cache_observations::elapsed_seconds(end, prompt)),
                });
                last_cached = Some(response.sequence);
            }
            if counted {
                turn_end = response
                    .tool_uses
                    .is_empty()
                    .then(|| response.terminal_timestamp.clone())
                    .flatten();
            }
            let effective_input_context = response
                .computed_effective_input_context
                .unwrap_or_else(|| response.usage.effective_input_context());
            self.claude_file_birth.observe_response_at(
                response.sequence,
                at,
                effective_input_context,
            );
            stamp_context_bucket(
                &mut response.selector,
                response.model.as_deref(),
                effective_input_context,
            );
            // Each advisor part keeps its own context bucket, from the
            // advisor's own largest prompt.
            let advisor = advisor_parts
                .into_iter()
                .filter_map(|part| {
                    let model = part.model?;
                    let mut selector = part.selector;
                    let prompt = part
                        .computed_effective_input_context
                        .unwrap_or_else(|| part.usage.effective_input_context());
                    stamp_context_bucket(&mut selector, Some(&model), prompt);
                    Some(ClaudeAdvisorPart {
                        model,
                        usage: part.usage,
                        selector,
                    })
                })
                .collect::<Vec<_>>();
            let has_request_id = response.request_id.is_some();
            if let Some(request_id) = response.request_id.take() {
                let selector = match shared_selectors.get(&response.selector) {
                    Some(shared) => Arc::clone(shared),
                    None => {
                        let shared = Arc::new(response.selector.clone());
                        shared_selectors.insert(Arc::clone(&shared));
                        shared
                    }
                };
                let prior_occurrence = self.claude_usage_occurrences.insert(
                    request_id.clone(),
                    ClaudeTranscriptUsageOccurrence {
                        sequence: response.sequence,
                        telemetry_attached: false,
                        usage: response.usage.clone(),
                        model: response.model.clone(),
                        selector,
                        reasoning_effort: response.reasoning_effort.clone(),
                        timestamp: response.terminal_timestamp.clone(),
                        event_clock_complete: response.event_clock_complete,
                        effective_input_context,
                        advisor: advisor.clone(),
                    },
                );
                if self.claude_usage_request_ids.contains(&request_id) || prior_occurrence.is_some()
                {
                    if let Some(money) = money.as_mut() {
                        money.note_ambiguous(&request_id);
                    }
                }
                let request_id_was_new = self.claude_usage_request_ids.insert(request_id);
                // Identity completeness depends on this file's bytes alone (a
                // repeated id here, an id-less response below).
                // Progressive rows for one response were merged by response
                // key above. Reaching this point twice for one provider request
                // id therefore means two distinct responses claim the same
                // request identity; their request index is not trustworthy.
                if !request_id_was_new || prior_occurrence.is_some() {
                    self.claude_context_curve_identity_complete = false;
                    if let Some(money) = money.as_mut() {
                        money.note_identity_gap();
                    }
                }
            } else {
                self.claude_context_curve_identity_complete = false;
                // Claude Code writes its own message (a stopped or failed turn)
                // without an id and with every counter 0: nothing to count. Its
                // slot keeps that 0 only for a line that states no usage.
                let empty = response.usage.is_zero()
                    && advisor.is_empty()
                    && response.cache_slot.prompt_tokens == Some(0)
                    && response.cache_slot.output_tokens == Some(0);
                if let Some(money) = money.as_mut().filter(|_| !empty) {
                    money.note_identity_gap();
                }
                // An id-less response is never a compaction size. Mark the
                // compaction it sits just before or just after for the fold's
                // local counters; the sizes themselves are unchanged.
                // Parse order makes response_count_before non-decreasing,
                // even when marker timestamps repeat or arrive out of order.
                let first = self
                    .claude_compaction_observations
                    .partition_point(|observation| {
                        observation.response_count_before < response.sequence
                    });
                let next = response.sequence.saturating_add(1);
                let end = self
                    .claude_compaction_observations
                    .partition_point(|observation| observation.response_count_before <= next);
                for index in first..end {
                    if let Some(observation) = self
                        .claude_compaction_observations
                        .get_mut(index)
                        .as_deref_mut()
                    {
                        if observation.response_count_before == response.sequence {
                            observation.id_less_after = true;
                        } else {
                            observation.id_less_before = true;
                        }
                    }
                }
            }
            self.note_claude_turn_duration_between(
                response.preceding_user_timestamp.as_deref(),
                response.first_timestamp.as_deref(),
            );
            if effective_input_context > 0 {
                if self.first_turn_context_tokens.is_none() {
                    self.first_turn_context_tokens = Some(effective_input_context);
                }
                self.peak_context_fill_tokens =
                    self.peak_context_fill_tokens.max(effective_input_context);
                self.last_turn_context_tokens = Some(effective_input_context);
            }
            self.session_start.note_claude_response(
                response.sequence,
                &response.usage,
                effective_input_context,
                response.tool_uses.len(),
            );
            // Tentative: the ownership fold keeps the sizes only when its own
            // count of these requests agrees.
            if has_request_id {
                CountedRequests::note(&mut self.counted_requests, effective_input_context);
            }
            for name in response.tool_uses.into_values() {
                self.note_tool_usage(name);
            }
            // One native placement per response; the money fold reuses it.
            let placed = claude_request_money::e2::timed("native.place", || {
                self.place_usage(
                    response.model,
                    &response.usage,
                    response.selector,
                    response.terminal_timestamp.as_deref(),
                    response.reasoning_effort.as_deref(),
                )
            });
            if let Some(money) = money.as_mut() {
                claude_request_money::e2::timed("e2.observe", || {
                    money.observe(
                        response.sequence,
                        has_request_id,
                        &response.usage,
                        at,
                        placed.as_ref(),
                        response.reasoning_effort.as_deref(),
                    )
                });
            }
            if let Some(placed) = placed {
                claude_request_money::e2::timed("native.add", || {
                    self.add_placed_usage(placed, response.usage, response.reasoning_effort)
                });
            }
            // Each advisor part is its own native row under its model, owned
            // like its response; it adds tokens, never a request.
            for part in advisor {
                let placed = self.place_model_usage(
                    part.model,
                    false,
                    &part.usage,
                    part.selector,
                    response.terminal_timestamp.as_deref(),
                    None,
                );
                if let Some(money) = money.as_mut() {
                    money.observe_part(
                        response.sequence,
                        has_request_id,
                        &part.usage,
                        at,
                        placed.as_ref(),
                    );
                }
                if let Some(placed) = placed {
                    self.add_placed_usage(placed, part.usage, None);
                }
            }
        }
        if let Some(mut money) = money {
            claude_request_money::e2::timed("e2.finish_native", || {
                money.finish_native(money_context.as_ref(), self.claude_fork_parent.as_deref())
            });
            self.claude_money = Some(Box::new(money));
        }
        active.seconds().filter(|_| complete)
    }
}

/// Stamp a response's context bucket only against its model's catalog line:
/// Haiku 5.5's 100K price line or the 200K analysis line of flat 1M-window
/// models. Models without a catalog line carry no bucket.
fn stamp_context_bucket(selector: &mut SelectorCapture, model: Option<&str>, prompt: u64) {
    if selector.context.contains_key("context_bucket") {
        return;
    }
    if let Some(context_bucket) = model.and_then(|model| provider_context_bucket(model, prompt)) {
        selector.insert(
            "context_bucket",
            context_bucket.to_string(),
            "derived_from_effective_input_volume",
        );
    }
}
