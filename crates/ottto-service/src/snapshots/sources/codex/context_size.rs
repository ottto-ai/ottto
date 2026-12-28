//! Certify a complete one-to-one native request book before exposing size cells.
use crate::snapshots::codex_usage_occurrence::OccurrenceCounters;
use crate::snapshots::usage::cache_observations::upload::{
    cache_wire_from_unique, unique_owned_timed,
};
use crate::snapshots::usage::cache_pause_counts::PauseRow;
use crate::snapshots::usage::context_size_counts::{bust, ContextSizeCounts};
use crate::snapshots::{
    activity_hour, scan::accumulator::IMPLICIT_USAGE_MODEL, CacheObservations, OwnedRequest,
    SnapshotAccumulator, SnapshotUsageBucket,
};
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// Only native records, each admitted in full. The only allowed UI
/// receipts are echoes suppressed in a native turn and totals lines written
/// again with nothing new; neither adds usage.
pub(in crate::snapshots) fn native_count(acc: &SnapshotAccumulator) -> Option<u64> {
    if !acc.codex_counting_v2()
        || acc.dropped_usage_record_count != 0
        || !acc.cache_requests_complete
    {
        return None;
    }
    let counting = acc.codex_counting.as_ref()?;
    let counters = counting.counters()?;
    let count = counters.native_counted;
    (count > 0
        && count == acc.cache_requests.len() as u64
        && count == acc.accepted_usage_totals.request_count
        && counting.native_interval_matches(&acc.accepted_usage_totals)
        && *counters
            == OccurrenceCounters {
                native_counted: count,
                ui_in_native_turn_not_counted: counters.ui_in_native_turn_not_counted,
                ui_in_native_turn_not_counted_usage: counters.ui_in_native_turn_not_counted_usage,
                ui_equal_total_repeat: counters.ui_equal_total_repeat,
                ui_equal_total_repeat_usage: counters.ui_equal_total_repeat_usage,
                ..Default::default()
            })
    .then_some(count)
}

pub(in crate::snapshots) fn cache_and_sizes<'a>(
    session: &str,
    requests: impl Iterator<Item = &'a OwnedRequest>,
    complete: bool,
    native: Option<u64>,
    compactions: u64,
    buckets: &[SnapshotUsageBucket],
) -> (CacheObservations, Option<ContextSizeCounts>) {
    let mut times = Vec::new();
    let unique = unique_owned_timed(requests, |at| {
        if native.is_some() {
            times.push(at);
        }
    });
    let owned = unique.as_deref().filter(|_| complete);
    let sizes = owned
        .filter(|rows| Some(rows.len() as u64) == native)
        .and_then(|rows| sizes(rows, &times, compactions, buckets));
    (cache_wire_from_unique(session, owned), sizes)
}

fn sizes(
    requests: &[OwnedRequest],
    times: &[OffsetDateTime],
    compactions: u64,
    buckets: &[SnapshotUsageBucket],
) -> Option<ContextSizeCounts> {
    // Cache slots precede model updates. Use only the final emitted model
    // and price bucket, and reconcile every hour independently of selectors.
    let mut hours = BTreeMap::new();
    for bucket in buckets {
        let first = bucket.model_usage.first()?;
        let model = &first.model;
        if model.is_empty() || model == IMPLICIT_USAGE_MODEL {
            return None;
        }
        let context = match first
            .selector_context
            .get("context_bucket")
            .map(String::as_str)
        {
            None => None,
            Some("short") => Some("short"),
            Some("long") => Some("long"),
            _ => return None,
        };
        let mut sums = [0u64; 6];
        for row in &bucket.model_usage {
            if row.model != *model
                || row
                    .selector_context
                    .get("context_bucket")
                    .map(String::as_str)
                    != context
                || row.unattributed_total_tokens != 0
            {
                return None;
            }
            for (sum, value) in sums.iter_mut().zip([
                row.request_count,
                row.input_tokens,
                row.cache_read_tokens,
                row.cache_creation_5m_tokens,
                row.cache_creation_1h_tokens,
                row.output_tokens,
            ]) {
                *sum = sum.checked_add(value)?;
            }
        }
        hours.insert(bucket.bucket_start.as_str(), (model, context, sums));
    }
    // A timestamp alone cannot position a compaction among tied records.
    let mut busts = (compactions == 0).then_some(0u64);
    let mut rows = Vec::with_capacity(requests.len());
    for (i, request) in requests.iter().enumerate() {
        let slot = &request.slot;
        let bucket_start = activity_hour(times[i])?;
        let (model, context, sums) = hours.get_mut(bucket_start.as_str())?;
        let prompt = slot.prompt_tokens.filter(|n| *n > 0)?;
        let read = slot.cache_read_tokens?;
        let write = slot.cache_creation_tokens.unwrap_or(0);
        let output = slot.output_tokens?;
        for (sum, value) in sums.iter_mut().zip([1, prompt, read, write, 0, output]) {
            *sum = sum.checked_sub(value)?;
        }
        if request.ordering != "sequential"
            || slot.cache_creation_tokens.is_none()
            || (i > 0 && times[i] < times[i - 1])
        {
            busts = None;
        } else if i > 0 {
            busts = busts.and_then(|count| count.checked_add(bust(&requests[i - 1].slot, slot)?));
        }
        rows.push(PauseRow {
            at: slot.occurred_at.clone(),
            bucket_start,
            model: (*model).clone(),
            context_bucket: *context,
            requests: 1,
            effective_input_context: prompt,
            input: prompt.checked_sub(read)?.checked_sub(write)?,
            read,
            // The billing column says nothing about cache lifetime.
            write_5m: write,
            write_1h: 0,
            output,
            boundary: false,
        });
    }
    if hours.values().any(|(_, _, sums)| *sums != [0; 6]) {
        return None;
    }
    ContextSizeCounts::new(&rows, busts)
}
