//! Hourly billed usage by the counted reply's own largest prompt.
use super::cache_observations::RequestSlot;
use super::cache_pause_counts::{size_band, PauseRow};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ContextSizeCounts {
    schema_version: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    bust_requests: Option<u64>,
    cells: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Cell {
    bucket_start: String,
    model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    context_bucket: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_band: Option<&'static str>,
    requests: u64,
    prefix_tokens: u64,
    cache_read_tokens: u64,
    write_5m_tokens: u64,
    write_1h_tokens: u64,
    output_tokens: u64,
}

impl ContextSizeCounts {
    pub(in crate::snapshots) fn new(rows: &[PauseRow], bust_requests: Option<u64>) -> Option<Self> {
        if rows.is_empty() {
            return None;
        }
        let mut groups = BTreeMap::new();
        for row in rows {
            let band =
                (row.effective_input_context > 0).then(|| size_band(row.effective_input_context));
            let key = (&row.bucket_start, &row.model, row.context_bucket, band);
            let prefix = row
                .input
                .checked_add(row.read)?
                .checked_add(row.write_5m)?
                .checked_add(row.write_1h)?;
            let values = [
                row.requests,
                prefix,
                row.read,
                row.write_5m,
                row.write_1h,
                row.output,
            ];
            let sums = groups.entry(key).or_insert([0u64; 6]);
            for (sum, value) in sums.iter_mut().zip(values) {
                *sum = sum.checked_add(value)?;
            }
        }
        let cells = groups.into_iter().map(|((hour, model, context_bucket, size_band), sums)| {
            let [requests, prefix_tokens, cache_read_tokens, write_5m_tokens, write_1h_tokens, output_tokens] = sums;
            Cell {
                bucket_start: hour.clone(), model: model.clone(), context_bucket, size_band,
                requests, prefix_tokens, cache_read_tokens, write_5m_tokens, write_1h_tokens, output_tokens,
            }
        }).collect();
        Some(Self {
            schema_version: 1,
            bust_requests,
            cells,
        })
    }
}

/// Compare consecutive counted requests within one compaction interval.
/// A model, hour or configuration change does not reset this comparison.
pub(in crate::snapshots) fn bust(previous: &RequestSlot, current: &RequestSlot) -> Option<u64> {
    let prior =
        u128::from(previous.cache_read_tokens?) + u128::from(previous.cache_creation_tokens?);
    let read = u128::from(current.cache_read_tokens?);
    Some(u64::from(10 * read < 9 * prior && prior >= read + 2_000))
}

crate::heap_layout_bound::fields!(ContextSizeCounts; schema_version, bust_requests, cells);
crate::heap_layout_bound::fields!(Cell; bucket_start, model, context_bucket, size_band, requests, prefix_tokens, cache_read_tokens, write_5m_tokens, write_1h_tokens, output_tokens);

#[cfg(test)]
mod tests;
