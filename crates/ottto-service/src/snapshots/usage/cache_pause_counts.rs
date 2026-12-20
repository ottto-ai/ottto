//! Cache pause counts: one session file's counted requests summed into hour
//! cells by cache lifetime, pause since the previous counted request, outcome
//! and lifetime switch. A pure function of the rows; nothing is stored.
use super::cache_observations::elapsed_seconds;
use serde::Serialize;
use std::collections::BTreeMap;

/// The counting-rule version; raised on any change to a rule here.
const SCHEMA_VERSION: u16 = 1;
/// Pause bins: under 5 minutes, 5 to under 60 minutes, 60 minutes and more.
const SHORT_PAUSE_SECONDS: u64 = 300;
const LONG_PAUSE_SECONDS: u64 = 3_600;
/// `prior_size_band` names, one per 100K tokens of the previous counted
/// request's prefix (lower edge inclusive); the last band is open-ended.
const SIZE_BAND_TOKENS: u64 = 100_000;
const SIZE_BANDS: [&str; 10] = [
    "lt_100k",
    "100_200k",
    "200_300k",
    "300_400k",
    "400_500k",
    "500_600k",
    "600_700k",
    "700_800k",
    "800_900k",
    "900k_plus",
];

/// One counted request, source-neutral. Tokens are the request's money usage.
#[derive(Debug, Clone)]
pub(crate) struct PauseRow {
    /// Response time (RFC 3339); the caller has proven it parses.
    pub(crate) at: String,
    pub(crate) bucket_start: String,
    pub(crate) model: String,
    pub(crate) context_bucket: Option<&'static str>,
    pub(crate) requests: u64,
    pub(crate) effective_input_context: u64,
    pub(crate) output: u64,
    pub(crate) input: u64,
    pub(crate) read: u64,
    pub(crate) write_5m: u64,
    pub(crate) write_1h: u64,
    /// The cache detector's boundary rule says this request is not
    /// comparable with the previous counted one.
    pub(crate) boundary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CachePauseCounts {
    pub(crate) schema_version: u16,
    pub(crate) coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) subagent_builtin: Option<bool>,
    pub(crate) cells: Vec<CachePauseCell>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CachePauseCell {
    pub(crate) bucket_start: String,
    pub(crate) model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) context_bucket: Option<&'static str>,
    pub(crate) lifetime: &'static str,
    pub(crate) gap_bin: &'static str,
    pub(crate) outcome: &'static str,
    pub(crate) switched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) prior_size_band: Option<&'static str>,
    pub(crate) requests: u64,
    pub(crate) prefix_tokens: u64,
    pub(crate) cache_read_tokens: u64,
    pub(crate) write_5m_tokens: u64,
    pub(crate) write_1h_tokens: u64,
    pub(crate) reusable_tokens: u64,
}

impl CachePauseCounts {
    pub(crate) fn new(complete: bool, subagent_builtin: Option<bool>, rows: &[PauseRow]) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            coverage: if complete { "complete" } else { "partial" },
            subagent_builtin,
            cells: cells(rows),
        }
    }
}

/// The lower-inclusive band of a prompt or prior prefix.
pub(super) fn size_band(prefix: u64) -> &'static str {
    let band = usize::try_from(prefix / SIZE_BAND_TOKENS).unwrap_or(usize::MAX);
    SIZE_BANDS[band.min(SIZE_BANDS.len() - 1)]
}

/// The cells of rows in file order, sorted by the full key.
fn cells(rows: &[PauseRow]) -> Vec<CachePauseCell> {
    type Key = (
        String,
        String,
        Option<&'static str>,
        &'static str,
        &'static str,
        &'static str,
        bool,
        Option<&'static str>,
    );
    let mut cells = BTreeMap::<Key, [u64; 6]>::new();
    // Only a one-bucket write moves the carried lifetime.
    let mut carried = "unknown";
    // The previous counted request: its time, prefix and lifetime.
    let mut previous: Option<(&str, u64, &'static str)> = None;
    for row in rows {
        let prefix = row
            .input
            .saturating_add(row.read)
            .saturating_add(row.write_5m)
            .saturating_add(row.write_1h);
        let lifetime = match (row.write_5m > 0, row.write_1h > 0) {
            (false, true) => "1h",
            (true, false) => "5m",
            (true, true) => "unknown",
            (false, false) => carried,
        };
        let (gap_bin, prior_size_band) = match previous {
            None => ("first", None),
            // A backward clock counts as no pause.
            Some((at, prior, _)) => match elapsed_seconds(at, &row.at).unwrap_or(0) {
                gap if gap < SHORT_PAUSE_SECONDS => ("lt_5m", None),
                gap if gap < LONG_PAUSE_SECONDS => ("5_60m", Some(size_band(prior))),
                _ => ("gt_60m", Some(size_band(prior))),
            },
        };
        let outcome = if previous.is_some() && row.boundary {
            "other"
        } else if row.read.saturating_mul(2) >= prefix {
            "warm"
        } else {
            "rebuilt"
        };
        let switched = previous.is_some_and(|(_, _, before)| {
            before != lifetime && before != "unknown" && lifetime != "unknown"
        });
        let reusable = match previous {
            Some((_, prior, _)) if outcome != "other" => row.read.max(prior.min(prefix)),
            _ => 0,
        };
        let key = (
            row.bucket_start.clone(),
            row.model.clone(),
            row.context_bucket,
            lifetime,
            gap_bin,
            outcome,
            switched,
            prior_size_band,
        );
        let values = [
            row.requests,
            prefix,
            row.read,
            row.write_5m,
            row.write_1h,
            reusable,
        ];
        let sums = cells.entry(key).or_default();
        for (sum, value) in sums.iter_mut().zip(values) {
            *sum = sum.saturating_add(value);
        }
        if (row.write_5m > 0) != (row.write_1h > 0) {
            carried = lifetime;
        }
        previous = Some((&row.at, prefix, lifetime));
    }
    cells
        .into_iter()
        .map(
            |(
                (bucket_start, model, context_bucket, lifetime, gap_bin, outcome, switched, band),
                [requests, prefix, read, write_5m, write_1h, reusable],
            )| CachePauseCell {
                bucket_start,
                model,
                context_bucket,
                lifetime,
                gap_bin,
                outcome,
                switched,
                prior_size_band: band,
                requests,
                prefix_tokens: prefix,
                cache_read_tokens: read,
                write_5m_tokens: write_5m,
                write_1h_tokens: write_1h,
                reusable_tokens: reusable,
            },
        )
        .collect()
}

crate::heap_layout_bound::fields!(CachePauseCounts; schema_version, coverage, subagent_builtin, cells);
crate::heap_layout_bound::fields!(CachePauseCell; bucket_start, model, context_bucket, lifetime, gap_bin, outcome, switched, prior_size_band, requests, prefix_tokens, cache_read_tokens, write_5m_tokens, write_1h_tokens, reusable_tokens);

#[cfg(test)]
mod tests;
