//! Page-local Full parse-reason and prior-stamp aggregates. Process-local;
//! never serialized with an index or upload.
use crate::snapshots::CandidateParseReason;
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub(super) struct Total {
    pub(super) count: u64,
    pub(super) completed_native_bytes: u64,
}
// Bounded aggregates share the existing page registry. Keep them outside
// Probe/OwnedSourceScan so diagnostic growth does not alter admission layout.
pub(super) type FullByPriorStamp = BTreeMap<&'static str, BTreeMap<&'static str, Total>>;

#[derive(Default)]
struct Page {
    parse_reasons: super::claude_reread::FullByParseReason,
    prior_stamps: FullByPriorStamp,
}
// Probe::drop releases the page, including early exits.
fn with_pages<T>(f: impl FnOnce(&mut BTreeMap<Instant, Page>) -> T) -> T {
    static PAGES: std::sync::Mutex<BTreeMap<Instant, Page>> =
        std::sync::Mutex::new(BTreeMap::new());
    f(&mut PAGES.lock().unwrap_or_else(|error| error.into_inner()))
}
pub(crate) fn record_parse_reason(
    page: Instant,
    reason: Option<CandidateParseReason>,
    stamp: super::claude_reread::PriorStamp,
    count: u64,
    native_bytes: u64,
) {
    with_pages(|pages| {
        let page = pages.entry(page).or_default();
        if let Some(reason) = reason {
            page.parse_reasons.record(reason, count, native_bytes);
        }
        let reason = reason.map_or("unattributed", |r| {
            crate::snapshots::CANDIDATE_PARSE_REASON_NAMES[r as usize]
        });
        let stamp = super::claude_reread::PRIOR_STAMP_NAMES[stamp as usize];
        let row = page.prior_stamps.entry(reason).or_default();
        let total = row.entry(stamp).or_default();
        total.count = total.count.saturating_add(count);
        total.completed_native_bytes = total.completed_native_bytes.saturating_add(native_bytes);
    });
}
pub(super) fn take_full_by_prior_stamp(page: Instant) -> FullByPriorStamp {
    with_pages(|pages| std::mem::take(&mut pages.entry(page).or_default().prior_stamps))
}
pub(crate) fn full_by_parse_reason(page: Instant) -> super::claude_reread::FullByParseReason {
    with_pages(|pages| {
        pages
            .get(&page)
            .map(|page| page.parse_reasons)
            .unwrap_or_default()
    })
}
/// Rest-heap diagnostics: still-open page rows.
pub(crate) fn open_pages() -> usize {
    with_pages(|pages| pages.len())
}
pub(crate) fn finish_page(page: Instant) {
    with_pages(|pages| {
        pages.remove(&page);
    });
}

#[cfg(test)]
mod page_lifetime_tests {
    use super::*;
    #[test]
    fn early_probe_drop_releases_page_aggregates() {
        use crate::transcript_acquisition::{FullReason, ReadMode};
        let probe = super::super::Probe::start();
        probe.full_parse_reason(
            ReadMode::Full(FullReason::StateMissing),
            Some(CandidateParseReason::TranscriptChanged),
            Some(super::super::claude_reread::PriorStamp::ListingUnchanged),
            1,
            456,
        );
        let page_id = probe.started;
        assert!(!full_by_parse_reason(page_id).is_empty());
        drop(probe);
        assert!(full_by_parse_reason(page_id).is_empty());
        assert!(with_pages(|pages| !pages.contains_key(&page_id)));
    }
}
