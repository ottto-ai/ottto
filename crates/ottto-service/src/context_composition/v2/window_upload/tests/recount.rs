//! Live settings that never survive a JSON round trip.

pub(in crate::context_composition::v2) use super::super::columns::tests::decode;
pub(in crate::context_composition::v2) use super::readers::starts::{claude_sequence, sequence};
use super::{hint, FetchedHint, Hint};

pub(in crate::context_composition::v2) fn fetched(
    day: i32,
    token_types: bool,
    recount_days: u64,
    skills_cache: bool,
    folders: bool,
) -> FetchedHint {
    Hint {
        token_types,
        recount_days,
        skills_cache,
        folders,
        ..hint("a", day.into())
    }
    .into()
}

pub(in crate::context_composition::v2) fn split_day(record: &mut super::Record, day: i32) {
    let mut rows = super::rows(super::PIECE_ROWS + 1, 12);
    rows.day = day;
    let (revision, sums) = record.units.get_mut(&day).unwrap();
    *revision += 1;
    *sums = rows;
}

thread_local! {
    pub(in crate::context_composition::v2) static CRASHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(in crate::context_composition::v2) static CRASH_AT: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

pub(in crate::context_composition::v2) fn stop(point: &str) -> Result<(), ()> {
    if CRASH_AT.get() == Some(point) {
        CRASH_AT.set(None);
        CRASHED.set(point != "sent");
        return Err(());
    }
    Ok(())
}

pub(in crate::context_composition::v2) fn rejected(
    body: &[u8],
    status: u16,
    attempts: u32,
) -> anyhow::Result<super::Reply> {
    use super::Uploader;
    let mut example = super::Example::new(|_| {});
    example.relay.status = status;
    example
        .relay
        .replies
        .push_back(serde_json::json!({"accepted":false}));
    example.relay.post_windows(body, attempts)
}

// Model a counter that missed names on otherwise eligible lines.
pub(in crate::context_composition::v2) fn omit_names(r: &mut super::Record, claude: bool) {
    for (_, sums) in r.units.values_mut() {
        *sums = super::projected_sums(sums, claude, true, true);
    }
    r.starts.hide_names();
}

// Model a day saved by a build without the type `after_compaction`.
pub(in crate::context_composition::v2) fn reported_type(r: &mut super::Record) {
    let (_, sums) = r.units.values_mut().next().unwrap();
    let (replies, tokens, missing) = sums.after_compaction.take().unwrap();
    sums.cache.push((
        crate::context_counter::CacheChange::Messages,
        replies,
        tokens,
        missing,
    ));
}

// Model a day saved by a build that divided no Claude Code start, and give
// the tokens by type it was saved with.
pub(in crate::context_composition::v2) fn forget_starts(r: &mut super::Record) -> [u64; 5] {
    assert!(!std::mem::take(&mut r.starts).is_empty());
    let types = r.units.values().flat_map(|(_, sums)| &sums.types);
    types
        .flat_map(|(_, rows)| rows)
        .fold([0; 5], |sum, (.., row)| {
            std::array::from_fn(|i| sum[i] + row[i])
        })
}
