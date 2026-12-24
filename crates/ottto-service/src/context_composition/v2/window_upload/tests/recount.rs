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
    instruction_paths: bool,
) -> FetchedHint {
    Hint {
        token_types,
        recount_days,
        skills_cache,
        folders,
        instruction_paths,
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

pub(in crate::context_composition::v2) fn labels_off(hint: &mut FetchedHint) {
    hint.settings.as_mut().unwrap().labels_on_since = None;
}

// Model a saved count with hidden names: withheld after labels went off or
// the clock could not be read, unconfirmed while labels were not yet confirmed.
pub(in crate::context_composition::v2) fn hide_names(
    r: &mut super::Record,
    claude: bool,
    (withheld, unconfirmed): (bool, bool),
) {
    omit_names(r, claude);
    r.withheld = withheld;
    if unconfirmed {
        r.labels_confirmed_at = None;
    }
}

// Model a counter that missed names on otherwise eligible lines.
pub(in crate::context_composition::v2) fn omit_names(r: &mut super::Record, claude: bool) {
    for (_, sums) in r.units.values_mut() {
        *sums = super::projected_sums(sums, claude, true, true);
    }
    r.starts.hide_names();
}

// Model a day saved by a build that did not count the first reply after a
// compaction apart: it stands under its reported type only.
pub(in crate::context_composition::v2) fn reported_type(r: &mut super::Record) {
    let (_, sums) = r.units.values_mut().next().unwrap();
    assert!(!std::mem::take(&mut sums.after_compaction).is_empty());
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
