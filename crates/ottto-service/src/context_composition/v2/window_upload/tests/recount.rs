//! Live settings that never survive a JSON round trip.

pub(in crate::context_composition::v2) use super::super::columns::tests::decode;
pub(in crate::context_composition::v2) use super::readers::starts::sequence;
use super::{hint, FetchedHint, Hint};

pub(in crate::context_composition::v2) fn fetched(
    day: i32,
    token_types: bool,
    recount_days: u64,
) -> FetchedHint {
    Hint {
        token_types,
        recount_days,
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
