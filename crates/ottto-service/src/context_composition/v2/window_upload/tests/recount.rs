//! Live settings that never survive a JSON round trip.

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
