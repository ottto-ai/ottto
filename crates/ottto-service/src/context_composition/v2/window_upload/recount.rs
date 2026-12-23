//! Live server range and saved count checks for a session-day recount.

use super::{Gate, Source};
use crate::context_composition::v2::scope::{load_manifest, scope_path, shard_id};
use crate::context_composition::v2::KEEP_DAYS;
use crate::context_counter::Day;
use std::path::Path;

pub(in crate::context_composition::v2) fn valid_days(days: u64) -> bool {
    (1..=KEEP_DAYS as u64).contains(&days)
}

pub(in crate::context_composition::v2) fn kept_days(gate: &Gate) -> Option<(u64, Day)> {
    let days = gate.current.recount_days;
    if !gate.by_column()
        || !gate.active()
        || !gate.recent()
        || gate.clock_unreadable
        || !valid_days(days)
    {
        return None;
    }
    let today = gate.day(&gate.current.destination);
    Some((days, today - (days as Day - 1)))
}

impl Gate {
    pub(in crate::context_composition::v2) fn recount_identity(&self) -> Option<(u64, u64, &str)> {
        Some((self.era?, self.epoch, &self.current.destination))
    }
}

// A crash may have published the new shard before closing the journal entry.
pub(in crate::context_composition::v2) fn swapped(
    dir: &Path,
    source: Source,
    scope: &str,
    key: &str,
    generation: u64,
) -> Result<bool, ()> {
    let path = scope_path(dir, source, scope);
    let Some(mut manifest) = load_manifest(&path, source, scope, false)? else {
        return Ok(false);
    };
    manifest.load_shard(&path, shard_id(key))?;
    Ok(manifest
        .files
        .get(key)
        .and_then(|cp| cp.parse.counts.last())
        .is_some_and(|record| record.start == 0 && record.generation >= generation))
}
