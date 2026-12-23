//! Live server range and saved count checks for a session-day recount.

use super::{
    first_read, read_json, save_receipts, FirstRead, Gate, Index, Opened, Record, Run, Sender,
    Source, SourceStats, UploadAck, UploadTarget,
};
use crate::context_composition::v2::harvest::recount::NewCount;
use crate::context_composition::v2::scope::{load_manifest, scope_path, shard_id};
use crate::context_composition::v2::KEEP_DAYS;
use crate::context_counter::Day;
use serde::{Deserialize, Serialize};
use std::fs::{File, Metadata};
use std::path::Path;

#[derive(PartialEq, Serialize, Deserialize)]
pub(in crate::context_composition::v2) struct Binding {
    era: u64,
    epoch: u64,
    pub(in crate::context_composition::v2) destination: String,
    pub(in crate::context_composition::v2) machine_id: String,
}

pub(in crate::context_composition::v2) fn valid_days(days: u64) -> bool {
    (1..=KEEP_DAYS as u64).contains(&days)
}

impl Gate {
    pub(in crate::context_composition::v2) fn recount_range(
        &self,
        shared: &mut Option<(u64, Day)>,
    ) -> Option<(Day, Option<Day>)> {
        if !self.fresh_hint || !self.active() || !self.recent() || self.clock_unreadable {
            return None;
        }
        let today = self.day(&self.current.destination);
        let days = self.current.recount_days;
        if days == 0 {
            return Some((today, None));
        }
        if !self.by_column() || !valid_days(days) {
            return None;
        }
        let span = days as Day - 1;
        let (width, cut) = *shared.get_or_insert((days, today - span));
        (width == days).then_some((cut + span, Some(cut)))
    }

    pub(in crate::context_composition::v2) fn binding(&self, machine: &str) -> Option<Binding> {
        Some(Binding {
            era: self.era?,
            epoch: self.epoch,
            destination: self.current.destination.clone(),
            machine_id: machine.into(),
        })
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

impl Gate {
    pub(in crate::context_composition::v2) fn first(
        &self,
        metadata: &Metadata,
    ) -> Option<FirstRead> {
        let born = first_read(metadata, false)?;
        if self.since_nanos <= 0 {
            return None;
        }
        match born {
            FirstRead::Born(at) if at >= self.since_nanos => Some(born),
            _ if self.epoch == 1 => first_read(metadata, true),
            _ => None,
        }
    }

    fn owns(&self, record: &Record) -> bool {
        record.era == self.era
            && record.epoch == self.epoch
            && record.destination == self.current.destination
    }

    pub(in crate::context_composition::v2) fn masking_due(&self, index: &Index, id: &str) -> bool {
        index.window_masks.get(id) != Some(&self.mask_stamp())
    }

    // A normal upload can hold the last day. Avoid removing it from the page
    // until it either settles or can no longer be a day the post showed.
    pub(in crate::context_composition::v2) fn holds_posted(
        &self,
        record: Option<&Record>,
        posted: Day,
    ) -> bool {
        let today = self.day(&self.current.destination);
        if record
            .and_then(|r| self.pending_day(r))
            .is_some_and(|day| day > today)
        {
            return true;
        }
        today.saturating_sub(posted) <= 2
            && record.is_none_or(|r| {
                r.units.keys().next_back().is_none_or(|&day| day <= posted)
                    && r.floor.saturating_sub(1) <= posted
                    && r.window.as_deref().is_none_or(|w| {
                        !w.typed() || self.pending_day(r).is_some_and(|day| day <= posted)
                    })
            })
    }
}

impl Record {
    pub(in crate::context_composition::v2) fn live_in(&self, gate: &Gate) -> Option<u64> {
        gate.owns(self).then_some(self.generation)
    }

    pub(in crate::context_composition::v2) fn whole(&self) -> bool {
        self.from_zero && self.start == 0
    }

    pub(in crate::context_composition::v2) fn hidden(&self) -> bool {
        self.withheld || self.labels_confirmed_at.is_none()
    }

    pub(in crate::context_composition::v2) fn trim(&mut self, first: Day, gate: &Gate, hide: bool) {
        self.units = self.units.split_off(&first);
        // After finish only deferred extras remain. Enabling cache rows later
        // could turn one of them into an earlier day on its own.
        if let Some(window) = &mut self.window {
            for sums in window.drain().into_iter().filter(|s| s.day >= first) {
                window.defer_extras(&sums);
            }
        }
        self.starts.retain(self.window.as_deref(), &self.units);
        if hide {
            self.withhold(gate);
        }
    }
}

impl Opened {
    pub(in crate::context_composition::v2) fn recount_sender(&self) -> Option<Sender<'_>> {
        let sender = self.sender()?;
        if self.gate.current.folders && sender.folders.as_ref()?.registry_incomplete {
            return None;
        }
        Some(sender)
    }
}

impl Sender<'_> {
    pub(in crate::context_composition::v2) fn allowed(
        &self,
        run: &Run,
        source: Source,
        target: &UploadTarget,
    ) -> Option<File> {
        let (saved, guard) = Gate::locked(run, source)?;
        (self.permitted(&saved, target) && run.roster.as_ref().is_none_or(|r| r.current()))
            .then_some(guard)
    }

    pub(in crate::context_composition::v2) fn swap(
        &self,
        run: &Run,
        source: Source,
        target: &UploadTarget,
        mut new: NewCount,
        stats: &mut SourceStats,
    ) -> Result<(), ()> {
        let _guard = self
            .allowed(run, source, target)
            .ok_or_else(|| stats.count("fenced", 1))?;
        let path = scope_path(&run.state_dir, source, &new.ready.scope);
        let mut scope = load_manifest(&path, source, &new.ready.scope, false)?.ok_or(())?;
        let shard = shard_id(&new.ready.key);
        // The immutable shard hash covers the old generation, offset and parse state.
        if scope.generation != new.ready.revision
            || scope.shards.get(&shard) != Some(&new.ready.prior)
        {
            return Err(());
        }
        scope.load_shard(&path, shard)?;
        let cp = scope.files.get_mut(&new.ready.key).ok_or(())?;
        let record = new.state.counts.last_mut().ok_or(())?;
        if !record.whole() || record.through != cp.offset || !self.gate.owns(record) {
            return Err(());
        }
        record.apply_labels(self.gate);
        self.gate.erase_parse(&mut cp.parse);
        let mut older = std::mem::take(&mut cp.parse.counts);
        older.retain(|r| !self.gate.owns(r));
        older.append(&mut new.state.counts);
        new.state.counts = older;
        cp.parse.recounted(&mut new.state);
        let generation = scope.begin_masks(&path)?;
        scope
            .save_shard(&path, shard, generation, stats.shard_write(true))
            .map_err(|_| ())?;
        #[cfg(test)]
        super::tests::recount::stop("shard")?;
        scope.publish_masks(&path, source, generation, &mut stats.state_bytes)?;
        #[cfg(test)]
        super::tests::recount::stop("manifest")?;
        Ok(())
    }
}

pub(in crate::context_composition::v2) enum Refusal {
    Body,
    TooLarge,
    Login,
}

pub(super) fn next_wire(
    marker: &Path,
    file: &Path,
    ack: &UploadAck,
    generation: u64,
    stats: &mut SourceStats,
) -> Result<u64, ()> {
    let previous = ack
        .windows
        .values()
        .map(|a| a.wire_revision.unwrap_or(a.revision))
        .fold(read_json::<u64>(marker)?.ok_or(())?, u64::max);
    // Retire cached pieces durably before any higher revision can be sent.
    if ack.windows.values().any(|a| a.legacy.is_some()) {
        stats.record_ack(save_receipts(ack, file).map_err(|_| ())?);
    }
    Ok(previous.checked_add(1).ok_or(())?.max(generation))
}
