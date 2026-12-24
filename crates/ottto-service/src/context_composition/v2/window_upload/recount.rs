//! Live server range and saved count checks for a session-day recount.

use super::{
    ack_path, answers, batch, encode, first_read, heap, read_json, reserve, save_receipts, Answer,
    FirstRead, Gate, Index, Opened, Receipt, Record, Reply, Run, Sender, Source, SourceStats,
    UploadAck, UploadTarget, CHARGE_HOLD_DAYS, POST_BYTES,
};
use crate::context_composition::v2::harvest::recount::NewCount;
use crate::context_composition::v2::scope::{load_manifest, scope_path, shard_id};
use crate::context_composition::v2::KEEP_DAYS;
use crate::context_counter::Day;
use serde::{Deserialize, Serialize};
use serde_json::{
    value::{to_raw_value, RawValue},
    Value,
};
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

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
        if self.recount_waits_for_labels() {
            return Some((today, None));
        }
        let span = days as Day - 1;
        let (width, cut) = *shared.get_or_insert((days, today - span));
        (width == days).then_some((cut + span, Some(cut)))
    }

    // A replacement made while labels are off carries no names, so it would
    // remove the names of days the server already holds. The request stays open.
    pub(in crate::context_composition::v2) fn recount_waits_for_labels(&self) -> bool {
        self.current.recount_days != 0 && self.current.labels_on_since.is_none()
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
    // The day a normal upload still holds back for an open reply's charge.
    fn held_day(&self, record: &Record) -> Option<Day> {
        let day = record.pending_day()?;
        let (_, sums) = record.units.get(&day)?;
        (self.by_column()
            && sums.counted_by_type()
            && self.day(&record.destination).saturating_sub(day) <= CHARGE_HOLD_DAYS)
            .then_some(day)
    }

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
        repair: Option<Day>,
    ) -> bool {
        let Some(posted) = repair else {
            return record.is_some_and(|r| {
                self.held_day(r).is_some()
                    || r.units
                        .keys()
                        .next_back()
                        .is_some_and(|&d| d > self.day(&r.destination))
            });
        };
        let today = self.day(&self.current.destination);
        if record
            .and_then(|r| self.held_day(r))
            .is_some_and(|day| day > today)
        {
            return true;
        }
        today.saturating_sub(posted) <= 2
            && record.is_none_or(|r| {
                r.units.keys().next_back().is_none_or(|&day| day <= posted)
                    && r.floor.saturating_sub(1) <= posted
                    && r.window.as_deref().is_none_or(|w| {
                        !w.typed() || self.held_day(r).is_some_and(|day| day <= posted)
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
        let generation = scope.replacement_generation(&path, &mut None)?;
        scope
            .save_shard(&path, shard, generation, stats.shard_write(true))
            .map_err(|_| ())?;
        #[cfg(test)]
        super::tests::recount::stop("shard")?;
        scope.publish_replacements(&path, source, generation, &mut stats.state_bytes)?;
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

const BODY_PIECES: usize = 500;
const BODY_HELD: usize = 16 * 1024 * 1024;

pub(in crate::context_composition::v2) struct Body {
    header: Value,
    overhead: usize,
    marker: PathBuf,
    wire: u64,
    pieces: Vec<Box<RawValue>>,
    held: usize,
    units: usize,
}

pub(in crate::context_composition::v2) enum Outcome {
    Applied,
    Expired,
    TooBig,
    Retry,
    Unknown,
}

impl Sender<'_> {
    pub(in crate::context_composition::v2) fn replacement(
        &self,
        run: &Run,
        source: Source,
        machine: &str,
        cut: Day,
        new: &NewCount,
        stats: &mut SourceStats,
    ) -> Result<Body, ()> {
        let mut header = self.body(run, source, machine).ok_or(())?;
        let date = OffsetDateTime::from_unix_timestamp(i64::from(cut) * 86400).map_err(|_| ())?;
        header["replaces_from"] = Value::from(date.date().to_string());
        let id = &new.ready.scope;
        let marker = scope_path(&run.state_dir, source, id).with_extension("committed");
        let file = ack_path(&run.state_dir, source, id);
        let ack = read_json::<UploadAck>(&file)?.unwrap_or_default();
        let wire = next_wire(&marker, &file, &ack, new.ready.revision, stats)?;
        Ok(Body {
            overhead: header.to_string().len(),
            header,
            marker,
            wire,
            pieces: Vec::new(),
            held: 0,
            units: 0,
        })
    }
}

impl Sender<'_> {
    // A recount keeps the permissions its pass began with.
    pub(in crate::context_composition::v2) fn sends_as(&self, latest: &Gate) -> bool {
        self.gate.cache_enabled() == latest.cache_enabled()
            && self.gate.instruction_paths() == latest.instruction_paths()
    }
}

impl Body {
    // Stage a whole file or leave the previous batch intact.
    pub(in crate::context_composition::v2) fn push(
        &mut self,
        sender: &Sender,
        new: &mut NewCount,
        stats: &mut SourceStats,
    ) -> Option<usize> {
        let held = self.held.checked_add(heap(&new.state.counts))?;
        if held > BODY_HELD {
            return None;
        }
        let r = new.state.counts.last_mut()?;
        r.apply_labels(sender.gate);
        let cache = sender.gate.cache_enabled();
        let mut packed = Vec::new();
        let mut bytes = self.overhead;
        let mut nulled = 0;
        for (revision, sums) in r.units.values() {
            if !(1..=self.wire).contains(revision) || self.wire > i64::MAX as u64 {
                return None;
            }
            let receipt = sender.receipt(
                r,
                &new.ready.path,
                *revision,
                self.wire,
                &Receipt::default(),
                (true, cache),
            );
            let (hidden, pieces) = receipt
                .pieces(r, sums, &new.ready.key, &new.ready.info)
                .ok()?;
            nulled += hidden;
            for piece in pieces {
                if self.pieces.len() + packed.len() >= BODY_PIECES {
                    return None;
                }
                let raw = to_raw_value(&piece).ok()?;
                bytes += raw.get().len() + usize::from(!packed.is_empty());
                if bytes > POST_BYTES {
                    return None;
                }
                packed.push(raw);
            }
        }
        let lengths = self.pieces.iter().chain(&packed).map(|p| p.get().len());
        if batch(lengths, self.overhead) != self.pieces.len() + packed.len() {
            return None;
        }
        self.held = held;
        self.units += r.units.len();
        stats.count("nulled", nulled);
        let count = packed.len();
        self.pieces.extend(packed);
        Some(count)
    }

    pub(in crate::context_composition::v2) fn post(
        self,
        sender: &Sender,
        (run, source): (&Run, Source),
        target: &mut UploadTarget,
        counts: &[usize],
        stats: &mut SourceStats,
        mark: impl FnOnce(&mut SourceStats) -> Result<(), ()>,
    ) -> Result<Option<Vec<Outcome>>, ()> {
        let mut header = self.header;
        let n = self.pieces.len();
        let units = self
            .pieces
            .into_iter()
            .map(|p| serde_json::json!(p))
            .collect();
        let bytes = encode(&mut header, units, true).ok_or(())?;
        drop(header);
        if bytes.len() > POST_BYTES {
            return Ok(None);
        }
        let reply = sender
            .admitted(run, source, target, |target| {
                if !target.uploader.source_on() {
                    stats.count("paused", 1);
                    return Err(());
                }
                reserve(&self.marker, self.wire, stats)?;
                mark(stats)?;
                // Both writes wait for the disk. Unsent, the marks read as a lost answer.
                if !target.uploader.source_on() {
                    stats.count("paused", 1);
                    return Err(());
                }
                Ok::<_, ()>(target.post_windows(&bytes, 1, self.units, n, stats))
            })
            .ok_or_else(|| stats.count("fenced", 1))??;
        #[cfg(test)]
        super::tests::recount::stop("answer")?;
        let mut outcomes = Vec::new();
        match reply {
            Ok(Reply::Answers(words)) => {
                if let Some(valid) = answers(&words, n) {
                    for word in words {
                        stats.count(&word, 1);
                    }
                    let mut rest = valid.as_slice();
                    for &count in counts {
                        let (file, tail) = rest.split_at(count);
                        rest = tail;
                        outcomes.push(if file.iter().all(|a| *a == Answer::Final) {
                            Outcome::Expired
                        } else if file
                            .iter()
                            .all(|a| matches!(a, Answer::Accepted | Answer::Final))
                        {
                            Outcome::Applied
                        } else if file.contains(&Answer::Accepted) {
                            // Contradictory words cannot prove that nothing landed.
                            Outcome::Unknown
                        } else {
                            Outcome::Retry
                        });
                    }
                }
            }
            Ok(Reply::Refused(reason)) => {
                stats.count("refused", 1);
                for _ in counts {
                    outcomes.push(match reason {
                        Refusal::TooLarge if counts.len() == 1 => Outcome::TooBig,
                        Refusal::Body | Refusal::TooLarge => Outcome::Retry,
                        Refusal::Login => Outcome::Unknown,
                    });
                }
            }
            Err(_) => {}
        }
        outcomes.resize_with(counts.len(), || Outcome::Unknown);
        Ok(Some(outcomes))
    }
}
