//! Verify, read and replace each chosen file, then send published counts.

use super::super::commit::{begin_read, line_sink, ReadStart};
use super::super::Mode;
use super::post::Batch;
use super::{day_of, first_kept_day, index_path, Entry, Journal, Pass, Report, SourceStats};
use crate::context_composition::v2::aggregate::{Aggregate, Contribution, Sink, Window};
use crate::context_composition::v2::checkpoint::{
    file_identity, fingerprints, read_json, stamp, write_json, Fingerprint, Index, ParseState,
    COLD_AFTER_SECS,
};
use crate::context_composition::v2::file::{new_parse_state_through, read_lines, Names};
use crate::context_composition::v2::scope::{
    load_manifest, scope_path, shard_id, Handed, ScopeInfo, ShardRef,
};
use crate::context_composition::v2::upload::{ack_path, UploadAck, UploadTarget};
use crate::context_composition::v2::window_upload::recount::valid_days;
#[cfg(test)]
use crate::context_composition::v2::window_upload::tests::recount::{stop, CRASHED};
use crate::context_composition::v2::window_upload::{
    self, next_generation, FirstRead, GENERATION_RANDOM_BITS,
};
use crate::context_counter::Day;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fs, io};

pub(super) const MAX_READS: u8 = 3;
const MAX_REPAIRS: u8 = 3;
const LAST_START: Duration = Duration::from_secs(5 * 60);
// The folder's saved state is missing, unreadable or of another generation.
const STATE: Held = Held::Wait("held_state");

pub(in crate::context_composition::v2) struct Ready {
    pub(in crate::context_composition::v2) key: String,
    pub(in crate::context_composition::v2) scope: String,
    pub(in crate::context_composition::v2) prior: ShardRef,
    pub(in crate::context_composition::v2) revision: u64,
    pub(in crate::context_composition::v2) info: ScopeInfo,
    pub(in crate::context_composition::v2) path: PathBuf,
    pub(super) live: Option<u64>,
    session: String,
    identity: (u64, u64),
    prints: (Fingerprint, Fingerprint),
    end: u64,
    created: i64,
    first: FirstRead,
    hide: bool,
}

pub(in crate::context_composition::v2) struct NewCount {
    caught_up: bool,
    pub(in crate::context_composition::v2) ready: Ready,
    pub(in crate::context_composition::v2) state: ParseState,
}

enum Held {
    StartLost,
    Ended(&'static str),
    // Why the file waits, for the pass line. A wait before the read spends no try.
    Wait(&'static str),
    Again,
}

impl Ready {
    fn open(&self) -> Result<(fs::File, fs::Metadata), Held> {
        let file = fs::File::open(&self.path).map_err(|_| Held::Wait("held_file"))?;
        let metadata = file.metadata().map_err(|_| Held::Wait("held_file"))?;
        self.verify(&file, &metadata)?;
        Ok((file, metadata))
    }

    fn verify(&self, file: &fs::File, metadata: &fs::Metadata) -> Result<(), Held> {
        if file_identity(metadata) != self.identity
            || metadata.len() < self.end
            || fingerprints(file, self.end).map_err(|_| Held::Again)? != self.prints
        {
            return Err(Held::Ended("rewritten"));
        }
        Ok(())
    }
}

impl Pass<'_, '_> {
    fn check(
        &self,
        index: &Index,
        key: &str,
        target: &UploadTarget,
        entry: &Entry,
        repair: Option<Day>,
    ) -> Result<Ready, Held> {
        let gate = &index.gate;
        let (key, pin) = self.pin(index, key).ok_or(Held::Ended("gone"))?;
        let id = self
            .admitted_scope(index, pin, true)
            .map_err(|reason| match reason {
                "waiting" => Held::Wait("held_full_read"),
                "no_folder" => Held::Ended(reason),
                _ => Held::Ended("not_allowed"),
            })?;
        let path = Path::new(&pin.path);
        if index.quarantined_scopes.contains_key(id)
            || index.initializing_windows.contains(id)
            || gate.masking_due(index, id)
        {
            return Err(Held::Wait("held_folder"));
        }
        let metadata = self.metadata(path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Held::Ended("gone"),
            _ => Held::Wait("held_file"),
        })?;
        let first = gate.first(&metadata).ok_or(Held::Ended("not_allowed"))?;
        let dir = &self.run.state_dir;
        let manifest = scope_path(dir, self.source, id);
        let mut scope = load_manifest(&manifest, self.source, id, false)
            .map_err(|_| STATE)?
            .ok_or(STATE)?;
        let shard = shard_id(key);
        if index.scope_generations.get(id) != Some(&scope.generation) {
            return Err(STATE);
        }
        scope.load_shard(&manifest, shard).map_err(|_| STATE)?;
        let cp = scope.files.get_mut(key).ok_or(STATE)?;
        if cp.path != pin.path {
            return Err(Held::Ended("rewritten"));
        }
        let last = cp.parse.counts.last();
        let live = last.and_then(|r| r.live_in(gate));
        if (last.is_some() && live.is_none())
            || (repair.is_some() && (live.is_none() || live != entry.live))
        {
            return Err(Held::Ended("not_allowed"));
        }
        if self
            .run
            .start_verdicts
            .lookup(
                self.source.label(),
                cp.parse.session(),
                self.run.now.unix_timestamp(),
            )
            .is_none()
        {
            return Err(Held::Wait("held_start"));
        }
        let ack = read_json::<UploadAck>(&ack_path(dir, self.source, id))
            .map_err(|_| STATE)?
            .unwrap_or_default();
        if target.start_lost(Some(&ack)) {
            return Err(Held::StartLost);
        }
        let mut hide = false;
        for record in &mut cp.parse.counts {
            if record.live_in(gate).is_some() {
                record.inherit_mask(&ack.windows);
                hide |= record.hidden();
            }
        }
        // Hidden names stay hidden for the life of a saved count, so its
        // replacement would remove the names of days sent before they were
        // hidden. Only a repair goes on: its old count is already stale.
        if hide && repair.is_none() {
            return Err(Held::Ended("names_held"));
        }
        if entry.wait_until.is_some_and(|day| self.today < day) {
            return Err(Held::Wait("held_days"));
        }
        if gate.holds_posted(cp.parse.counts.last(), repair) {
            return Err(Held::Wait("held_posted"));
        }
        Ok(Ready {
            key: key.into(),
            scope: id.into(),
            prior: scope.shards.get(&shard).ok_or(STATE)?.clone(),
            revision: scope.generation,
            info: scope.info,
            path: path.into(),
            session: cp.parse.session().into(),
            identity: (cp.dev, cp.ino),
            prints: (cp.head, cp.tail),
            end: cp.offset,
            created: cp.created,
            first,
            hide,
            live,
        })
    }

    fn read_whole(
        &self,
        index: &mut Index,
        ready: Ready,
        (file, metadata): (fs::File, fs::Metadata),
        repair: Option<Day>,
        first: Day,
    ) -> Result<NewCount, Held> {
        let (mut state, mut bytes) =
            new_parse_state_through(self.source, &ready.path, self.run.deadline, ready.end)
                .map_err(|_| Held::Again)?;
        if state.session.as_ref() != ready.session.as_str() {
            return Err(Held::Ended("rewritten"));
        }
        let history = match ready.first {
            FirstRead::Imported => self.history,
            FirstRead::Born(_) => None,
        };
        let revision = ready.revision;
        begin_read(
            self.run,
            self.source,
            &metadata,
            &mut state,
            ReadStart {
                mode: Mode::Forward,
                offset: 0,
                end: ready.end,
                first: Some(ready.first),
                created: ready.created,
                revision,
            },
            index,
        )
        .map_err(|_| Held::Again)?;
        if !state.counts.last().is_some_and(|r| r.whole()) {
            return Err(Held::Ended("not_allowed"));
        }
        let info = &ready.info;
        let mut cache = crate::composition_kinds::GitRootCache::v2();
        let mut lines = Default::default();
        let (base, mut agg, mut contribution) = (
            Aggregate::default(),
            Aggregate::default(),
            Contribution::default(),
        );
        let mut out = line_sink(
            // The gate of this step's own settings answer: a recount names a
            // result by the same days as the ordinary pass.
            &index.gate,
            history,
            Some((&file, &mut bytes)),
            Sink {
                base: &base,
                agg: &mut agg,
                contribution: &mut contribution,
                window: Window::ending(day_of(self.run.now.date())),
                generation: revision,
            },
            ready.created,
            &mut lines,
            Names::Resolve {
                cache: &mut cache,
                workspace: Path::new(&info.workspace_path),
                repository_hash: info.identity.repository_hash.as_deref(),
            },
        );
        let end = read_lines(
            file.try_clone().map_err(|_| Held::Again)?,
            0,
            ready.end,
            self.source,
            &mut state,
            &mut out,
            self.run.deadline,
        )
        .map_err(|_| Held::Again)?;
        if end.cut || end.offset != ready.end {
            return Err(Held::Again);
        }
        let after = fs::metadata(&ready.path).map_err(|_| Held::Again)?;
        ready.verify(&file, &after)?;
        if repair.is_none() && lines.bad_lines != 0 {
            return Err(Held::Ended("damaged"));
        }
        window_upload::finish(&mut state.counts, revision, false);
        if index.gate.holds_posted(state.counts.last(), repair) {
            return Err(Held::Wait("held_posted"));
        }
        let modified = stamp(&after).0;
        if after.len() == ready.end
            && modified > 0
            && modified < self.run.now.unix_timestamp() - COLD_AFTER_SECS
        {
            window_upload::settle(&mut state.counts, revision);
        }
        let record = state.counts.last_mut().ok_or(Held::Again)?;
        record.through = ready.end;
        record.trim(first, &index.gate, ready.hide);
        if !record.has_units() {
            return Err(Held::Ended("nothing_in_range"));
        }
        Ok(NewCount {
            caught_up: after.len() == ready.end,
            ready,
            state,
        })
    }
}

impl Journal {
    pub(super) fn end(&mut self, key: &str, reason: &str) {
        let mut entry = self.files.remove(key).expect("listed file");
        let reason = if entry.behind.is_some() && entry.tries >= MAX_REPAIRS {
            "stuck"
        } else {
            reason
        };
        self.unmark(entry.ended.replace(reason.into()));
        *self.left.entry(reason.into()).or_default() += 1;
        // A temporary refusal must not retire an already acknowledged stale day.
        if reason != "stuck" {
            self.files.insert(key.into(), entry);
        }
    }
}

impl Pass<'_, '_> {
    fn save_index(&self, index: &Index, stats: &mut SourceStats) -> Result<(), ()> {
        stats.state_bytes += write_json(&index_path(&self.run.state_dir, self.source), index)
            .map_err(|_| stats.count("index_error", 1))?;
        Ok(())
    }

    // Repeat this before each group of swaps. An intervening send can retire
    // any marks whose old counts were already answered.
    fn owe(&self, keys: &[String], index: &mut Index, stats: &mut SourceStats) -> Result<(), ()> {
        for key in keys.iter().filter_map(|id| self.pins.get(id)) {
            if let Some(pin) = index.files.get(key)
                && self.admitted(pin)
                && let Some(scope) = pin.scope.clone()
            {
                index.owe(&scope, BTreeSet::from([shard_id(key)]));
            }
        }
        self.save_index(index, stats)
    }

    pub(super) fn publish(
        &self,
        new: NewCount,
        target: &UploadTarget,
        report: &mut Report,
    ) -> Result<(), ()> {
        let key = new.caught_up.then(|| new.ready.key.clone());
        self.sender
            .swap(self.run, self.source, target, new, &mut report.stats)?;
        report.caught_up.extend(key);
        Ok(())
    }

    pub(super) fn process(
        &self,
        journal: &mut Journal,
        index: &mut Index,
        target: &mut UploadTarget,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        index.last_window_ms = index
            .last_window_ms
            .max(journal.highest >> GENERATION_RANDOM_BITS);
        let _meter = crate::start_token_meter::PassMeter::open();
        for repair in [true, false] {
            if (repair && !journal.needs_repair()) || (!repair && self.cut.is_none()) {
                continue;
            }
            report.caught_up.clear();
            let before = journal.done;
            let result = self.group(journal, index, target, report, repair);
            let reason = if repair {
                "repair_stopped"
            } else {
                "recount_stopped"
            };
            #[cfg(test)]
            if CRASHED.take() {
                return Err(reason);
            }
            if !repair && result.is_err() {
                return Err(reason);
            }
            // A later file's failure must not delay delivery of published counts.
            if journal.done != before && Instant::now() < self.run.deadline {
                let sent = window_upload::send(
                    self.run,
                    self.source,
                    index,
                    // A failed or deferred read can leave an old pin and checkpoint
                    // in agreement even when the file has grown.
                    &|key| !report.caught_up.contains(key),
                    target,
                    &mut Handed::default(),
                    &mut report.stats,
                    Some(journal),
                );
                #[cfg(test)]
                stop("sent").map_err(|_| reason)?;
                self.save_index(index, &mut report.stats)
                    .map_err(|_| reason)?;
                let latest = sent.ok_or(reason)?;
                if report.stats.windows.contains_key("scope_failed") {
                    return Err(reason);
                }
                // The refresh for repair delivery can withdraw the request
                // that selected the next group, or what it may send.
                if repair
                    && self.cut.is_some()
                    && (latest.recount_range(&mut None) != Some((self.today, self.cut))
                        || !self.sender.sends_as(&latest))
                {
                    return Ok(());
                }
            }
            result.map_err(|_| reason)?;
        }
        Ok(())
    }

    fn group(
        &self,
        journal: &mut Journal,
        index: &mut Index,
        target: &mut UploadTarget,
        report: &mut Report,
        repair: bool,
    ) -> Result<(), ()> {
        let mut keys = journal
            .files
            .iter()
            .filter(|(_, e)| {
                if repair {
                    e.behind.is_some()
                } else {
                    e.behind.is_none() && e.ended.is_none()
                }
            })
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let mut batch = Batch::default();
        if !repair {
            keys.sort_by_key(|key| {
                (
                    journal.files[key].posted_until.is_none(),
                    self.pin(index, key).and_then(|(_, pin)| pin.scope.clone()),
                )
            });
        }
        let mut owed = false;
        for key in &keys {
            let entry = &journal.files[key];
            let posted = if repair { entry.posted_day } else { None };
            if repair && posted.is_none() {
                continue;
            }
            let Some(cut) = self.cut.or_else(|| {
                let days = entry.posted_until?.checked_sub(posted?)?;
                valid_days(days as u64).then(|| self.today - (days - 1))
            }) else {
                continue;
            };
            if repair && entry.behind < Some(cut) {
                journal.files.remove(key);
                journal.save(&self.path, &mut report.stats)?;
                continue;
            }
            let (limit, end) = if repair {
                (MAX_REPAIRS, "stuck")
            } else {
                (MAX_READS, "gave_up")
            };
            if entry.tries >= limit {
                journal.end(key, end);
                journal.save(&self.path, &mut report.stats)?;
                continue;
            }
            if self.run.deadline.saturating_duration_since(Instant::now()) <= LAST_START {
                break;
            }
            let first = first_kept_day(target, cut, self.today).ok_or(())?;
            let alone = entry.tries > 0;
            if !repair && (alone || batch.separate(self.pin(index, key))) {
                batch.flush(self, journal, target, report)?;
            }
            let result = match self.check(index, key, target, &journal.files[key], posted) {
                Ok(ready) => {
                    if !owed {
                        self.owe(&keys, index, &mut report.stats)?;
                        owed = true;
                        #[cfg(test)]
                        stop("index")?;
                    }
                    let guard = self
                        .sender
                        .allowed(self.run, self.source, target)
                        .filter(|_| target.uploader.source_on())
                        .ok_or_else(|| report.stats.count("fenced", 1))?;
                    if self.run.deadline.saturating_duration_since(Instant::now()) <= LAST_START {
                        break;
                    }
                    let opened = match ready.open() {
                        Ok(opened) => opened,
                        Err(Held::Ended(reason)) => {
                            journal.end(key, reason);
                            journal.save(&self.path, &mut report.stats)?;
                            continue;
                        }
                        Err(held) => {
                            if let Held::Wait(why) = held {
                                report.stats.count(why, 1);
                            }
                            continue;
                        }
                    };
                    let mut clock = index.last_window_ms;
                    let generation = next_generation(
                        &mut clock,
                        (self.run.now.unix_timestamp_nanos() / 1_000_000) as u64,
                    )
                    .ok_or(())?;
                    let entry = journal.files.get_mut(key).ok_or(())?;
                    entry.tries += 1;
                    entry.r#gen = Some(generation);
                    journal.highest = generation;
                    journal.active = Some(key.clone());
                    journal.save(&self.path, &mut report.stats)?;
                    drop(guard);
                    report.read_begins(self.source);
                    #[cfg(test)]
                    stop("active")?;
                    let result = self.read_whole(index, ready, opened, posted, first);
                    if let Err(Held::Wait(why)) = result {
                        report.stats.count(why, 1);
                        journal.files.get_mut(key).ok_or(())?.wait_until =
                            Some(self.today.saturating_add(2));
                    }
                    index.last_window_ms = index.last_window_ms.max(clock);
                    #[cfg(test)]
                    stop("read")?;
                    result
                }
                Err(Held::Wait(why)) => {
                    report.stats.count(why, 1);
                    continue;
                }
                Err(other) => Err(other),
            };
            journal.active = None;
            match result {
                Ok(new) if !repair => {
                    batch.add(self, journal, target, report, (key.clone(), new))?;
                    if alone {
                        batch.flush(self, journal, target, report)?;
                    }
                    continue;
                }
                Ok(new) => {
                    self.publish(new, target, report)?;
                    journal.close(key);
                }
                Err(Held::StartLost) => report.start_unclear = true,
                Err(Held::Ended(reason)) => journal.end(key, reason),
                Err(Held::Wait(_) | Held::Again) => {
                    if journal.files[key].tries >= limit {
                        journal.end(key, end);
                    }
                }
            }
            journal.save(&self.path, &mut report.stats)?;
            #[cfg(test)]
            stop("closed")?;
        }
        batch.flush(self, journal, target, report)
    }
}
