//! Verify, read and replace each refused file, then send published counts.

use super::super::commit::{begin_read, line_sink, ReadStart};
use super::super::Mode;
use super::{day_of, first_kept_day, index_path, Entry, Journal, Pass, Report, SourceStats};
use crate::context_composition::v2::aggregate::{Aggregate, Contribution, Sink, Window};
use crate::context_composition::v2::checkpoint::{
    file_identity, fingerprints, read_json, stamp, write_json, Fingerprint, Index, ParseState,
    COLD_AFTER_SECS,
};
use crate::context_composition::v2::file::{new_parse_state_through, read_lines, Names};
use crate::context_composition::v2::scope::{
    load_manifest, scope_path, shard_id, Handed, ShardRef,
};
use crate::context_composition::v2::upload::{ack_path, UploadAck, UploadTarget};
use crate::context_composition::v2::window_upload::recount::valid_days;
#[cfg(test)]
use crate::context_composition::v2::window_upload::tests::recount::{stop, CRASHED};
use crate::context_composition::v2::window_upload::{
    self, next_generation, FirstRead, Opened, Sender, GENERATION_RANDOM_BITS,
};
use crate::context_counter::Day;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fs, io};

const MAX_REPAIRS: u8 = 3;
const LAST_START: Duration = Duration::from_secs(5 * 60);

pub(in crate::context_composition::v2) struct Ready {
    pub(in crate::context_composition::v2) key: String,
    pub(in crate::context_composition::v2) scope: String,
    pub(in crate::context_composition::v2) prior: ShardRef,
    pub(in crate::context_composition::v2) revision: u64,
    path: PathBuf,
    session: String,
    identity: (u64, u64),
    prints: (Fingerprint, Fingerprint),
    end: u64,
    created: i64,
    first: FirstRead,
    hide: bool,
}

pub(in crate::context_composition::v2) struct NewCount {
    pub(in crate::context_composition::v2) ready: Ready,
    pub(in crate::context_composition::v2) state: ParseState,
}

enum Held {
    Ended(&'static str),
    Wait,
    Again,
}

impl Ready {
    fn open(&self) -> Result<(fs::File, fs::Metadata), Held> {
        let file = fs::File::open(&self.path).map_err(|_| Held::Wait)?;
        let metadata = file.metadata().map_err(|_| Held::Wait)?;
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
        sender: &Sender<'_>,
        key: &str,
        entry: &Entry,
        posted: Day,
    ) -> Result<Ready, Held> {
        let gate = &index.gate;
        let (key, pin) = self.pin(index, key).ok_or(Held::Ended("gone"))?;
        let id = self
            .admitted_scope(index, pin, Some(sender))
            .map_err(|reason| match reason {
                "waiting" => Held::Wait,
                "no_folder" => Held::Ended(reason),
                _ => Held::Ended("not_allowed"),
            })?;
        let path = Path::new(&pin.path);
        if index.quarantined_scopes.contains_key(id)
            || index.initializing_windows.contains(id)
            || gate.masking_due(index, id)
        {
            return Err(Held::Wait);
        }
        let metadata = fs::metadata(path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Held::Ended("gone"),
            _ => Held::Wait,
        })?;
        let first = gate.first(&metadata).ok_or(Held::Ended("not_allowed"))?;
        let dir = &self.run.state_dir;
        let manifest = scope_path(dir, self.source, id);
        let mut scope = load_manifest(&manifest, self.source, id, false)
            .map_err(|_| Held::Wait)?
            .ok_or(Held::Wait)?;
        let shard = shard_id(key);
        if index.scope_generations.get(id) != Some(&scope.generation) {
            return Err(Held::Wait);
        }
        scope.load_shard(&manifest, shard).map_err(|_| Held::Wait)?;
        let cp = scope.files.get_mut(key).ok_or(Held::Wait)?;
        if cp.path != pin.path {
            return Err(Held::Ended("rewritten"));
        }
        if cp.parse.counts.last().and_then(|r| r.live_in(gate)) != entry.live
            || entry.live.is_none()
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
            return Err(Held::Wait);
        }
        let ack = read_json::<UploadAck>(&ack_path(dir, self.source, id))
            .map_err(|_| Held::Wait)?
            .unwrap_or_default();
        let mut hide = false;
        for record in &mut cp.parse.counts {
            if record.live_in(gate).is_some() {
                record.inherit_mask(&ack.windows);
                hide |= record.hidden();
            }
        }
        if entry.wait_until.is_some_and(|day| self.today < day)
            || gate.holds_posted(cp.parse.counts.last(), posted)
        {
            return Err(Held::Wait);
        }
        Ok(Ready {
            key: key.into(),
            scope: id.into(),
            prior: scope.shards.get(&shard).ok_or(Held::Wait)?.clone(),
            revision: scope.generation,
            path: path.into(),
            session: cp.parse.session().into(),
            identity: (cp.dev, cp.ino),
            prints: (cp.head, cp.tail),
            end: cp.offset,
            created: cp.created,
            first,
            hide,
        })
    }

    fn read_whole(
        &self,
        index: &mut Index,
        ready: Ready,
        (file, metadata): (fs::File, fs::Metadata),
        posted: Day,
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
        let info = &index.scope_info[&ready.scope];
        let mut cache = crate::composition_kinds::GitRootCache::v2();
        let mut lines = Default::default();
        let (base, mut agg, mut contribution) = (
            Aggregate::default(),
            Aggregate::default(),
            Contribution::default(),
        );
        let mut out = line_sink(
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
        // Keep the ordinary reader's treatment of bad lines during a repair.
        window_upload::finish(&mut state.counts, revision, false);
        if index.gate.holds_posted(state.counts.last(), posted) {
            return Err(Held::Wait);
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
        Ok(NewCount { ready, state })
    }
}

impl Journal {
    fn end_repair(&mut self, key: &str, reason: &str) {
        let mut entry = self.files.remove(key).expect("listed repair");
        let reason = if entry.tries >= MAX_REPAIRS {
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
            if let Some(scope) = index.files.get(key).and_then(|pin| pin.scope.clone()) {
                index.owe(&scope, BTreeSet::from([shard_id(key)]));
            }
        }
        self.save_index(index, stats)
    }

    pub(super) fn process(
        &self,
        journal: &mut Journal,
        index: &mut Index,
        target: &mut UploadTarget,
        report: &mut Report,
    ) -> Result<(), ()> {
        let before = journal.repaired;
        let result = self.repair(journal, index, target, report);
        #[cfg(test)]
        if CRASHED.take() {
            return Err(());
        }
        // A later file's failure must not delay delivery of published counts.
        if journal.repaired != before && Instant::now() < self.run.deadline {
            window_upload::send(
                self.run,
                self.source,
                index,
                target,
                &mut Handed::default(),
                &mut report.stats,
                Some(journal),
            );
            #[cfg(test)]
            stop("sent")?;
            self.save_index(index, &mut report.stats)?;
        }
        result
    }

    fn repair(
        &self,
        journal: &mut Journal,
        index: &mut Index,
        target: &mut UploadTarget,
        report: &mut Report,
    ) -> Result<(), ()> {
        let keys = journal
            .files
            .iter()
            .filter(|(_, e)| e.behind.is_some())
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let opened = Opened::from_gate(self.source, index.gate.clone());
        let sender = opened.sender().ok_or(())?;
        index.last_window_ms = index
            .last_window_ms
            .max(journal.highest >> GENERATION_RANDOM_BITS);
        let mut owed = false;
        let _meter = crate::start_token_meter::PassMeter::open();
        for key in &keys {
            let entry = &journal.files[key];
            let Some(posted) = entry.posted_day else {
                continue;
            };
            let cut = match self.cut {
                Some(day) => day,
                None => {
                    let Some(days) = entry
                        .posted_until
                        .and_then(|day| day.checked_sub(posted))
                        .filter(|&days| valid_days(days as u64))
                    else {
                        continue;
                    };
                    self.today - (days - 1)
                }
            };
            if entry.behind < Some(cut) {
                journal.files.remove(key);
                journal.save(&self.path, &mut report.stats)?;
                continue;
            }
            if entry.tries >= MAX_REPAIRS {
                journal.end_repair(key, "stuck");
                journal.save(&self.path, &mut report.stats)?;
                continue;
            }
            if self.run.deadline.saturating_duration_since(Instant::now()) <= LAST_START {
                break;
            }
            let first = first_kept_day(target, cut, self.today).ok_or(())?;
            let result = match self.check(index, &sender, key, entry, posted) {
                Ok(ready) => {
                    if !owed {
                        self.owe(&keys, index, &mut report.stats)?;
                        owed = true;
                        #[cfg(test)]
                        stop("index")?;
                    }
                    let guard = sender
                        .allowed(self.run, self.source, target)
                        .ok_or_else(|| report.stats.count("fenced", 1))?;
                    if self.run.deadline.saturating_duration_since(Instant::now()) <= LAST_START {
                        break;
                    }
                    let opened = match ready.open() {
                        Ok(opened) => opened,
                        Err(Held::Ended(reason)) => {
                            journal.end_repair(key, reason);
                            journal.save(&self.path, &mut report.stats)?;
                            continue;
                        }
                        Err(_) => continue,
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
                    report.reads += 1;
                    #[cfg(test)]
                    stop("active")?;
                    let result = self.read_whole(index, ready, opened, posted, first);
                    if matches!(result, Err(Held::Wait)) {
                        journal.files.get_mut(key).ok_or(())?.wait_until =
                            Some(self.today.saturating_add(2));
                    }
                    index.last_window_ms = index.last_window_ms.max(clock);
                    #[cfg(test)]
                    stop("read")?;
                    result
                }
                Err(Held::Wait) => continue,
                Err(other) => Err(other),
            };
            match result {
                Ok(new) => {
                    sender.swap(self.run, self.source, target, new, &mut report.stats)?;
                    journal.close(key);
                }
                Err(Held::Ended(reason)) => journal.end_repair(key, reason),
                Err(Held::Wait | Held::Again) => {
                    if journal.files[key].tries >= MAX_REPAIRS {
                        journal.end_repair(key, "stuck");
                    }
                }
            }
            journal.active = None;
            journal.save(&self.path, &mut report.stats)?;
            #[cfg(test)]
            stop("closed")?;
        }
        Ok(())
    }
}
