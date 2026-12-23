//! Per-source recount journal, independent of the pin index so it survives a rollback.

use super::super::aggregate::{Aggregate, Sink, Window};
use super::super::checkpoint::{
    file_identity, fingerprints, read_json, stamp, write_json, Fingerprint, Index, ParseState, Pin,
    Stamp, COLD_AFTER_SECS,
};
use super::super::file::Source;
use super::super::file::{new_parse_state_through, read_lines, Names};
use super::super::scope::{load_manifest, scope_path, shard_id, Handed, ShardRef};
use super::super::upload::UploadTarget;
use super::super::upload::{ack_path, UploadAck};
use super::super::window_upload::recount::{kept_days, swapped, valid_days};
#[cfg(test)]
use super::super::window_upload::tests::recount::{stop, CRASHED};
use super::super::window_upload::{self, next_generation, FirstRead, Opened, Sender};
use super::super::window_upload::{absent, Gate, GENERATION_RANDOM_BITS};
use super::super::STATE_SCHEMA;
use super::commit::{begin_read, line_sink, ReadStart};
use super::Mode;
use super::{day_of, index_path, Run, SourceStats};
use crate::context_counter::{Day, TYPE_RULES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fs, io};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const SCHEMA: u32 = 1;

#[derive(PartialEq, Serialize, Deserialize)]
struct Binding {
    era: u64,
    epoch: u64,
    destination: String,
    machine_id: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Entry {
    tries: u8,
    wait_until: Option<Day>,
    // The time bits alone, reserved before the read draws the random bits.
    r#gen: Option<u64>,
    // Generation of the live record at the last recount post.
    live: Option<u64>,
    posted_day: Option<Day>,
    posted_until: Option<Day>,
    behind: Option<Day>,
    ended: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
pub(in crate::context_composition::v2) struct Journal {
    schema: u32,
    rule: u8,
    bound: Option<Binding>,
    selected: Option<Day>,
    highest: u64,
    files: BTreeMap<String, Entry>,
    unread: BTreeSet<String>,
    active: Option<String>,
    left: BTreeMap<String, u64>,
    done: u64,
    repaired: u64,
    lost: u8,
}

enum Saved {
    Missing,
    Newer(u64),
    Damaged,
    Known(Box<Journal>),
}

fn load(path: &Path) -> io::Result<Saved> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound && absent(path) => return Ok(Saved::Missing),
        Err(e) => return Err(e),
    };
    #[cfg(test)]
    super::super::checkpoint::record_read(bytes.len() as u64);
    Ok(match serde_json::from_slice::<Journal>(&bytes) {
        Ok(j) if j.schema != SCHEMA => Saved::Newer(0),
        Ok(j) if j.rule > TYPE_RULES => Saved::Newer(j.highest),
        Ok(mut j) => {
            j.hash_legacy_keys();
            Saved::Known(Box::new(j))
        }
        // A different shape can still be a valid journal from a later build.
        Err(_) if serde_json::from_slice::<&serde_json::value::RawValue>(&bytes).is_ok() => {
            Saved::Newer(0)
        }
        Err(_) => Saved::Damaged,
    })
}

impl Journal {
    // Earlier local journals used pin names directly. Normalize them before
    // any writer, including the normal sender, can save another observation.
    fn hash_legacy_keys(&mut self) {
        fn legacy(key: &str) -> bool {
            key.len() != 32 || !key.bytes().all(|b| b.is_ascii_hexdigit())
        }
        fn id(key: String) -> String {
            if legacy(&key) {
                window_upload::file_key(&key)
            } else {
                key
            }
        }
        if self.files.keys().any(|k| legacy(k)) {
            self.files = std::mem::take(&mut self.files)
                .into_iter()
                .map(|(k, e)| (id(k), e))
                .collect();
        }
        if self.unread.iter().any(|k| legacy(k)) {
            self.unread = std::mem::take(&mut self.unread)
                .into_iter()
                .map(id)
                .collect();
        }
        self.active = self.active.take().map(id);
    }

    fn save(&self, path: &Path) -> io::Result<u64> {
        write_json(path, self)
    }
}

fn journal_path(dir: &Path, source: Source) -> PathBuf {
    dir.join(format!("recount-{}.json", source.label()))
}

pub(super) fn begin(
    dir: &Path,
    source: Source,
    first_run: bool,
    index: &mut Index,
) -> io::Result<(u64, Option<Box<Journal>>)> {
    let path = journal_path(dir, source);
    let saved = load(&path)?;
    let highest = match &saved {
        Saved::Known(j) => j.highest,
        Saved::Newer(highest) => *highest,
        Saved::Missing | Saved::Damaged => 0,
    };
    index.last_window_ms = index.last_window_ms.max(highest >> GENERATION_RANDOM_BITS);
    let lost = matches!(saved, Saved::Damaged);
    if matches!(saved, Saved::Newer(_)) || (!first_run && !lost) {
        let watch = match saved {
            Saved::Known(j) if j.files.values().any(|e| e.posted_until.is_some()) => Some(j),
            _ => None,
        };
        return Ok((0, watch));
    }
    Journal {
        schema: SCHEMA,
        rule: TYPE_RULES,
        highest,
        lost: u8::from(lost),
        ..Default::default()
    }
    .save(&path)
    .map(|bytes| (bytes, None))
}

const SELECTION_DAYS: Day = 14;
const MAX_WAIT_DAYS: Day = 14;

// The daily totals use Julian days. Session days count from the Unix epoch.
pub(in crate::context_composition::v2) fn first_kept_day(
    target: &UploadTarget,
    cut: Day,
    today: Day,
) -> Option<Day> {
    let epoch = day_of(OffsetDateTime::UNIX_EPOCH.date());
    let first = target.start.map_or(cut, |start| cut.max(start - epoch));
    (first <= today).then_some(first)
}

#[derive(Default)]
struct Report {
    stats: SourceStats,
    not_chosen: BTreeMap<&'static str, usize>,
    tries: usize,
    reads: usize,
    posts: usize,
    start_unclear: bool,
}

struct Selection<'a> {
    dir: &'a Path,
    roster: Option<&'a crate::snapshot_roots::confirmed::Scope>,
    source: Source,
    roots: &'a [PathBuf],
    index: &'a Index,
    pins: &'a BTreeMap<String, String>,
    today: Day,
    cut: Option<Day>,
}

impl Selection<'_> {
    fn skip(&self, pin: &Pin, selected: Day) -> io::Result<Option<&'static str>> {
        if pin.done {
            return Ok(Some("archived"));
        }
        if pin.quarantined {
            return Ok(Some("quarantined"));
        }
        if pin.waiting {
            return Ok(Some("waiting"));
        }
        if pin.restart_at_end {
            return Ok(Some("restart_at_end"));
        }
        if pin
            .scope
            .as_ref()
            .is_none_or(|id| !self.index.scope_info.contains_key(id))
            || self
                .roster
                .is_some_and(|r| !r.admits_pin(self.roots, Path::new(&pin.path)))
        {
            return Ok(Some("no_folder"));
        }
        let modified = fs::metadata(&pin.path)?.modified()?;
        let since = i64::from(selected) - i64::from(SELECTION_DAYS - 1);
        let recent = modified
            .duration_since(std::time::UNIX_EPOCH)
            .is_ok_and(|time| time.as_secs() as i64 >= since * 86_400);
        Ok((!recent).then_some("too_old"))
    }
}

impl Entry {
    fn watched(&self, today: Day) -> bool {
        self.ended.as_deref() != Some("stuck")
            && self.posted_until.is_some_and(|until| today < until)
    }
}

impl Journal {
    // Reuse the journal read for the generation clock. Persist the signal before
    // the stale receipt can retire the last evidence of a missed upload.
    pub(in crate::context_composition::v2) fn signal(
        &mut self,
        run: &Run,
        source: Source,
        gate: &Gate,
        machine: &str,
        key: &str,
        stats: &mut SourceStats,
    ) -> Option<()> {
        let (era, epoch, destination) = gate.recount_identity()?;
        if !self.bound.as_ref().is_some_and(|b| {
            b.era == era
                && b.epoch == epoch
                && b.destination == destination
                && b.machine_id == machine
        }) {
            return Some(());
        }
        let (prefix, day) = key.rsplit_once('/')?;
        let (dest, generation) = prefix.rsplit_once('/')?;
        let generation = generation.parse::<u64>().ok()?;
        let day = day.parse::<Day>().ok()?;
        let today = gate.day(destination);
        let Some(entry) = self
            .files
            .values_mut()
            .find(|e| dest == destination && e.live == Some(generation) && e.watched(today))
        else {
            return Some(());
        };
        if entry.behind >= Some(day) {
            return Some(());
        }
        if entry.behind.is_none() {
            entry.tries = 0;
            entry.wait_until = None;
        }
        entry.behind = Some(day);
        self.save_selection(&journal_path(&run.state_dir, source), stats)
            .ok()
    }

    fn has_history(&self) -> bool {
        self.lost != 0
            || !self.files.is_empty()
            || !self.unread.is_empty()
            || self.done != 0
            || !self.left.is_empty()
    }

    fn clean_install(&self) -> bool {
        self.rule == TYPE_RULES
            && self.selected.is_none()
            && self.active.is_none()
            && !self.has_history()
    }

    fn todo(&self) -> usize {
        self.unread.len() + self.files.values().filter(|e| e.ended.is_none()).count()
    }

    fn close_swapped(&mut self, pass: &Selection) {
        let mut closed = Vec::new();
        for (id, entry) in &self.files {
            if let Some(generation) = entry.r#gen
                && let Some(key) = pass.pins.get(id)
                && let Some(scope) = pass
                    .index
                    .files
                    .get(key)
                    .and_then(|pin| pin.scope.as_deref())
                && swapped(pass.dir, pass.source, scope, key, generation).unwrap_or(false)
            {
                closed.push(id.clone());
            }
        }
        for key in closed {
            self.close(&key);
        }
    }

    fn close(&mut self, key: &str) {
        let entry = self.files.remove(key).expect("listed file");
        self.done += 1;
        self.repaired += u64::from(entry.behind.is_some());
        self.unmark(entry.ended);
    }

    fn unmark(&mut self, reason: Option<String>) {
        if let Some(reason) = reason
            && let Some(count) = self.left.get_mut(&reason)
        {
            *count -= 1;
            if *count == 0 {
                self.left.remove(&reason);
            }
        }
    }

    fn choose(&mut self, pass: &Selection, binding: Binding, report: &mut Report) -> bool {
        let previous = self.files.len();
        self.close_swapped(pass);
        let mut changed = self.active.take().is_some() || self.bound.is_none();
        if let Some(old) = &self.bound
            && *old != binding
        {
            let reason = if old.machine_id != binding.machine_id {
                "machine_changed"
            } else {
                "login_changed"
            };
            let remaining = self.todo();
            if remaining > 0 {
                *self.left.entry(reason.into()).or_default() += remaining as u64;
            }
            self.files.clear();
            self.unread.clear();
            changed = true;
        }
        self.bound = Some(binding);
        if pass.cut.is_none() {
            return changed || self.files.len() != previous;
        }
        let choosing = self.rule < TYPE_RULES;
        if choosing {
            self.rule = TYPE_RULES;
            self.lost = 0;
            self.selected = Some(pass.today);
            self.done = 0;
            self.repaired = 0;
            self.left.clear();
            self.unread.clear();
            // Keep an earlier post visible to stale answers even if its file is now too old.
            self.files.retain(|_, entry| {
                entry.tries = 0;
                entry.wait_until = None;
                let carry = entry.behind.is_some() || entry.watched(pass.today);
                if carry {
                    entry.ended = Some("not_chosen".into());
                }
                carry
            });
        }
        let Some(selected) = self.selected else {
            return changed;
        };
        let expired = pass.today.saturating_sub(selected) >= MAX_WAIT_DAYS;
        for entry in self.files.values_mut() {
            if expired && entry.ended.is_none() && entry.behind.is_none() {
                entry.ended = Some("waited".into());
                *self.left.entry("waited".into()).or_default() += 1;
                changed = true;
            }
        }
        self.files
            .retain(|_, e| e.ended.is_none() || e.behind.is_some() || e.watched(pass.today));
        let unread = std::mem::take(&mut self.unread);
        changed |= choosing || self.files.len() != previous || !unread.is_empty();
        if expired {
            if !unread.is_empty() {
                *self.left.entry("waited".into()).or_default() += unread.len() as u64;
            }
            return changed;
        }
        let mut consider = |key: &str, pin: Option<&Pin>| {
            let reason = match pin.map(|pin| pass.skip(pin, selected)) {
                Some(Ok(None)) => {
                    self.files.entry(key.to_owned()).or_default().ended = None;
                    return;
                }
                Some(Ok(Some(reason))) => reason,
                Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => {
                    self.unread.insert(key.to_owned());
                    return;
                }
                _ => "gone",
            };
            *report.not_chosen.entry(reason).or_default() += 1;
        };
        if choosing {
            for (key, pin) in &pass.index.files {
                consider(&window_upload::file_key(key), Some(pin));
            }
        } else {
            for key in &unread {
                consider(
                    key,
                    pass.pins.get(key).and_then(|k| pass.index.files.get(k)),
                );
            }
        }
        changed
    }

    fn save_selection(&self, path: &Path, stats: &mut SourceStats) -> Result<(), ()> {
        stats.state_bytes += self
            .save(path)
            .map_err(|_| stats.count("journal_error", 1))?;
        Ok(())
    }

    fn line(&self, now: OffsetDateTime, source: Source, today: Day, report: Report) -> String {
        let at = now.format(&Rfc3339).unwrap_or_default();
        let watched = self
            .files
            .values()
            .filter(|e| e.ended.is_some() && e.watched(today))
            .count();
        let behind = self.files.values().filter(|e| e.behind.is_some()).count();
        format!(
            "context_composition_v2_recount at={at} source={} rule={} todo={} done={} repaired={} watched={watched} behind={behind} reads={} posts={} journal_lost={} not_chosen={:?} left={:?} tries={} start_unclear={} counts={:?}",
            source.label(), self.rule, self.todo(), self.done, self.repaired, report.reads, report.posts,
            self.lost, report.not_chosen, self.left, report.tries, u8::from(report.start_unclear), report.stats.windows
        )
    }
}

#[derive(Debug, PartialEq)]
pub(in crate::context_composition::v2) enum Action {
    Work,
    Line(String),
    Nothing,
}

// The first hint can save a second setup. Only the second hint can authorize work.
pub(in crate::context_composition::v2) fn local(
    dir: &Path,
    source: Source,
    now: OffsetDateTime,
    days: u64,
    server_day: Option<Day>,
) -> Action {
    let enabled = valid_days(days);
    let journal = match load(&journal_path(dir, source)) {
        Ok(Saved::Known(journal)) => journal,
        _ if enabled => return Action::Work,
        Ok(Saved::Damaged) => Box::new(Journal {
            rule: TYPE_RULES,
            lost: 1,
            ..Default::default()
        }),
        _ => return Action::Nothing,
    };
    // Without a server day the local clock cannot prove a watch has ended.
    let today = server_day.unwrap_or(Day::MIN);
    let open = journal.active.is_some()
        || !journal.unread.is_empty()
        || journal
            .files
            .values()
            .any(|e| e.ended.is_none() || e.behind.is_some() || e.watched(today));
    let selected = journal.rule == TYPE_RULES && journal.selected.is_some() && journal.lost == 0;
    if open || (enabled && !selected && !journal.clean_install()) {
        return Action::Work;
    }
    if journal.has_history() {
        Action::Line(journal.line(now, source, today, Report::default()))
    } else {
        Action::Nothing
    }
}

pub(in crate::context_composition::v2) fn step(
    run: &mut Run,
    source: Source,
    roots: &[PathBuf],
    target: &mut UploadTarget,
    cut: &mut Option<(u64, Day)>,
    history: Option<Stamp>,
) -> Option<String> {
    let mut report = Report::default();
    let mut index = read_json::<Index>(&index_path(&run.state_dir, source))
        .ok()
        .flatten()
        .filter(|index| index.schema == STATE_SCHEMA);
    let gate = index
        .as_mut()
        .and_then(|index| Gate::begin_pass(run, source, Some(target), index, &mut report.stats));
    run.clock.finish_source(&mut report.stats);
    let mut index = index?;
    index.gate = gate?;
    let path = journal_path(&run.state_dir, source);
    let (today, cut, off) = if let Some(range) = kept_days(&index.gate) {
        let (days, cut) = *cut.get_or_insert(range);
        if days != range.0 {
            return None;
        }
        (cut + (days as Day - 1), Some(cut), None)
    } else {
        let Saved::Known(j) = load(&path).ok()? else {
            return None;
        };
        if !j.has_history() {
            return None;
        }
        let day = j
            .bound
            .as_ref()
            .map_or(0, |b| index.gate.day(&b.destination));
        let Some(today) = index
            .gate
            .repair_day()
            .filter(|_| j.files.values().any(|e| e.behind.is_some()))
        else {
            return Some(j.line(run.now, source, day, report));
        };
        (today, None, Some(j))
    };
    let first = first_kept_day(target, cut.unwrap_or(today), today);
    report.start_unclear = first.is_none();
    let mut blank = Journal {
        schema: SCHEMA,
        rule: TYPE_RULES,
        ..Default::default()
    };
    let mut journal = match off.map_or_else(|| load(&path), |j| Ok(Saved::Known(j))) {
        Ok(Saved::Known(j)) if j.clean_install() => return None,
        Ok(Saved::Known(j)) => j,
        Ok(Saved::Missing) if first.is_none() => {
            return Some(blank.line(run.now, source, today, report))
        }
        Ok(Saved::Missing) => {
            blank.rule = 0;
            Box::new(blank)
        }
        Ok(Saved::Damaged) => {
            blank.lost = 1;
            if first.is_some() {
                let _ = blank.save_selection(&path, &mut report.stats);
            }
            Box::new(blank)
        }
        Ok(Saved::Newer(_)) => {
            report.stats.count("journal_newer", 1);
            return Some(blank.line(run.now, source, today, report));
        }
        Err(_) => {
            report.stats.count("journal_error", 1);
            return Some(blank.line(run.now, source, today, report));
        }
    };
    if first.is_some() && (journal.lost == 0 || journal.rule < TYPE_RULES) {
        let (era, epoch, destination) = index.gate.recount_identity()?;
        let binding = Binding {
            era,
            epoch,
            destination: destination.into(),
            machine_id: target.machine_id.into(),
        };
        // Only the upload hash belongs on disk. Resolve it against the existing
        // pins for this pass without walking transcript folders again.
        let mut pins = BTreeMap::new();
        if !journal.files.is_empty() || !journal.unread.is_empty() {
            for key in index.files.keys() {
                let id = window_upload::file_key(key);
                if journal.files.contains_key(&id) || journal.unread.contains(&id) {
                    pins.insert(id, key.clone());
                }
            }
        }
        let pass = Selection {
            pins: &pins,
            dir: &run.state_dir,
            roster: run.roster.as_ref(),
            source,
            roots,
            index: &index,
            today,
            cut,
        };
        let selected = !journal.choose(&pass, binding, &mut report)
            || journal.save_selection(&path, &mut report.stats).is_ok();
        if selected && journal.files.values().any(|e| e.behind.is_some()) {
            let repairs = Repairs {
                pins,
                run,
                source,
                roots,
                today,
                cut,
                history,
                path,
            };
            if repairs
                .process(&mut journal, &mut index, target, &mut report)
                .is_err()
            {
                report.stats.count("repair_stopped", 1);
            }
            run.clock.finish_source(&mut report.stats);
        }
    }
    Some(journal.line(run.now, source, today, report))
}

const MAX_REPAIRS: u8 = 3;
const LAST_START: Duration = Duration::from_secs(5 * 60);

struct Repairs<'a, 'r> {
    pins: BTreeMap<String, String>,
    run: &'a Run<'r>,
    source: Source,
    roots: &'a [PathBuf],
    today: Day,
    cut: Option<Day>,
    history: Option<Stamp>,
    path: PathBuf,
}

struct Ready {
    scope: String,
    prior: ShardRef,
    revision: u64,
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
    pub(in crate::context_composition::v2) scope: String,
    pub(in crate::context_composition::v2) key: String,
    pub(in crate::context_composition::v2) prior: ShardRef,
    pub(in crate::context_composition::v2) revision: u64,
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

impl Repairs<'_, '_> {
    fn check(
        &self,
        index: &Index,
        sender: &Sender<'_>,
        key: &str,
        entry: &Entry,
        posted: Day,
    ) -> Result<Ready, Held> {
        let gate = &index.gate;
        let pin = index.files.get(key).ok_or(Held::Ended("gone"))?;
        let path = Path::new(&pin.path);
        let id = pin.scope.as_deref().ok_or(Held::Ended("no_folder"))?;
        if !index.scope_info.contains_key(id)
            || !sender.resolves(path)
            || self
                .run
                .roster
                .as_ref()
                .is_some_and(|r| !r.admits_pin(self.roots, path))
        {
            return Err(Held::Ended("no_folder"));
        }
        if pin.done || pin.quarantined || pin.restart_at_end {
            return Err(Held::Ended("not_allowed"));
        }
        if pin.waiting
            || index.quarantined_scopes.contains_key(id)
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
        key: &str,
        ready: Ready,
        (file, metadata): (fs::File, fs::Metadata),
        posted: Day,
        first: Day,
    ) -> Result<NewCount, Held> {
        let (mut state, mut bytes) = new_parse_state_through(
            self.source,
            &ready.path,
            self.run.deadline,
            || file.try_clone(),
            ready.end,
        )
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
            super::super::aggregate::Contribution::default(),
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
        Ok(NewCount {
            key: key.into(),
            scope: ready.scope,
            prior: ready.prior,
            revision,
            state,
        })
    }
}

impl Journal {
    fn end_repair(&mut self, key: &str, reason: &str, today: Day) {
        let mut entry = self.files.remove(key).expect("listed repair");
        let reason = if entry.tries >= MAX_REPAIRS {
            "stuck"
        } else {
            reason
        };
        self.unmark(entry.ended.replace(reason.into()));
        *self.left.entry(reason.into()).or_default() += 1;
        // A temporary refusal must not retire an already acknowledged stale day.
        if reason == "stuck" {
            entry.behind = None;
        }
        if entry.behind.is_some() || entry.watched(today) {
            self.files.insert(key.into(), entry);
        }
    }
}

impl Repairs<'_, '_> {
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

    fn process(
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
                journal.save_selection(&self.path, &mut report.stats)?;
                continue;
            }
            if entry.tries >= MAX_REPAIRS {
                journal.end_repair(key, "stuck", self.today);
                journal.save_selection(&self.path, &mut report.stats)?;
                continue;
            }
            if self.run.deadline.saturating_duration_since(Instant::now()) <= LAST_START {
                break;
            }
            let first = first_kept_day(target, cut, self.today).ok_or(())?;
            let Some(pin) = self.pins.get(key) else {
                journal.end_repair(key, "gone", self.today);
                journal.save_selection(&self.path, &mut report.stats)?;
                continue;
            };
            let result = match self.check(index, &sender, pin, entry, posted) {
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
                            journal.end_repair(key, reason, self.today);
                            journal.save_selection(&self.path, &mut report.stats)?;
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
                    journal.save_selection(&self.path, &mut report.stats)?;
                    drop(guard);
                    report.tries += 1;
                    #[cfg(test)]
                    stop("active")?;
                    report.reads += 1;
                    let result = self.read_whole(index, pin, ready, opened, posted, first);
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
                Err(Held::Ended(reason)) => journal.end_repair(key, reason, self.today),
                Err(Held::Wait | Held::Again) => {
                    if journal.files[key].tries >= MAX_REPAIRS {
                        journal.end_repair(key, "stuck", self.today);
                    }
                }
            }
            journal.active = None;
            journal.save_selection(&self.path, &mut report.stats)?;
            #[cfg(test)]
            stop("closed")?;
        }
        Ok(())
    }
}
