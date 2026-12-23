//! Per-source recount journal, independent of the pin index so it survives a rollback.

use super::super::checkpoint::{read_json, write_json, Index, Pin};
use super::super::file::Source;
use super::super::upload::UploadTarget;
use super::super::window_upload::recount::{kept_days, swapped, valid_days};
use super::super::window_upload::{absent, Gate, GENERATION_RANDOM_BITS};
use super::super::STATE_SCHEMA;
use super::{day_of, index_path, Run, SourceStats};
use crate::context_counter::{Day, TYPE_RULES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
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
        Ok(j) => Saved::Known(Box::new(j)),
        // A different shape can still be a valid journal from a later build.
        Err(_) if serde_json::from_slice::<&serde_json::value::RawValue>(&bytes).is_ok() => {
            Saved::Newer(0)
        }
        Err(_) => Saved::Damaged,
    })
}

impl Journal {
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
    today: Day,
    cut: Day,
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

    fn close_swapped(&mut self, pass: &Selection) -> Result<(), ()> {
        let mut closed = Vec::new();
        for (key, entry) in &self.files {
            if let Some(generation) = entry.r#gen
                && let Some(scope) = pass
                    .index
                    .files
                    .get(key)
                    .and_then(|pin| pin.scope.as_deref())
                && swapped(pass.dir, pass.source, scope, key, generation)?
            {
                closed.push(key.clone());
            }
        }
        for key in closed {
            let entry = self.files.remove(&key).expect("listed file");
            self.done += 1;
            self.repaired += u64::from(entry.behind.is_some());
            if let Some(reason) = entry.ended
                && let Some(count) = self.left.get_mut(&reason)
            {
                *count -= 1;
                if *count == 0 {
                    self.left.remove(&reason);
                }
            }
        }
        Ok(())
    }

    fn choose(
        &mut self,
        pass: &Selection,
        binding: Binding,
        report: &mut Report,
    ) -> Result<bool, ()> {
        let previous = self.files.len();
        self.close_swapped(pass)?;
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
        let selected = self.selected.ok_or(())?;
        let expired = pass.today.saturating_sub(selected) >= MAX_WAIT_DAYS;
        self.files
            .retain(|_, e| e.behind.is_none_or(|day| day >= pass.cut));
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
            return Ok(changed);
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
                consider(key, Some(pin));
            }
        } else {
            for key in &unread {
                consider(key, pass.index.files.get(key));
            }
        }
        Ok(changed)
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
    let Some(range) = kept_days(&index.gate) else {
        // A recount already under way keeps its last totals visible with the switch off.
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
        return Some(j.line(run.now, source, day, report));
    };
    let (days, cut) = *cut.get_or_insert(range);
    if days != range.0 {
        return None;
    }
    let today = cut + (days as Day - 1);
    let first = first_kept_day(target, cut, today);
    report.start_unclear = first.is_none();
    let mut blank = Journal {
        schema: SCHEMA,
        rule: TYPE_RULES,
        ..Default::default()
    };
    let mut journal = match load(&path) {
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
        let pass = Selection {
            dir: &run.state_dir,
            roster: run.roster.as_ref(),
            source,
            roots,
            index: &index,
            today,
            cut,
        };
        let meter = crate::start_token_meter::PassMeter::open();
        match journal.choose(&pass, binding, &mut report) {
            Ok(true) => {
                let _ = journal.save_selection(&path, &mut report.stats);
            }
            Ok(false) => {}
            Err(()) => report.stats.count("checkpoint_error", 1),
        }
        drop(meter);
    }
    Some(journal.line(run.now, source, today, report))
}
