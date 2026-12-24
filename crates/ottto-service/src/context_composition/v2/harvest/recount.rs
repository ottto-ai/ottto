//! Per-source recount journal, independent of the pin index so it survives a rollback.

mod choose;
mod post;
mod turn;

pub(in crate::context_composition::v2) use turn::NewCount;

use super::super::checkpoint::{read_json, write_json, Index, Stamp};
use super::super::file::Source;
use super::super::upload::UploadTarget;
use super::super::window_upload::recount::{valid_days, Binding};
use super::super::window_upload::{self, absent, Gate, GENERATION_RANDOM_BITS};
use super::super::STATE_SCHEMA;
use super::{day_of, index_path, Run, SourceStats};
use crate::context_counter::{Day, TYPE_RULES};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::{fs, io};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const SCHEMA: u32 = 1;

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
    let journal = Journal {
        schema: SCHEMA,
        rule: TYPE_RULES,
        highest,
        lost: u8::from(lost),
        ..Default::default()
    };
    write_json(&path, &journal).map(|bytes| (bytes, None))
}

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
    reads: usize,
    posts: usize,
    start_unclear: bool,
    caught_up: BTreeSet<String>,
    stage: Option<crate::local_resource_diagnostics::StageWindow>,
}

impl Report {
    /// The read stage of the ordinary pass has closed. From the first file a
    /// step reads, its time and peak memory go into a stage row of their own,
    /// in the same shape; a step that reads no file writes none.
    fn read_begins(&mut self, source: Source) {
        self.reads += 1;
        self.stage.get_or_insert_with(|| {
            crate::local_resource_diagnostics::StageWindow::begin_jsonl(
                super::stage_source(source),
                "context_composition_recount",
            )
        });
    }
}

struct Pass<'a, 'r> {
    pins: BTreeMap<String, String>,
    run: &'a Run<'r>,
    sender: window_upload::Sender<'a>,
    source: Source,
    roots: &'a [PathBuf],
    today: Day,
    cut: Option<Day>,
    history: Option<Stamp>,
    path: PathBuf,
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
        let binding = gate.binding(machine)?;
        if self.bound.as_ref() != Some(&binding) {
            return Some(());
        }
        let destination = binding.destination.as_str();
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
        self.save(&journal_path(&run.state_dir, source), stats).ok()
    }

    fn needs_repair(&self) -> bool {
        self.files.values().any(|e| e.behind.is_some())
    }

    fn has_history(&self) -> bool {
        self.lost != 0
            || !self.files.is_empty()
            || !self.unread.is_empty()
            || self.done != 0
            || !self.left.is_empty()
    }

    fn todo(&self) -> usize {
        self.unread.len() + self.files.values().filter(|e| e.ended.is_none()).count()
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

    fn save(&self, path: &Path, stats: &mut SourceStats) -> Result<(), ()> {
        stats.state_bytes += write_json(path, self).map_err(|_| stats.count("journal_error", 1))?;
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
            self.lost, report.not_chosen, self.left, report.reads, u8::from(report.start_unclear), report.stats.windows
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
    let mut report = Report::default();
    let mut blank = Journal {
        rule: TYPE_RULES,
        ..Default::default()
    };
    let today = server_day.unwrap_or(Day::MIN);
    match load(&journal_path(dir, source)) {
        Ok(Saved::Missing) => {
            return if enabled {
                Action::Work
            } else {
                Action::Nothing
            }
        }
        Ok(Saved::Known(j)) => {
            if j.needs_repair() || (enabled && (j.rule < TYPE_RULES || j.todo() != 0)) {
                return Action::Work;
            }
            return if j.has_history() {
                Action::Line(j.line(now, source, today, report))
            } else {
                Action::Nothing
            };
        }
        Ok(Saved::Damaged) => blank.lost = 1,
        Ok(Saved::Newer(_)) => report.stats.count("journal_newer", 1),
        Err(_) => report.stats.count("journal_error", 1),
    }
    Action::Line(blank.line(now, source, today, report))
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
    let (today, cut) = index.gate.recount_range(cut)?;
    report.start_unclear = first_kept_day(target, cut.unwrap_or(today), today).is_none();
    let waits = cut.is_none() && index.gate.recount_waits_for_labels();
    if waits {
        report.stats.count("labels_off", 1);
    }
    let mut journal = match load(&path).ok()? {
        Saved::Known(j) => j,
        Saved::Missing if cut.is_some() || waits => Box::new(Journal {
            schema: SCHEMA,
            rule: if report.start_unclear { TYPE_RULES } else { 0 },
            ..Default::default()
        }),
        _ => return None,
    };
    if cut.is_none() && !journal.needs_repair() {
        return (waits || journal.has_history())
            .then(|| journal.line(run.now, source, today, report));
    }
    if !report.start_unclear {
        let binding = index.gate.binding(target.machine_id)?;
        let opened = window_upload::Opened::from_gate(source, index.gate.clone());
        // A partial list must never turn a temporary refusal into a final skip.
        let Some(sender) = opened.recount_sender().filter(|_| {
            run.roster
                .as_ref()
                .is_none_or(|r| !r.incomplete() && r.current())
        }) else {
            report.stats.count("fenced", 1);
            return Some(journal.line(run.now, source, today, report));
        };
        // Only the upload hash belongs on disk. Resolve it against the existing
        // pins for this pass without walking transcript folders again.
        let pass = Pass {
            pins: index
                .files
                .keys()
                .map(|key| (window_upload::file_key(key), key.clone()))
                .collect(),
            run,
            sender,
            source,
            roots,
            today,
            cut,
            history,
            path,
        };
        journal.choose(&pass, &index, binding, &mut report);
        if journal.save(&pass.path, &mut report.stats).is_ok() {
            if let Err(reason) = pass.process(&mut journal, &mut index, target, &mut report) {
                report.stats.count(reason, 1);
            }
            run.clock.finish_source(&mut report.stats);
        }
    }
    Some(journal.line(run.now, source, today, report))
}
