//! A helper that outlives its wrapper loses its parent chain. On macOS the
//! process can still belong to both of the launch agent's coalitions.
//! Treat launchctl's diagnostic text as optional and reject unknown shapes.

use super::live_owner::{LiveScan, OwnerQuery, ProcessHost, ProcessRecord};
use crate::snapshots::SnapshotSource;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) struct Coalitions {
    resource: u64,
    jetsam: u64,
}

crate::heap_layout_bound::fields!(Coalitions; resource, jetsam);

fn unique<'a>(body: &'a str, prefix: &str) -> Option<&'a str> {
    let mut matches = body.lines().filter_map(|line| line.strip_prefix(prefix));
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn coalition<'a>(body: &'a str, kind: &str) -> Option<(&'a str, u64)> {
    let marker = format!("\n\t{kind} coalition = {{\n");
    let (_, block) = body.split_once(&marker)?;
    if block.contains(&marker) {
        return None;
    }
    let (fields, _) = block.split_once("\n\t}\n")?;
    if unique(fields, "\t\ttype = ")? != kind || unique(fields, "\t\tstate = ")? != "active" {
        return None;
    }
    let id = unique(fields, "\t\tID = ")?.parse().ok()?;
    (id != 0).then_some((unique(fields, "\t\tname = ")?, id))
}

fn identity<'a>(body: &'a str, target: &str) -> Option<(&'a str, Coalitions)> {
    if body.lines().next()? != format!("{target} = {{") || !body.trim_end().ends_with("\n}") {
        return None;
    }
    let (label, resource) = coalition(body, "resource")?;
    let (other, jetsam) = coalition(body, "jetsam")?;
    (resource != jetsam
        && label == other
        && !label.starts_with("application.")
        && !label.is_empty()
        && !label.contains('/'))
    .then_some((label, Coalitions { resource, jetsam }))
}

/// Restrict this extra proof to a stopped timer in the user's GUI domain.
/// A job match identifies the job, not which trigger started its wrapper.
pub(super) fn exited_timer(body: &str, target: &str, label: &str) -> Option<Coalitions> {
    let timed = unique(body, "\trun interval = ")
        .and_then(|v| v.strip_suffix(" seconds"))
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|v| v > 0)
        || body
            .lines()
            .any(|line| line == "\t\t\"com.apple.launchd.calendarinterval\" = {");
    if !timed || unique(body, "\tstate = ")? != "not running" {
        return None;
    }
    let (name, ids) = identity(body, target)?;
    (name == label).then_some(ids)
}

pub(super) type Rollouts = BTreeMap<PathBuf, BTreeSet<u32>>;

pub(super) fn writer(
    host: &impl ProcessHost,
    path: &Path,
    rollouts: &Rollouts,
) -> Option<(u32, ProcessRecord)> {
    let path = std::fs::canonicalize(path).ok()?;
    let pids = rollouts.get(&path)?;
    let pid = *pids.first()?;
    if pids.len() != 1 {
        return None;
    }
    let record = host.process(pid)?;
    if record.uid != host.user_id() {
        return None;
    }
    writes(host, pid, &path).then_some((pid, record))
}

fn writes(host: &impl ProcessHost, pid: u32, path: &Path) -> bool {
    let files = host.open_files(pid);
    files.complete && files.paths.iter().any(|candidate| candidate == path)
}

fn report(
    host: &impl ProcessHost,
    target: &str,
    counts: &mut super::SchedulerScanCounts,
) -> Option<String> {
    let started = Instant::now();
    let result = host.launchctl_print(target);
    counts.print += 1;
    counts.print_micros += started.elapsed().as_micros();
    result
}

pub(super) fn owner_label(
    host: &impl ProcessHost,
    query: &OwnerQuery<'_>,
    source_started_at: Option<&str>,
    (pid, record): (u32, ProcessRecord),
    candidates: &BTreeMap<String, Coalitions>,
    counts: &mut super::SchedulerScanCounts,
) -> Option<String> {
    let first = OffsetDateTime::parse(source_started_at?, &Rfc3339).ok()?;
    // The oldest event in a partial transcript can be a continuation.
    // Require the file itself to have been created during this process too.
    let created = std::fs::metadata(query.transcript_path)
        .ok()?
        .created()
        .ok()?;
    let start_ns = i128::from(record.started_unix_seconds) * 1_000_000_000
        + i128::from(record.started_us) * 1_000;
    if first.unix_timestamp_nanos() < start_ns
        || OffsetDateTime::from(created).unix_timestamp_nanos() < start_ns
    {
        return None;
    }
    if !super::live_owner::detached_chain(host, pid, record) {
        return None;
    }
    let target = format!("pid/{pid}");
    let body = report(host, &target, counts)?;
    let (label, pair) = identity(&body, &target)?;
    if candidates.get(label) != Some(&pair)
        || candidates.iter().any(|(other, value)| {
            other != label && (value.resource == pair.resource || value.jetsam == pair.jetsam)
        })
    {
        return None;
    }
    // A reload can replace the same label under a different job.
    let target = format!("gui/{}/{label}", host.user_id());
    if exited_timer(&report(host, &target, counts)?, &target, label)? != pair {
        return None;
    }
    let owned = match query.source {
        SnapshotSource::Codex => writes(
            host,
            pid,
            &std::fs::canonicalize(query.transcript_path).ok()?,
        ),
        SnapshotSource::ClaudeCode => {
            LiveScan::default().claude_owner(host, query)? == (pid, record)
        }
        SnapshotSource::Pi => false,
    };
    (owned && host.process(pid) == Some(record)).then(|| label.to_string())
}
