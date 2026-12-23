//! A helper reparented to launchd loses its job's parent chain. On macOS the
//! process can still belong to both of the launch agent's coalitions.
//! Treat launchctl's diagnostic text as optional and reject unknown shapes.

use super::live_owner::{
    DetachedCandidates, LiveScan, OwnerQuery, ProcessHost, ProcessRecord, RunningJob,
};
use crate::snapshots::SnapshotSource;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Coalitions {
    resource: u64,
    jetsam: u64,
}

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

/// Restrict this extra proof to a timer in the user's GUI domain.
/// A job match identifies the job, not which trigger started its wrapper.
fn verify_timer(
    host: &impl ProcessHost,
    body: &str,
    target: &str,
    owner: (&str, Coalitions),
    running: Option<RunningJob>,
) -> Option<()> {
    let timed = unique(body, "\trun interval = ")
        .and_then(|v| v.strip_suffix(" seconds"))
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|v| v > 0)
        || body
            .lines()
            .any(|line| line == "\t\t\"com.apple.launchd.calendarinterval\" = {");
    if !timed || identity(body, target)? != owner {
        return None;
    }
    match (unique(body, "\tstate = ")?, running) {
        ("not running", None) => Some(()),
        ("running", Some(job)) => {
            let pid = unique(body, "\tpid = ")?.parse().ok()?;
            job.matches_reported_pid(host, pid).then_some(())
        }
        _ => None,
    }
}

pub(super) type Rollouts = BTreeMap<PathBuf, BTreeSet<u32>>;

fn unique_writer(path: &Path, rollouts: &Rollouts) -> Option<u32> {
    let pids = rollouts.get(path)?;
    (pids.len() == 1).then_some(*pids.first()?)
}

fn writer(host: &impl ProcessHost, path: &Path, pid: u32) -> Option<(u32, ProcessRecord)> {
    let record = host.process(pid)?;
    if record.uid != host.user_id() {
        return None;
    }
    writes(host, pid, path).then_some((pid, record))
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

enum OwnerProof {
    Registration,
    OpenRollout,
}

impl SnapshotSource {
    fn detached_owner_proof(self) -> Option<OwnerProof> {
        match self {
            Self::ClaudeCode => Some(OwnerProof::Registration),
            Self::Codex => Some(OwnerProof::OpenRollout),
            Self::Pi => None,
        }
    }
}

impl super::ExternalSchedulerInventory {
    pub(super) fn detached_label(
        &self,
        host: &impl ProcessHost,
        query: &OwnerQuery<'_>,
        source_started_at: Option<&str>,
        candidates: &[&str],
        claude_owner: Option<(u32, ProcessRecord)>,
        counts: &mut super::SchedulerScanCounts,
    ) -> Option<String> {
        let proof = query.source.detached_owner_proof()?;
        let candidates = self
            .live_scan()
            .detached_candidates(candidates, matches!(proof, OwnerProof::OpenRollout));
        let source_started_at = source_started_at?;
        if candidates.eligible.is_empty() {
            return None;
        }
        let (pid, record) = match proof {
            OwnerProof::Registration => claude_owner?,
            OwnerProof::OpenRollout => {
                let path = std::fs::canonicalize(query.transcript_path).ok()?;
                let needs_files = self.live_scan().rollouts.is_none();
                let files = needs_files.then(|| host.rollout_processes());
                let pid = {
                    let mut live = self.live_scan();
                    if let Some(files) = files {
                        live.rollouts.get_or_insert(files);
                    }
                    unique_writer(&path, live.rollouts.as_ref()?)?
                };
                writer(host, &path, pid)?
            }
        };
        owner_label(
            host,
            query,
            proof,
            source_started_at,
            (pid, record),
            &candidates,
            counts,
        )
    }
}

fn owner_label(
    host: &impl ProcessHost,
    query: &OwnerQuery<'_>,
    proof: OwnerProof,
    source_started_at: &str,
    (pid, record): (u32, ProcessRecord),
    candidates: &DetachedCandidates<'_>,
    counts: &mut super::SchedulerScanCounts,
) -> Option<String> {
    let first = OffsetDateTime::parse(source_started_at, &Rfc3339).ok()?;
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
    let chain = super::live_owner::detached_chain(host, pid, record)?;
    let target = format!("pid/{pid}");
    let body = report(host, &target, counts)?;
    let (label, pair) = identity(&body, &target)?;
    // Ask about only the exact GUI job named by the proven process.
    // Both IDs must survive the lookup. A reloaded job can reuse a label.
    let running = *candidates.eligible.get(label)?;
    if chain
        .keys()
        .any(|pid| candidates.running_pids.contains(pid))
    {
        return None;
    }
    let job = format!("gui/{}/{label}", host.user_id());
    verify_timer(
        host,
        &report(host, &job, counts)?,
        &job,
        (label, pair),
        running,
    )?;
    if identity(&report(host, &target, counts)?, &target)? != (label, pair) {
        return None;
    }
    let owned = match (proof, running.is_some()) {
        (OwnerProof::OpenRollout, true) => {
            let path = std::fs::canonicalize(query.transcript_path).ok()?;
            let fresh_pid = unique_writer(&path, &host.rollout_processes())?;
            fresh_pid == pid && writer(host, &path, pid)? == (pid, record)
        }
        (OwnerProof::OpenRollout, false) => writes(
            host,
            pid,
            &std::fs::canonicalize(query.transcript_path).ok()?,
        ),
        (OwnerProof::Registration, _) => {
            LiveScan::default().claude_owner(host, query)? == (pid, record)
        }
    };
    (owned && host.process(pid) == Some(record)).then(|| label.to_string())
}
