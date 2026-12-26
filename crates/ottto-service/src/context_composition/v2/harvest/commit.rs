//! Recover scope commits, read and publish each scope, and finish the source pass with uploads.
use super::super::aggregate::{day_of, Aggregate, Day, StoredContribution, Window};
use super::super::checkpoint::{
    file_identity, fingerprint, fingerprints, fingerprints_match, install_path, read_json, stamp,
    write_json, Checkpoint, Index, InstallRecord, Pin, Stamp, Status, StoredParse, COLD_AFTER_SECS,
    FINGERPRINT_BYTES,
};
use super::super::file::{
    first_time, head_cwds, head_folders, new_parse_state, read_from, LineSink, Names, Source,
};
use super::super::reader::LineReader;
use super::super::scope::{
    checkpoint_members, highest_generation, load_scope, save_scope, scope_file_stem, scope_files,
    scope_path, set_aside, shard_id, update_members, verify_commit, Handed, Scope, ScopeInfo,
};
use super::super::upload::{
    upload_checked, DailyNames, UploadOutcome, UploadResult, UploadTarget, DAILY_WAITED,
};
use super::super::window_upload::{self, Gate};
use super::super::{
    COPIED_SLACK_SECS, FORGET_MISSING_DAYS, KEEP_DAYS, PARSER_VERSION, STATE_SCHEMA,
};
#[cfg(test)]
use super::tests;
use super::{
    cancel_grant, find_scope, finish, grant, index_path, larger_copy, opening_verdict_pending,
    retire_install_backlog, scope_retired, thread_cpu_micros, tidy_index, walk, Found, Mode, Run,
    Scoping, SourceStats, ARCHIVE_DAYS,
};
use crate::composition_kinds::GitRootCache;
use anyhow::Result;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Work {
    key: String,
    found: Found,
    mode: Mode,
    /// A full read's granted end: bytes appended after the grant wait for
    /// the next run, so the repair budget is never exceeded.
    reserved: Option<u64>,
}

impl Work {
    fn new(key: String, found: Found, mode: Mode) -> Self {
        Self {
            key,
            found,
            mode,
            reserved: None,
        }
    }
}

impl Pin {
    fn resume_from(&mut self, checkpoint: &Checkpoint) {
        self.dev = checkpoint.dev;
        self.ino = checkpoint.ino;
        self.path = checkpoint.path.clone();
        self.start = checkpoint.offset;
        self.size = checkpoint.size;
        self.mtime = checkpoint.mtime;
        self.head = checkpoint.head;
        self.tail = checkpoint.tail;
        self.waiting = false;
        self.done = checkpoint.status == Status::Done;
        self.mismatch = false;
    }
}

/// Recover manifest-last commits after a crash with an otherwise valid index.
/// A missing index is never reconstructed: it resets the whole agent instead.
fn reconcile_pins(
    run: &Run,
    source: Source,
    index: &mut Index,
    today: Day,
    stats: &mut SourceStats,
    scopes: BTreeSet<String>,
) -> u64 {
    let state_dir = &run.state_dir;
    let mut rebuilt = 0;
    for scope_id in scopes {
        let path = scope_path(state_dir, source, &scope_id);
        let marker = path.with_extension("committed");
        #[derive(Deserialize)]
        struct Generation {
            generation: u64,
        }
        let saved = read_json::<Generation>(&path);
        if matches!(&saved, Ok(None))
            && !index.scope_generations.contains_key(&scope_id)
            && !marker.exists()
        {
            // Shard writes can precede the first manifest. The intact
            // installation pins still authorize their unfinished first read.
            continue;
        }
        if let Ok(Some(saved)) = saved {
            let indexed = index.scope_generations.get(&scope_id) == Some(&saved.generation);
            if marker.is_file() {
                index.initializing_windows.remove(&scope_id);
                if indexed {
                    continue;
                }
            } else if indexed && index.initializing_windows.contains(&scope_id) {
                // The pins already match. Retry just the history check and marker.
                initialize_marker(run, source, index, &scope_id, saved.generation, stats);
                continue;
            } else if indexed && index.owed_windows.contains(&scope_id) {
                // Unexplained marker loss. Only restoration can authorize a retry.
                continue;
            }
        } else {
            // A pending reset deliberately has no active manifest.
            if index.quarantined_scopes.contains_key(&scope_id) {
                continue;
            }
            stats.bad_state += 1;
            quarantine_scope(run, source, &scope_id, &path, index, today, stats);
            continue;
        }
        let loaded = load_scope(&path, source, &scope_id).ok().flatten();
        let Some(mut scope) = loaded else {
            stats.bad_state += 1;
            quarantine_scope(run, source, &scope_id, &path, index, today, stats);
            continue;
        };
        if scope.load_all_shards(&path).is_err() {
            stats.bad_state += 1;
            quarantine_scope(run, source, &scope_id, &path, index, today, stats);
            continue;
        }
        // Never guess a lost wire revision. Older indexes can predate marker
        // creation on scopes that had no session-day activity.
        if !marker.is_file() {
            let first = !index.scope_generations.contains_key(&scope_id)
                || index.initializing_windows.contains(&scope_id)
                || (!index.owed_windows.contains(&scope_id)
                    && scope
                        .files
                        .values()
                        .flat_map(|cp| &cp.parse.counts)
                        .all(window_upload::Record::unused));
            if first {
                initialize_marker(run, source, index, &scope_id, scope.generation, stats);
            } else {
                index.owed_windows.insert(scope_id.clone());
            }
        }
        // A recovered manifest can contain changes absent from the index.
        index.owed_shards.remove(&scope_id);
        index.window_masks.remove(&scope_id);
        // Restore ordinary pins and upload debt independently of the marker.
        for (key, checkpoint) in scope.files {
            if checkpoint
                .parse
                .counts
                .iter()
                .any(window_upload::Record::has_units)
            {
                index.owed_windows.insert(scope_id.clone());
            }
            let Some(pin) = index.files.get_mut(&key) else {
                // Committed by a run that stopped before saving its pins:
                // reading goes on from the checkpoint, in this scope.
                index.files.insert(
                    key,
                    Pin {
                        path: checkpoint.path.clone(),
                        dev: checkpoint.dev,
                        ino: checkpoint.ino,
                        scope: Some(scope_id.clone()),
                        start: checkpoint.offset,
                        size: checkpoint.size,
                        mtime: checkpoint.mtime,
                        waiting: false,
                        done: checkpoint.status == Status::Done,
                        mismatch: false,
                        last_seen: checkpoint.last_seen,
                        first_seen: checkpoint.created,
                        unscoped: false,
                        failures: 0,
                        quarantined: false,
                        restart_at_end: false,
                        head: checkpoint.head,
                        tail: checkpoint.tail,
                    },
                );
                rebuilt += 1;
                continue;
            };
            pin.scope = Some(scope_id.clone());
            // Even an equal offset can be an old checkpoint retained
            // after a failed reset. Only a successful reset read and
            // its final index write clear this conservative decision.
            if pin.restart_at_end {
                continue;
            }
            pin.resume_from(&checkpoint);
            pin.last_seen = pin.last_seen.max(checkpoint.last_seen);
            rebuilt += 1;
        }
        if !scope.info.workspace_path.is_empty() {
            index
                .cwd_scopes
                .insert(scope.info.workspace_path.clone(), scope_id.clone());
        }
        index.scope_info.insert(scope_id.clone(), scope.info);
        index.scope_last_pinned.insert(scope_id.clone(), today);
        index.scope_generations.insert(scope_id, scope.generation);
    }
    rebuilt
}

fn initialize_marker(
    run: &Run,
    source: Source,
    index: &mut Index,
    id: &str,
    generation: u64,
    stats: &mut SourceStats,
) {
    let ack = super::upload::ack_path(&run.state_dir, source, id);
    let path = scope_path(&run.state_dir, source, id);
    match read_json::<super::upload::UploadAck>(&ack) {
        Err(()) => {
            stats.count("marker_ack_failed", 1);
            index.initializing_windows.insert(id.to_owned());
            index.owed_windows.insert(id.to_owned());
        }
        Ok(Some(saved)) if !saved.windows.is_empty() => {
            // A missing high-water mark cannot be inferred from receipts.
            index.initializing_windows.remove(id);
            index.owed_windows.insert(id.to_owned());
        }
        _ if window_upload::mark_committed(&path, generation, stats) => {
            index.initializing_windows.remove(id);
        }
        _ => {
            index.initializing_windows.insert(id.to_owned());
            index.owed_windows.insert(id.to_owned());
        }
    }
}

fn disk_scopes(
    state_dir: &Path,
    source: Source,
    stats: &mut SourceStats,
) -> std::io::Result<BTreeSet<String>> {
    let prefix = format!("{}-", source.label());
    let mut scopes = BTreeSet::new();
    let entries = match fs::read_dir(state_dir.join("scopes")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(scopes),
        Err(e) => return Err(e),
    };
    #[cfg(test)]
    let entries = tests::FAIL_SCOPE_ENTRY
        .take()
        .then(|| Err(std::io::Error::other("scope entry")))
        .into_iter()
        .chain(entries);
    for entry in entries {
        let Ok(entry) = entry else {
            stats.scan_errors += 1;
            continue;
        };
        if let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix))
        {
            scopes.insert(id.split('.').next().unwrap_or_default().to_owned());
        }
    }
    Ok(scopes)
}

pub(super) fn run_source_inner(
    run: &mut Run,
    source: Source,
    roots: &[PathBuf],
    mut target: Option<UploadTarget>,
    cutoff: Option<Stamp>,
    ready: Option<Stamp>,
) -> SourceStats {
    let started = Instant::now();
    let cpu_started = thread_cpu_micros();
    let mut stats = SourceStats {
        upload_start: target.as_ref().and_then(|target| target.start),
        ..Default::default()
    };
    if run.start_verdicts.unreadable() {
        stats.count("verdicts_unreadable", 1);
    }
    let daily_waits = |target: &UploadTarget| target.uploader.daily_names() == DailyNames::Wait;
    if target.as_ref().is_some_and(daily_waits) {
        stats.count(DAILY_WAITED, 1);
    }
    let today = day_of(run.now.date());
    let window = Window::ending(today);
    let now_secs = run.now.unix_timestamp();
    let path = index_path(&run.state_dir, source);
    let install_file = install_path(&run.state_dir, source.label());
    let saved = read_json::<Index>(&path);
    let Ok(mut scopes_on_disk) = disk_scopes(&run.state_dir, source, &mut stats) else {
        stats.scan_errors += 1;
        return stats;
    };
    let prior_install = install_file.exists();
    let valid = matches!(&saved, Ok(Some(index)) if index.schema == STATE_SCHEMA);
    let incomplete = stats.scan_errors != 0;
    if incomplete && !valid {
        // A partial listing cannot establish a first install or a complete reset.
        return stats;
    }
    let first_run = matches!(&saved, Ok(None)) && !prior_install && scopes_on_disk.is_empty();
    let agent_reset = !valid && !first_run;
    let mut index = match saved {
        Ok(Some(index)) if valid => index,
        _ => Index::new(now_secs),
    };
    if agent_reset {
        stats.bad_state += 1;
        stats.agent_resets += 1;
        // Persist the reset before any state moves. A crash cannot turn a
        // missing index into an installation with permission to read history.
        match window_upload::install(&run.state_dir, source, now_secs, true) {
            Ok(bytes) => stats.record_install(bytes),
            Err(_) => {
                stats.scopes_failed += 1;
                return stats;
            }
        }
    } else if first_run {
        // A crash before saving pins must become a reset on the next run.
        match window_upload::install(&run.state_dir, source, now_secs, false) {
            Ok(bytes) => stats.record_install(bytes),
            Err(_) => {
                stats.scan_errors += 1;
                finish(&mut stats, started, cpu_started);
                return stats;
            }
        }
    }
    let Some(gate) = Gate::begin_pass(run, source, target.as_mut(), &mut index, &mut stats) else {
        stats.scan_errors += 1;
        finish(&mut stats, started, cpu_started);
        return stats;
    };
    index.gate = gate;
    let mut unsaved = BTreeSet::new();
    if valid {
        let pending = index.initializing_windows.clone();
        if incomplete {
            // Probe known manifests directly even if their directory entry was lost.
            scopes_on_disk.extend(index.scope_generations.keys().cloned());
            scopes_on_disk.extend(index.initializing_windows.iter().cloned());
        }
        stats.pins_rebuilt = reconcile_pins(
            run,
            source,
            &mut index,
            today,
            &mut stats,
            std::mem::take(&mut scopes_on_disk),
        );
        // Once counts are published, an unexplained missing marker looks
        // like lost send history. Save the first-marker decision before that.
        if !index.initializing_windows.is_subset(&pending) {
            match write_json(&path, &index) {
                Ok(bytes) => stats.state_bytes += bytes,
                Err(_) => {
                    unsaved.extend(index.initializing_windows.difference(&pending).cloned());
                    stats.scopes_failed += unsaved.len() as u64;
                }
            }
        }
    }
    // The last saved discovery boundary, held at a deferred opening's birth
    // until it can be read. Files born at or after it are new bytes unless
    // pins or crash-recovered checkpoints already account for them.
    let previous_scan = index.last_scan_started.filter(|_| valid);
    if !incomplete {
        index.last_scan_started = Some(now_secs);
    }

    // Discovery: pick one copy per key and decide what needs reading.
    let (found, archived, seen) = walk(
        run.roster.as_ref(),
        source,
        roots,
        &mut index,
        today,
        cutoff,
        &mut stats,
    );
    stats.files_checked = seen.len() as u64 + stats.duplicates;
    let mut work: Vec<Work> = Vec::new();
    let mut present: BTreeMap<String, Found> = BTreeMap::new();
    for (key, mut copies) in found {
        let pin = index.files.get(&key);
        let pinned = pin.and_then(|pin| {
            copies
                .iter()
                .position(|copy| copy.identity == (pin.dev, pin.ino))
                .or_else(|| {
                    copies
                        .iter()
                        .position(|copy| copy.path == Path::new(&pin.path))
                })
        });
        let chosen = match pinned {
            Some(index) => {
                let index = match pin.filter(|pin| pin.scope.is_some()) {
                    Some(pin) => larger_copy(&copies, index, pin).map_or(index, |larger| {
                        stats.switched += 1;
                        larger
                    }),
                    None => index,
                };
                copies.swap_remove(index)
            }
            None => {
                // The newest copy (ties: path order), as the v1 reader does.
                copies.sort_by(|a, b| b.stamp.cmp(&a.stamp).then_with(|| a.path.cmp(&b.path)));
                copies.remove(0)
            }
        };
        // Duplicate entries were counted while streaming the walk.
        present.insert(key, chosen);
    }
    let installed = std::cell::LazyCell::new(|| {
        let record = read_json::<InstallRecord>(&install_file).ok().flatten();
        source == Source::Codex && record.is_some_and(|r| r.cutoff > 0 && r.cutoff == index.created)
    });
    let can_read = source == Source::Codex && !agent_reset && !incomplete;
    let since = run.now - time::Duration::days(ARCHIVE_DAYS);
    let earliest = if first_run {
        since.unix_timestamp()
    } else {
        since.unix_timestamp().max(index.created)
    };
    for (key, mut file) in archived {
        if seen.contains(&super::aggregate::stable_hash(key.as_bytes())) {
            continue;
        }
        // Installation only notes its archives. Later passes read them, however many.
        let available = can_read && (first_run || Instant::now() < run.deadline);
        if let Some(pin) = index.files.get_mut(&key) {
            if pin.unread_install(index.created, file.identity)
                && file.stamp.0 >= since.unix_timestamp()
                && *installed
            {
                pin.last_seen = today;
                if !available
                    || ready.is_none_or(|since| file.stamp < since)
                    || run
                        .roster
                        .as_ref()
                        .is_some_and(|r| !r.admits_pin(roots, Path::new(&pin.path)))
                {
                    stats.count("compressed_waiting", 1);
                    continue;
                }
                file.history = Some(pin.start);
            } else {
                stats.archived += u64::from(!pin.done);
                pin.done = true;
                if !available
                    || pin.head.len == 0
                    || pin.blocked()
                    || file.stamp.0 < since.unix_timestamp()
                {
                    stats.count("compressed_held", 1);
                    continue;
                }
                if pin.settled(&file) {
                    if pin.mismatch {
                        stats.count("compressed_mismatch", 1);
                    }
                    continue;
                }
            }
        } else {
            stats.archived_unpinned += 1;
            if !available || !(earliest..=now_secs).contains(&file.stamp.0) || !*installed {
                stats.count("compressed_not_opened", 1);
                continue;
            }
            if !first_run {
                let time = first_time(&file.path)
                    .inspect_err(|e| file.read_error(&mut stats, e))
                    .ok()
                    .flatten();
                let Some(time) = time
                    .filter(|t| *t >= since && *t <= run.now && t.unix_timestamp() > index.created)
                else {
                    stats.count("compressed_not_opened", 1);
                    continue;
                };
                file.birth = time.unix_timestamp();
                file.born = Some(file.birth);
                file.history = Some(0);
            }
        }
        let opened = File::open(&file.path);
        let length = opened.as_ref().ok();
        let Some(size) = length.and_then(crate::snapshots::compressed_content_length) else {
            stats.count("compressed_refused", 1);
            if opened.is_ok() {
                stats.count("compressed_no_length", 1);
            }
            continue;
        };
        file.size = size;
        if let Some(pin) = index.files.get_mut(&key) {
            if size < pin.start || (file.history.is_some() && size != pin.start) {
                stats.count("compressed_mismatch", 1);
                continue;
            }
            if size == pin.start && pin.done {
                continue;
            }
            pin.last_seen = today;
        }
        if first_run {
            stats.count("compressed_noted", 1);
        }
        present.insert(key, file);
    }
    if !first_run && present.values().any(Found::compressed) {
        for f in present.values().filter(|f| !f.compressed()) {
            if let Ok(head) =
                File::open(&f.path).and_then(|file| fingerprint(&file, 0, FINGERPRINT_BYTES))
            {
                index.starts.push(head);
            }
        }
    }
    retire_install_backlog(&mut index, &present, &mut stats);
    // An import step offers only its own days; older files may still wait.
    let mut pending_openings = incomplete || cutoff.is_some();
    for (key, file) in &present {
        // A missing directory entry might hide an unreconciled manifest.
        // Known scopes were probed directly, including newly found files in them.
        let mut resolved = None;
        if incomplete && index.files.get(key).is_none_or(|pin| pin.scope.is_none()) {
            if let Ok((cwds, bytes)) = head_cwds(&file.path, run.deadline) {
                stats.bytes_head += bytes;
                if let Scoping::Found(id) = find_scope(run.resolver, &mut index, &cwds, today)
                    && index.scope_generations.contains_key(&id)
                {
                    resolved = Some(id);
                }
            }
            if resolved.is_none() {
                stats.count("files_deferred", 1);
                continue;
            }
        }
        let needs = match index.files.get_mut(key) {
            None => {
                // Born after the last saved scan: new bytes, read from zero.
                // An unknown birth time is never taken as new. An install or
                // reset has no saved scan, so it starts every file it finds at
                // its current end, however recently it was written.
                let new = file.history == Some(0)
                    || file
                        .born
                        .zip(previous_scan)
                        .is_some_and(|(born, last)| born >= last);
                if new && file.history.is_none() {
                    let pending = opening_verdict_pending(run, source, file, &mut stats);
                    if pending != Some(false) {
                        // No pin or checkpoint is created. Preserve new-byte
                        // eligibility for the next run; it reads
                        // Forward from zero without a repair grant.
                        index.last_scan_started = Some(
                            index
                                .last_scan_started
                                .unwrap_or(now_secs)
                                .min(file.born.unwrap()),
                        );
                        pending_openings = true;
                        if pending == Some(true) {
                            stats.verdict_deferred += 1;
                            // A previously unseen workspace can disappear
                            // before the next run. Cache its scope while it still
                            // exists, without creating a file pin/checkpoint.
                            match head_cwds(&file.path, run.deadline) {
                                Ok((cwds, bytes)) => {
                                    stats.bytes_head += bytes;
                                    if matches!(
                                        find_scope(run.resolver, &mut index, &cwds, today),
                                        Scoping::Failed
                                    ) {
                                        stats.scan_errors += 1;
                                    }
                                }
                                Err(error) => {
                                    if error.kind() == std::io::ErrorKind::TimedOut {
                                        stats.cut = true;
                                    } else {
                                        stats.scan_errors += 1;
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
                let start = if new { 0 } else { file.size };
                if !new {
                    stats.dormant_found += 1;
                    if first_run || agent_reset {
                        stats.install_forward_only += 1;
                    } else {
                        stats.checkpoint_restarts += 1;
                    }
                }
                index.files.insert(
                    key.clone(),
                    Pin {
                        path: file.plain(),
                        dev: file.identity.0,
                        ino: file.identity.1,
                        scope: None,
                        start,
                        size: file.size,
                        mtime: file.stamp,
                        waiting: false,
                        done: false,
                        mismatch: false,
                        last_seen: today,
                        // First seen by the install run when it found it.
                        first_seen: now_secs,
                        unscoped: false,
                        failures: 0,
                        quarantined: false,
                        restart_at_end: !first_run && !new,
                        head: Default::default(),
                        tail: Default::default(),
                    },
                );
                start < file.size || agent_reset
            }
            Some(_) if file.compressed() => true,
            Some(pin) => {
                pin.last_seen = today;
                // The plain file is back. Check for new bytes as usual.
                pin.done = false;
                let same = file.identity == (pin.dev, pin.ino);
                if !same && pin.quarantined {
                    // Another file took the quarantined one's place.
                    pin.quarantined = false;
                    pin.failures = 0;
                }
                if pin.quarantined {
                    continue;
                }
                let path_text = file.path.to_string_lossy().into_owned();
                // Only the walk moves a never-read pin's path: it checks the old one.
                if same && pin.path != path_text && pin.head.len != 0 {
                    stats.moved += 1;
                    pin.path = path_text.clone();
                }
                if !same && pin.scope.is_none() {
                    // Never read: adopt the new file at the same start.
                    pin.dev = file.identity.0;
                    pin.ino = file.identity.1;
                    pin.path = path_text;
                    pin.start = pin.start.min(file.size);
                }
                // Unread bytes of a pinned file are read; an unpinned file
                // whose scoping failed is retried (one that named no folder
                // waits until it changes).
                pin.waiting
                    || pin.restart_at_end
                    || !same
                    || file.size != pin.size
                    || file.stamp != pin.mtime
                    || (pin.start < file.size && (pin.scope.is_some() || !pin.unscoped))
            }
        };
        // Only an explicit answer for this destination permits a prefix read.
        // The ordinary six-hour fallback still applies only to new openings.
        let mut history = false;
        if let Some(start) = file.history {
            let answer = super::probe_opening(run, source, file, &mut stats);
            history = answer == Some(true);
            if !history {
                if file.compressed() {
                    stats.count("compressed_waiting", 1);
                }
                // Its folder can go while it waits: keep what maps it.
                pending_openings = true;
                match head_folders(&file.path, run.deadline, true) {
                    Ok((cwds, bytes)) => {
                        stats.bytes_head += bytes;
                        find_scope(run.resolver, &mut index, &cwds, today);
                    }
                    Err(error) => stats.cut |= error.kind() == std::io::ErrorKind::TimedOut,
                }
                let name = match answer {
                    None => "history_files_skipped",
                    Some(_) if file.size > start => "history_files_waiting",
                    Some(_) => "history_files_unanswered",
                };
                stats.count(name, 1);
            }
        }
        // An offered file waits for its answer: a tail read would give up its start.
        if history || (needs && file.history.is_none()) {
            if let Some(scope) = resolved
                && let Some(pin) = index.files.get_mut(key)
            {
                pin.scope = Some(scope);
                pin.unscoped = false;
            }
            let mode = if index.files[key].restart_at_end {
                Mode::RestartAtEnd
            } else {
                Mode::Forward
            };
            work.push(Work::new(key.clone(), file.clone(), mode));
        }
    }
    index.files.retain(|_, pin| {
        let days = if pin.done {
            KEEP_DAYS
        } else {
            FORGET_MISSING_DAYS
        };
        pin.last_seen >= today - days
    });

    // Scope every file that will be read.
    let mut scoped = Vec::with_capacity(work.len());
    for item in work {
        let Some(pin) = index.files.get(&item.key) else {
            continue;
        };
        if pin.scope.is_some() {
            scoped.push(item);
            continue;
        }
        let cwds = match head_cwds(&item.found.path, run.deadline) {
            Ok((cwds, bytes)) => {
                stats.bytes_head += bytes;
                cwds
            }
            Err(error) => {
                item.found.read_error(&mut stats, &error);
                if item.found.history.is_some() {
                    stats.count("history_files_skipped", 1);
                }
                stats.scan_errors += 1;
                continue;
            }
        };
        let scoping = find_scope(run.resolver, &mut index, &cwds, today);
        let Some(pin) = index.files.get_mut(&item.key) else {
            continue;
        };
        match scoping {
            Scoping::Found(scope) => {
                pin.scope = Some(scope);
                pin.unscoped = false;
                scoped.push(item);
            }
            Scoping::Unscoped => {
                stats.unscoped += 1;
                pin.unscoped = true;
                pin.size = item.found.size;
                pin.mtime = item.found.stamp;
            }
            // Retried the next run.
            Scoping::Failed => stats.scan_errors += 1,
        }
    }
    let mut work = scoped;

    if agent_reset {
        let mut scopes = scopes_on_disk;
        scopes.extend(index.files.values().filter_map(|pin| pin.scope.clone()));
        for scope in scopes {
            let path = scope_path(&run.state_dir, source, &scope);
            quarantine_scope(run, source, &scope, &path, &mut index, today, &mut stats);
        }
    }
    // Pending resets include unchanged files: every current file is pinned
    // at its current end on the first later run, before any new tail is read.
    let mut pending = index.quarantined_scopes.clone();
    let marker_dir = run.state_dir.join("quarantined-scopes");
    for entry in fs::read_dir(marker_dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_prefix(&format!("{}-", source.label())))
            .and_then(|n| n.strip_suffix(".json"))
        {
            match read_json::<Day>(&entry.path()) {
                Ok(Some(day)) => {
                    pending.insert(id.to_string(), day);
                }
                _ => {
                    stats.bad_state += 1;
                    quarantine_scope(
                        run,
                        source,
                        id,
                        &scope_path(&run.state_dir, source, id),
                        &mut index,
                        today,
                        &mut stats,
                    );
                    pending.insert(id.to_string(), today);
                }
            }
        }
    }
    let mut reset_prepared = false;
    let mut resetting = Vec::new();
    for (scope_id, day) in pending {
        let path = scope_path(&run.state_dir, source, &scope_id);
        #[derive(Deserialize)]
        struct ResetDate {
            history_reset_at: Option<Day>,
        }
        let applied = read_json::<ResetDate>(&path)
            .ok()
            .flatten()
            .is_some_and(|s| s.history_reset_at == Some(day));
        if applied {
            index.quarantined_scopes.remove(&scope_id);
            continue;
        }
        // The pending reset owns the replacement, even across another crash.
        clear_scope_tracking(&mut index, &scope_id);
        if index
            .quarantined_scopes
            .insert(scope_id.clone(), day)
            .is_none()
        {
            stats.scopes_quarantined += 1;
            for pin in index
                .files
                .values_mut()
                .filter(|pin| pin.scope.as_deref() == Some(scope_id.as_str()))
            {
                pin.restart_at_end = true;
                pin.waiting = false;
            }
            stats.files_quarantined += index
                .files
                .values()
                .filter(|pin| pin.scope.as_deref() == Some(&scope_id))
                .count() as u64;
        }
        if day >= today {
            work.retain(|item| {
                index.files.get(&item.key).and_then(|p| p.scope.as_deref()) != Some(&scope_id)
            });
            continue;
        }
        work.retain(|item| {
            index.files.get(&item.key).and_then(|p| p.scope.as_deref()) != Some(&scope_id)
        });
        reset_prepared = true;
        resetting.push(scope_id.clone());
        for (key, pin) in &mut index.files {
            if pin.scope.as_deref() != Some(&scope_id) {
                continue;
            }
            pin.restart_at_end = true;
            pin.waiting = false;
            pin.quarantined = false;
            pin.failures = 0;
            if let Some(file) = present.get(key).filter(|f| !f.compressed()) {
                work.push(Work::new(key.clone(), file.clone(), Mode::RestartAtEnd));
            } else if run
                .roster
                .as_ref()
                .is_none_or(|r| r.admits_pin(roots, Path::new(&pin.path)))
                && let Ok(metadata) = fs::metadata(&pin.path)
            {
                work.push(Work::new(
                    key.clone(),
                    Found::new(PathBuf::from(&pin.path), &metadata),
                    Mode::RestartAtEnd,
                ));
            }
        }
    }

    if reset_prepared {
        // Before any reset manifest can commit, every unfinished file's
        // restart decision must survive a crash or a partial scope commit.
        match write_json(&path, &index) {
            Ok(bytes) => stats.state_bytes += bytes,
            Err(_) => {
                stats.scopes_failed += 1;
                return stats;
            }
        }
    }

    // Full reads waiting for budget: one larger than the whole day's budget
    // first, oldest saved modification time first (saved with its last
    // committed read, unchanged while it waits); then the rest, newest first.
    let mut waiting: Vec<&mut Work> = work
        .iter_mut()
        .filter(|item| index.files.get(&item.key).is_some_and(|pin| pin.waiting))
        .collect();
    let budget = run.repair_budget;
    let last_read = |item: &Work| index.files.get(&item.key).map(|pin| pin.mtime);
    waiting.sort_by(|a, b| {
        let larger = (a.found.size > budget, b.found.size > budget);
        larger.1.cmp(&larger.0).then_with(|| {
            if larger.0 {
                last_read(a).cmp(&last_read(b))
            } else {
                b.found.stamp.cmp(&a.found.stamp)
            }
        })
    });
    for item in waiting {
        item.mode = grant(run, &mut stats, source, item.found.size);
        if item.mode == Mode::Full {
            item.reserved = Some(item.found.size);
        }
    }
    work.retain(|item| {
        let waiting = index.files.get(&item.key).is_some_and(|pin| pin.waiting);
        !waiting || item.mode != Mode::Forward
    });

    let mut by_scope: BTreeMap<String, Vec<Work>> = BTreeMap::new();
    for item in work {
        let scope = index
            .files
            .get(&item.key)
            .and_then(|pin| pin.scope.clone())
            .unwrap_or_default();
        by_scope.entry(scope).or_default().push(item);
    }
    // A reset scope whose files are all gone still commits (empty), so its
    // reset is applied and never stays pending.
    for scope in resetting {
        by_scope.entry(scope).or_default();
    }
    let mut order: Vec<(Stamp, String)> = by_scope
        .iter()
        .map(|(scope, items)| {
            let newest = items
                .iter()
                .map(|item| item.found.stamp)
                .max()
                .unwrap_or_default();
            (newest, scope.clone())
        })
        .collect();
    order.sort_by(|a, b| b.cmp(a));

    // One folder cache for the whole scan: file names resolve when their
    // line is read.
    let mut names = GitRootCache::v2();
    let mut uploaded = BTreeSet::new();
    let mut handed = Handed::default();
    // Discovery includes unsuccessful and deferred reads as well as committed ones.
    let busy = |key: &str| present.contains_key(key);
    for (_, scope_id) in order {
        if stats.cut {
            break;
        }
        if unsaved.contains(&scope_id) {
            continue;
        }
        let items = by_scope.remove(&scope_id).unwrap_or_default();
        let Some(scope) = process_scope(
            run,
            source,
            &scope_id,
            items,
            &present,
            &mut index,
            window,
            &mut names,
            &mut handed,
            &mut stats,
        ) else {
            continue;
        };
        if let Some(target) = target.as_mut() {
            crate::start_token_meter::assert_no_meter("composition upload");
            let result = upload_checked(
                &run.state_dir,
                source,
                &scope,
                target,
                run.now,
                window,
                run.roster.as_ref(),
                Some((&*run, &index.gate)),
                Some(&mut handed),
            );
            count_upload(source, result, &mut stats);
            uploaded.insert(scope_id);
        }
        #[cfg(test)]
        if tests::crash_now(stats.scopes_committed) {
            finish(&mut stats, started, cpu_started);
            return stats;
        }
    }
    stats.name_lookups_skipped = names.skipped();
    stats.name_paths_checked = names.checked();
    // A new archive without an answer or a finished read keeps no pin.
    index.files.retain(|k, p| {
        p.done || p.head.len != 0 || present.get(k).is_none_or(|f| f.history != Some(0))
    });
    tidy_index(&mut index, today, pending_openings);
    for (key, pin) in index
        .files
        .iter()
        .filter(|(_, pin)| pin.waiting && !pin.done && !pin.quarantined)
    {
        // Its size now; a missing file counts at its last committed size
        // until it is forgotten.
        stats.full_read_waiting_files += 1;
        stats.full_read_backlog_bytes += present.get(key).map_or(pin.size, |file| file.size);
    }

    if let Some(target) = target.as_mut() {
        let looked = upload_other_scopes(
            run, source, &mut index, &uploaded, target, window, &mut stats,
        );
        if looked && !incomplete && !stats.receipt_unread {
            let waiting = stats.windows.get("uploads_start_lost").copied();
            stats.uploads_start_lost = Some(waiting.unwrap_or(0) as u64);
        }
        let upload_clock = || {
            #[cfg(test)]
            if let Some(t) = window_upload::tests::marker::UPLOAD_CLOCK.get() {
                return Some(t);
            }
            thread_cpu_micros()
        };
        let start = upload_clock();
        window_upload::send(
            run,
            source,
            &mut index,
            &busy,
            target,
            &mut handed,
            &mut stats,
        );
        if let Some((start, end)) = start.zip(upload_clock()) {
            stats.session_writes.upload_us = end.saturating_sub(start);
        }
    }
    if let Ok(bytes) = write_json(&path, &index) {
        stats.state_bytes += bytes;
        // A forward-only install can spend its deadline in discovery
        // without reaching a timed read that would set cut.
        stats.first_install_saved_in_time = first_run && Instant::now() < run.deadline;
        // Keep the durable installation witness: a missing index is a reset.
    }

    finish(&mut stats, started, cpu_started);
    stats
}

/// Failed reads in a row that quarantine a file.
const QUARANTINE_AFTER: u8 = 2;

#[expect(
    clippy::too_many_arguments,
    reason = "scope work and shared pass state"
)]
fn process_scope(
    run: &mut Run,
    source: Source,
    scope_id: &str,
    mut items: Vec<Work>,
    present: &BTreeMap<String, Found>,
    index: &mut Index,
    window: Window,
    names: &mut GitRootCache,
    handed: &mut Handed,
    stats: &mut SourceStats,
) -> Option<Scope> {
    let today = window.today;
    let path = scope_path(&run.state_dir, source, scope_id);
    let info = index
        .scope_info
        .get(scope_id)
        .cloned()
        .unwrap_or(ScopeInfo {
            workspace_hash: scope_id.to_string(),
            workspace_path: String::new(),
            identity: Default::default(),
            common_dir: None,
        });
    let reset = index.quarantined_scopes.get(scope_id).copied();
    if reset.is_some_and(|day| day >= today) {
        return None;
    }
    let mut scope = if let Some(day) = reset {
        // Finish moving any files left by a crash after the reset marker.
        let label = format!("{}-{day}", scope_file_stem(source, scope_id));
        if set_scope_aside(run, source, scope_id, &path, &label, stats).is_err() {
            stats.scopes_failed += 1;
            return None;
        }
        let mut scope = Scope::new(scope_id, info);
        scope.history_reset_at = Some(day);
        scope
    } else {
        let known = index.scope_generations.contains_key(scope_id)
            || path.with_extension("committed").exists();
        match load_scope(&path, source, scope_id) {
            Ok(Some(scope)) => scope,
            Ok(None) if !known => {
                if forget_upload(run, source, scope_id, stats).is_err() {
                    stats.scopes_failed += 1;
                    return None;
                }
                Scope::new(scope_id, info)
            }
            _ => {
                stats.bad_state += 1;
                quarantine_scope(run, source, scope_id, &path, index, today, stats);
                return None;
            }
        }
    };
    let generation = scope.generation.max(highest_generation(&path)) + 1;
    let mut groups: BTreeMap<u16, Vec<Work>> = BTreeMap::new();
    for item in items.drain(..) {
        groups.entry(shard_id(&item.key)).or_default().push(item);
    }
    // The shards read now are checked before anything is read. An untouched
    // shard keeps its reference; it is checked when it is first loaded.
    if !scope
        .verify_shards(&path, groups.keys().copied().collect::<Vec<_>>())
        .is_empty()
    {
        stats.bad_state += 1;
        quarantine_scope(run, source, scope_id, &path, index, today, stats);
        return None;
    }
    let mut removed = Vec::new();
    let mut added = Vec::new();
    let mut updates = Vec::new();
    let prior = index.gate.counting().then(|| scope.shards.clone());
    let mut changes = BTreeSet::new();
    // Changed shards as saved, for this pass's send.
    let mut saved = Vec::new();
    let mut ack = None;
    let mut groups = groups.into_iter();
    for (id, mut items) in groups.by_ref() {
        if stats.cut || Instant::now() >= run.deadline {
            stats.cut = true;
            break;
        }
        scope.files.clear();
        if scope.load_shard(&path, id).is_err() {
            stats.bad_state += 1;
            quarantine_scope(run, source, scope_id, &path, index, today, stats);
            return None;
        }
        for cp in scope.files.values_mut() {
            index.gate.erase_parse(&mut cp.parse);
            for record in &mut cp.parse.counts {
                let (saved, _) =
                    ack.get_or_insert_with(|| window_upload::receipts(run, source, scope_id));
                record.inherit_mask(&saved.windows);
            }
        }
        let held = scope.accounted_bytes();
        stats.peak_accounted_bytes = stats.peak_accounted_bytes.max(held + handed.bytes());
        // Oldest transcript first (a stable order).
        items.sort_by(|a, b| {
            let created = |item: &Work| {
                scope
                    .files
                    .get(&item.key)
                    .map_or(item.found.birth, |checkpoint| checkpoint.created)
            };
            created(a)
                .cmp(&created(b))
                .then_with(|| a.found.path.cmp(&b.found.path))
        });
        let mut read_files: Vec<(String, Checkpoint)> = Vec::new();
        let mut failed_reads = BTreeSet::new();
        for mut item in items {
            if Instant::now() >= run.deadline {
                stats.cut = true;
                break;
            }
            let Some((start, first_seen)) = index
                .files
                .get(&item.key)
                .map(|pin| (pin.start, pin.first_seen))
            else {
                continue;
            };
            let saved = scope.files.get(&item.key);
            if item.found.compressed() {
                let allowed = match (item.found.history, saved) {
                    (None, Some(cp)) => cp.ids_known() && cp.offset == start,
                    (Some(end), None) => scope.history_reset_at.is_none_or(|day| {
                        end == 0
                            && time::OffsetDateTime::from_unix_timestamp(item.found.birth)
                                .is_ok_and(|t| day_of(t.date()) > day)
                    }),
                    _ => false,
                };
                if !allowed || item.mode != Mode::Forward {
                    // Without a history offer, a counted session went on here.
                    let word = match item.found.history {
                        None => "compressed_mismatch",
                        Some(_) => "compressed_held",
                    };
                    stats.count(word, 1);
                    continue;
                }
            } else if item.mode != Mode::Forward || saved.is_some() {
                // A shard can have committed before its pin was saved.
                item.found.history = None;
            }
            match read_file(
                run, source, &mut scope, &item, start, first_seen, window, generation, names, held,
                stats, index,
            ) {
                Ok(Some(Outcome::Read(checkpoint))) => {
                    if let Some(old) = scope.files.get(&item.key) {
                        removed.extend(checkpoint_members(old));
                    }
                    added.extend(checkpoint_members(&checkpoint));
                    read_files.push((item.key, *checkpoint));
                }
                Ok(Some(Outcome::Waiting)) => {
                    if let Some(pin) = index.files.get_mut(&item.key) {
                        pin.waiting = true;
                    }
                }
                _ if item.found.compressed() => {
                    failed_reads.insert(item.key);
                }
                // A missed optional prefix must never quarantine the file.
                Ok(None | Some(Outcome::OpenFailed)) | Err(ReadFailed)
                    if item.found.history.is_some() =>
                {
                    stats.count("history_files_skipped", 1);
                }
                Ok(Some(Outcome::OpenFailed)) => {
                    failed_reads.insert(item.key);
                }
                Ok(None) => {}
                Err(ReadFailed) => {
                    // Nothing of this read counted; the rest of the scope
                    // commits. Retried the next run, then quarantined.
                    stats.files_failed += 1;
                    if let Some(pin) = index.files.get_mut(&item.key) {
                        pin.failures = pin.failures.saturating_add(1);
                        if pin.failures >= QUARANTINE_AFTER {
                            pin.quarantined = true;
                            stats.quarantined += 1;
                        }
                    }
                    failed_reads.insert(item.key);
                }
            }
        }

        let read_keys: Vec<String> = read_files.iter().map(|(key, _)| key.clone()).collect();
        scope.files.extend(read_files);
        // Files unchanged for `COLD_AFTER_SECS` and not read now go cold. A
        // file waiting for its full read keeps the share that read replaces.
        let cold_before = run.now.unix_timestamp() - COLD_AFTER_SECS;
        let read_now: BTreeSet<&str> = read_keys.iter().map(String::as_str).collect();
        let mut compacted = 0;
        // Checkpoints follow their pins: a file forgotten by the pins is gone.
        // A pin with no scope (rebuilt pins that lost it) is pinned here again,
        // never dropped.
        let mut repin = Vec::new();
        scope.files.retain(|key, checkpoint| {
            let Some(pin) = index.files.get(key) else {
                return false;
            };
            match pin.scope.as_deref() {
                Some(scope) if scope == scope_id => {}
                None => repin.push(key.clone()),
                Some(_) => return false,
            }
            if pin.last_seen == today {
                checkpoint.last_seen = today;
            }
            if pin.done {
                checkpoint.status = Status::Done;
            }
            checkpoint.prune(window.floor);
            let caught_up = read_now.contains(key.as_str()) && checkpoint.offset == checkpoint.size;
            if !checkpoint.parse.counts.is_empty() {
                let (receipts, _) =
                    ack.get_or_insert_with(|| window_upload::receipts(run, source, scope_id));
                let counts = &mut checkpoint.parse.counts;
                let unsent = index.gate.clear(counts, receipts, caught_up);
                if unsent > 0 {
                    stats.count("days_dropped_unsent", unsent);
                }
            }
            let can_settle = || {
                if pin.restart_at_end || failed_reads.contains(key) {
                    return false;
                }
                // Once quarantined, no more lines will be read from this file.
                pin.quarantined
                    || (checkpoint.offset == checkpoint.size
                        && pin.start == pin.size
                        && present
                            .get(key)
                            .is_none_or(|file| file.size <= checkpoint.offset))
            };
            if checkpoint.mtime.0 < cold_before
                && !read_now.contains(key.as_str())
                && !pin.waiting
                && (checkpoint
                    .parse
                    .counts
                    .last()
                    .and_then(window_upload::Record::pending_day)
                    .is_none()
                    || can_settle())
                && checkpoint.compact_idle(generation, run.now.unix_timestamp())
            {
                compacted += 1;
            }
            if checkpoint
                .parse
                .counts
                .iter()
                .any(|r| r.changed(generation))
            {
                changes.insert(id);
            }
            true
        });
        stats.cold_compacted += compacted;
        for key in repin {
            if let Some(pin) = index.files.get_mut(&key) {
                pin.scope = Some(scope_id.to_string());
            }
        }
        for key in read_keys {
            if let (Some(checkpoint), Some(old)) = (scope.files.get(&key), index.files.get(&key)) {
                let mut pin = old.clone();
                pin.resume_from(checkpoint);
                pin.restart_at_end = false;
                pin.failures = 0;
                updates.push((key, pin));
            }
        }
        crate::start_token_meter::assert_no_meter("composition shard save");
        let Ok(json) = scope.save_shard(&path, id, generation, stats.shard_write(false)) else {
            stats.scopes_failed += 1;
            return None;
        };
        if prior.is_some() && changes.contains(&id) && handed.reserve(&scope.files, json) {
            saved.push((
                id,
                scope.shards[&id].clone(),
                std::mem::take(&mut scope.files),
            ));
        }
        scope.files.clear();
    }
    update_members(&mut scope.file_sessions, removed, added, window.floor);
    scope.agg.prune(window);
    // Every checkpoint commit advances generation, even when all new lines
    // were intentionally skipped. Generation names must never be overwritten.
    scope.generation = generation;

    #[cfg(test)]
    if tests::fail_scope_commit() {
        stats.scopes_failed += 1;
        return None;
    }
    // Held until the scope is published, so a logout or switch waits for it.
    let _fence = index
        .gate
        .fence_commit(run, source, &mut scope, &path, generation, prior, stats)?;
    if run.roster.as_ref().is_some_and(|r| !r.current()) {
        stats.cut = true;
        return None;
    }
    if save_scope(&path, source, &scope, &mut stats.state_bytes).is_err() {
        stats.scopes_failed += 1;
        return None;
    }
    // Writing streams the scope to the file.
    stats.peak_accounted_bytes = stats.peak_accounted_bytes.max(scope.accounted_bytes());
    if !verify_commit(&path, source, &scope) {
        // Leave failed state for counted quarantine on the next run.
        stats.scopes_failed += 1;
        return None;
    }
    if !index.scope_generations.contains_key(scope_id) {
        initialize_marker(run, source, index, scope_id, generation, stats);
    }
    if !changes.is_empty() {
        if index.owed_windows.insert(scope_id.to_owned()) {
            index.owed_shards.insert(scope_id.to_owned(), changes);
        } else if let Some(owed) = index.owed_shards.get_mut(scope_id)
            && !owed.is_empty()
        {
            // Missing or empty coverage still requires a complete scan.
            owed.extend(changes);
        }
    }
    stats.scopes_committed += 1;
    scope.clean_shards(&path);
    index.quarantined_scopes.remove(scope_id);
    for (key, pin) in updates {
        index.files.insert(key, pin);
    }
    index
        .scope_generations
        .insert(scope_id.to_owned(), generation);
    handed.keep(scope_id, saved);
    // The receipts read here serve this pass's upload and send unless their
    // file changes first.
    if let Some((receipts, Some(stamp))) = ack {
        handed.keep_ack(scope_id, stamp, receipts);
    }
    Some(scope)
}

fn clear_scope_tracking(index: &mut Index, scope_id: &str) {
    index.scope_generations.remove(scope_id);
    index.initializing_windows.remove(scope_id);
    index.owed_windows.remove(scope_id);
    index.owed_shards.remove(scope_id);
    index.window_masks.remove(scope_id);
}

/// Persist a reset decision before moving state; never read quarantined history.
fn quarantine_scope(
    run: &Run,
    source: Source,
    scope_id: &str,
    path: &Path,
    index: &mut Index,
    today: Day,
    stats: &mut SourceStats,
) {
    let label = format!(
        "{}-{}",
        scope_file_stem(source, scope_id),
        run.now.unix_timestamp()
    );
    // Persist the stop decision independently of the index, before moving
    // the last state artifacts out of the scope directory.
    let marked = write_json(
        &scope_quarantine_marker(&run.state_dir, source, scope_id),
        &today,
    )
    .inspect(|bytes| stats.state_bytes += bytes);
    if marked.is_err() || set_scope_aside(run, source, scope_id, path, &label, stats).is_err() {
        stats.scopes_failed += 1;
    }
    for pin in index
        .files
        .values_mut()
        .filter(|pin| pin.scope.as_deref() == Some(scope_id))
    {
        pin.restart_at_end = true;
        pin.waiting = false;
    }
    stats.files_quarantined += index
        .files
        .values()
        .filter(|pin| pin.scope.as_deref() == Some(scope_id))
        .count() as u64;
    index.quarantined_scopes.insert(scope_id.to_string(), today);
    clear_scope_tracking(index, scope_id);
    stats.scopes_quarantined += 1;
}

/// Move a folder's saved state aside. A start its receipt names stays.
fn set_scope_aside(
    run: &Run,
    source: Source,
    scope_id: &str,
    path: &Path,
    label: &str,
    stats: &mut SourceStats,
) -> std::io::Result<()> {
    let receipt = super::upload::ack_path(&run.state_dir, source, scope_id);
    let kept = keep_start(&receipt, stats)?;
    let mut files = scope_files(path);
    files.retain(|file| !kept || *file != receipt);
    set_aside(&run.state_dir, label, &files)
}

fn scope_quarantine_marker(state_dir: &Path, source: Source, scope_id: &str) -> PathBuf {
    state_dir
        .join("quarantined-scopes")
        .join(format!("{}.json", scope_file_stem(source, scope_id)))
}

enum Outcome {
    Read(Box<Checkpoint>),
    Waiting,
    OpenFailed,
}

/// A read failed: nothing it read counts, and the file keeps its last
/// checkpoint.
struct ReadFailed;

/// Replay suspects a full re-read found move to `replay_suspect_reread`:
/// only suspects in newly appended bytes are new events.
fn settle_replays(stats: &mut SourceStats, mode: Mode, before: u64) {
    if mode == Mode::Full {
        let found = stats.lines.replay_suspect_requests - before;
        stats.lines.replay_suspect_requests = before;
        stats.replay_suspect_reread += found;
    }
}

/// A new checkpoint's `created`: the file's birth, or its first sight when
/// earlier (or its birth is unknown).
fn created_at(born: Option<i64>, first_seen: i64) -> i64 {
    match (born, first_seen) {
        (Some(born), first_seen) if first_seen > 0 => born.min(first_seen),
        (Some(born), _) => born,
        (None, first_seen) => first_seen,
    }
}

#[expect(clippy::too_many_arguments, reason = "11 args; no options struct yet")]
fn read_file(
    run: &mut Run,
    source: Source,
    scope: &mut Scope,
    item: &Work,
    pin_start: u64,
    first_seen: i64,
    window: Window,
    generation: u64,
    names: &mut GitRootCache,
    held: usize,
    stats: &mut SourceStats,
    index: &mut Index,
) -> Result<Option<Outcome>, ReadFailed> {
    #[cfg(test)]
    tests::before_open(&item.found.path);
    let opened = File::open(&item.found.path)
        .and_then(|file| Ok((file.metadata()?, file.try_clone()?, file)));
    let Ok((metadata, reader_file, file)) = opened else {
        stats.scan_errors += 1;
        return Ok(Some(Outcome::OpenFailed));
    };
    let compressed = item.found.compressed();
    let identity = file_identity(&metadata);
    let file_stamp = stamp(&metadata);
    let history_end = item.found.history;
    let size = if compressed {
        if identity != item.found.identity || file_stamp != item.found.stamp {
            stats.count("compressed_mismatch", 1);
            return Ok(None);
        }
        item.found.size
    } else {
        if history_end.is_some_and(|end| identity != item.found.identity || metadata.len() < end) {
            return Ok(None);
        }
        metadata.len()
    };
    // The scope keeps this checkpoint until the read succeeds.
    let mut existing = scope.files.get(&item.key).cloned();
    let mut mode = item.mode;
    if mode == Mode::RestartAtEnd {
        stats.checkpoint_restarts += 1;
    }
    let mut reserved = item.reserved;
    if let Some(checkpoint) = existing
        .as_mut()
        .filter(|checkpoint| !checkpoint.ids_known())
    {
        // Ids this build does not know (from another build): only this
        // checkpoint restarts at its end. What it counted stays in the totals
        // and, like a cold file's share, can never be replaced, so a later
        // rewrite never adds it twice.
        if mode != Mode::RestartAtEnd {
            stats.checkpoint_restarts += 1;
        }
        checkpoint.compact(generation);
        if mode == Mode::Full {
            if let Some(size) = reserved.take() {
                cancel_grant(run, source, size);
            }
        }
        mode = Mode::RestartAtEnd;
    }
    if !compressed && mode == Mode::Forward {
        if let Some(checkpoint) = &existing {
            let rewritten = size < checkpoint.offset || !fingerprints_match(&file, checkpoint);
            if rewritten && checkpoint.cold.is_some() {
                stats.cold_restarted += 1;
                mode = Mode::RestartAtEnd;
            } else if rewritten {
                // Repair, not recovery: a file rewritten in place is read
                // again from its start within the daily repair budget
                // (counted in `bytes_repair`), and the read replaces the
                // file's own share. Cold files and reset state never take
                // this path.
                mode = grant(run, stats, source, size);
                if mode == Mode::Forward {
                    return Ok(Some(Outcome::Waiting));
                }
                reserved = Some(size);
            }
        }
    }
    // A cold file's share of the totals is gone, so a full read could not
    // replace it: it restarts at its end instead.
    if mode == Mode::Full
        && existing
            .as_ref()
            .is_some_and(|checkpoint| checkpoint.cold.is_some())
    {
        stats.cold_restarted += 1;
        mode = Mode::RestartAtEnd;
    }
    // A full read stops at its granted end; later appends are read forward
    // by the next run.
    let end_at = match (mode, reserved) {
        (Mode::Full, Some(reserved)) => reserved.min(size),
        _ => size,
    };
    let created = existing.as_ref().map_or_else(
        || created_at(item.found.born, first_seen),
        |checkpoint| checkpoint.created,
    );
    let mut old_share = None;
    let restart_state = (mode == Mode::RestartAtEnd)
        .then(|| existing.as_ref().map(|old| old.parse.restart_state()))
        .flatten();
    let cold = existing
        .as_ref()
        .and_then(|checkpoint| checkpoint.cold.clone());
    let first_read = if history_end == Some(0) {
        Some(window_upload::FirstRead::Born(
            item.found.birth * 1_000_000_000,
        ))
    } else {
        window_upload::first_read(&metadata, history_end.is_some()).filter(|_| existing.is_none())
    };
    let (mut checkpoint, mut state) = match (mode, existing) {
        (Mode::Forward, Some(checkpoint)) => {
            // Checked above: a checkpoint whose state does not load is
            // read again in full.
            let state = checkpoint.parse.clone().into_state().ok_or(ReadFailed)?;
            (checkpoint, state)
        }
        (mode, existing) => {
            let offset = match mode {
                Mode::Full => 0,
                Mode::RestartAtEnd => size,
                Mode::Forward if history_end.is_some() => 0,
                Mode::Forward => pin_start.min(size),
            };
            let mut history = None;
            let mut contribution = StoredContribution::default();
            if let Some(old) = existing {
                if matches!(mode, Mode::Full) {
                    // Replaced once the read succeeds (the days still in the
                    // window; older days stay in all-history totals).
                    history = Some(old.parse);
                    let mut share = old.contribution;
                    share.prune(window.floor);
                    old_share = share.into_share();
                } else {
                    contribution = old.contribution;
                }
            }
            if mode == Mode::Forward && offset == 0 {
                stats.new_files += 1;
            }
            let (mut state, head_bytes) = match restart_state {
                Some(state) => (state, 0),
                None if history_end.is_some() => {
                    super::new_parse_state_before(source, &item.found.path, run.deadline)
                        .map_err(|_| ReadFailed)?
                }
                None => new_parse_state(source, &item.found.path, offset),
            };
            if let Some(old) = history {
                old.carry_counts(&mut state);
            }
            stats.bytes_head += head_bytes;
            (
                Checkpoint {
                    path: String::new(),
                    dev: 0,
                    ino: 0,
                    created,
                    offset,
                    head: Default::default(),
                    tail: Default::default(),
                    size: 0,
                    mtime: (0, 0),
                    parser_version: PARSER_VERSION.to_string(),
                    status: Status::Live,
                    parse: StoredParse::default(),
                    contribution,
                    last_seen: window.today,
                    cold,
                },
                state,
            )
        }
    };

    if history_end.is_some()
        && run
            .start_verdicts
            .lookup(source.label(), &state.session, run.now.unix_timestamp())
            .is_none()
    {
        return Ok(None);
    }
    index
        .begin_counts(
            &mut state,
            mode,
            checkpoint.offset,
            end_at,
            first_read,
            generation,
            (run.now.unix_timestamp_nanos() / 1_000_000) as u64,
        )
        .map_err(|_| ReadFailed)?;
    // A copied reply can precede birth by milliseconds. Keep an earlier
    // checkpoint time if a replacement file has a later birth second.
    state.own_from = Some(
        metadata
            .created()
            .ok()
            .and_then(|birth| birth.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|age| i64::try_from(age.as_millis()).ok())
            .filter(|ms| ms.div_euclid(1000) <= checkpoint.created)
            .unwrap_or_else(|| checkpoint.created.saturating_mul(1000)),
    );
    state.start_measured =
        run.start_verdicts
            .get(source.label(), &state.session, run.now.unix_timestamp())
            == crate::snapshots::StartVerdict::Measured;
    let mut contribution = std::mem::take(&mut checkpoint.contribution)
        .into_share()
        .unwrap_or_default();
    let mut delta = Aggregate::default();
    let before = stats.lines;
    let deadline = run.deadline;
    #[cfg(test)]
    let deadline = tests::read_deadline(&item.found.path, deadline);
    let mut failed = |error| {
        item.found.read_error(stats, &error);
        ReadFailed
    };
    let mut reader =
        LineReader::with_buffer(reader_file, checkpoint.offset, end_at, compressed, false)
            .map_err(&mut failed)?;
    while reader.position() < checkpoint.offset {
        if Instant::now() >= deadline {
            stats.count("compressed_cut", 1);
            return Ok(None);
        }
        if reader.next_event().map_err(&mut failed)?.is_none() {
            break;
        }
    }
    if compressed
        && checkpoint.offset > 0
        && (reader.position() != checkpoint.offset
            || reader.samples() != Some((checkpoint.head, checkpoint.tail)))
    {
        stats.count("compressed_mismatch", 1);
        if let Some(pin) = index.files.get_mut(&item.key) {
            pin.settle(&item.found, true);
        }
        return Ok(None);
    }
    let mut out = LineSink {
        replay: Default::default(),
        place: None,
        replay_seed: (index.gate.counting() && !state.counts.is_empty())
            .then_some((&file, &mut stats.bytes_head)),
        sink: super::aggregate::Sink {
            base: &scope.agg,
            agg: &mut delta,
            contribution: &mut contribution,
            // A first read keeps daily totals inside the import window.
            window: history_end.map_or(window, |_| {
                let days = if compressed {
                    ARCHIVE_DAYS as i32
                } else {
                    crate::snapshots::FIRST_READ_WINDOW_DAYS as i32
                };
                window.starting(window.today + 1 - days)
            }),
            generation,
        },
        // Without a birth time (available on APFS), older Claude lines may count only as residency.
        copied_before: Some(checkpoint.created - COPIED_SLACK_SECS),
        fallback_day: window.today,
        stats: &mut stats.lines,
        names: if scope.scope_id == *super::OTHER_FOLDERS {
            Names::Withheld
        } else {
            Names::Resolve {
                cache: names,
                repository_hash: scope.info.identity.repository_hash.as_deref(),
            }
        },
    };
    let end = match read_from(
        &file,
        &mut reader,
        end_at,
        source,
        &mut state,
        &mut out,
        deadline,
    ) {
        Ok(end) => end,
        Err(failed) => {
            item.found.read_error(stats, &failed.error);
            // The retry reads these lines again and counts them then.
            stats.lines.replay_suspect_requests = before.replay_suspect_requests;
            stats.scan_errors += 1;
            stats.bytes_failed += failed.bytes;
            return Err(ReadFailed);
        }
    };
    if let Some(required) = history_end.filter(|_| !compressed) {
        // Only a complete prefix can hand off to forward reading. A partial
        // line beyond the original boundary can wait for the next pass.
        if end.cut
            || end.offset < required
            || (out.stats.bad_lines > before.bad_lines && out.stats.lines == before.lines)
            || !fs::metadata(&item.found.path)
                .is_ok_and(|m| file_identity(&m) == identity && m.len() >= required)
        {
            stats.cut |= end.cut;
            stats.lines.replay_suspect_requests = before.replay_suspect_requests;
            stats.bytes_failed += end.bytes;
            return Ok(None);
        }
    }
    out.sink.session_start(&state.session, state.min_ts);
    settle_replays(stats, mode, before.replay_suspect_requests);
    #[cfg(test)]
    if tests::fail_read(&item.found.path) {
        stats.bytes_failed += end.bytes;
        return Err(ReadFailed);
    }
    checkpoint.status = Status::Live;
    let (head, tail) = if let Some(samples) = reader.samples() {
        let unpacked = if end.cut { end.offset } else { size };
        stats.count("compressed_bytes", unpacked as usize);
        if end.cut || Instant::now() >= deadline {
            stats.count("compressed_cut", 1);
            return Ok(None);
        }
        if !fs::metadata(&item.found.path).is_ok_and(|m| {
            file_identity(&m) == identity && stamp(&m) == file_stamp && m.len() == metadata.len()
        }) {
            stats.count("compressed_mismatch", 1);
            return Ok(None);
        }
        let head = samples.0;
        let other = |key: &String, saved| key != &item.key && saved == head;
        if head.len == 0
            || index.starts.contains(&head)
            || index.files.iter().any(|(k, p)| other(k, p.head))
            || scope.files.iter().any(|(k, c)| other(k, c.head))
        {
            stats.count("compressed_held", 1);
            if let Some(pin) = index.files.get_mut(&item.key) {
                pin.settle(&item.found, false);
            }
            return Ok(None);
        }
        index.starts.push(head);
        checkpoint.status = Status::Done;
        stats.count("compressed_read", 1);
        samples
    } else if let Ok(pair) = fingerprints(&file, end.offset) {
        pair
    } else {
        stats.scan_errors += 1;
        stats.bytes_failed += end.bytes;
        return Err(ReadFailed);
    };
    // `held`: the scope's checkpoints and totals as loaded.
    stats.peak_accounted_bytes = stats
        .peak_accounted_bytes
        .max(held + end.buffer_bytes + state.accounted_bytes() + delta.accounted_bytes());
    // The read succeeded: only now does it change the scope's totals.
    if let Some(old) = old_share {
        scope.agg.subtract(&old, generation);
    }
    scope.agg.merge(delta);
    match mode {
        Mode::Full => {
            stats.files_read += 1;
            stats.bytes_repair += end.bytes;
        }
        Mode::Forward | Mode::RestartAtEnd => {
            stats.files_read += 1;
            stats.bytes_new += end.bytes;
        }
    }
    stats.cut |= end.cut;
    state.open.retain(|(day, _, _)| *day >= window.floor);
    if window_upload::finish(&mut state.counts, generation, false) && mode == Mode::Forward {
        stats.session_writes.counted_bytes += end.offset.saturating_sub(checkpoint.offset);
    }
    if let Some(r) = state.counts.last_mut() {
        r.through = r.through.max(end.offset);
    }
    checkpoint.offset = end.offset;
    checkpoint.head = head;
    checkpoint.tail = tail;
    checkpoint.size = size;
    checkpoint.mtime = file_stamp;
    checkpoint.dev = identity.0;
    checkpoint.ino = identity.1;
    checkpoint.path = item.found.plain();
    checkpoint.last_seen = window.today;
    checkpoint.parse = StoredParse::from_state(&state);
    checkpoint.contribution = StoredContribution::from_share(&contribution);
    if mode == Mode::RestartAtEnd {
        checkpoint.compact(generation);
    }
    Ok(Some(Outcome::Read(Box::new(checkpoint))))
}

/// A new or fallen-back scope: drop the upload acknowledgment so every day
/// it holds is sent. A start it names stays.
fn forget_upload(
    run: &Run,
    source: Source,
    scope_id: &str,
    stats: &mut SourceStats,
) -> std::io::Result<()> {
    let receipt = super::upload::ack_path(&run.state_dir, source, scope_id);
    if !keep_start(&receipt, stats)? {
        let _ = fs::remove_file(receipt);
    }
    Ok(())
}

/// The folder of this receipt starts over. A receipt that names a start stays,
/// so that a lost start still shows, with nothing received by it: `true`. Any
/// other, also one that cannot be read, is the caller's to remove. After an
/// error it still counts the old days as received, so the folder must wait.
fn keep_start(receipt: &Path, stats: &mut SourceStats) -> std::io::Result<bool> {
    let saved = super::upload::UploadAck::load(receipt).ok().flatten();
    let Some(ack) = saved.filter(super::upload::UploadAck::names_start) else {
        return Ok(false);
    };
    // Not saved again when it already holds nothing.
    if ack.generation != 0 || !ack.windows.is_empty() {
        let start = super::upload::UploadAck {
            destination: ack.destination,
            ..Default::default()
        };
        stats.record_ack(window_upload::save_receipts(&start, receipt)?);
    }
    Ok(true)
}

fn count_upload(source: Source, result: UploadResult, stats: &mut SourceStats) {
    stats.record_ack(result.ack);
    match result.outcome {
        UploadOutcome::Uploaded => {
            stats.uploaded += 1;
            let receipt = result.receipt.unwrap_or_default();
            stats.upload_payload_bytes += receipt.payload_bytes;
            stats.upload_rows_written += receipt.rows_written.unwrap_or(0);
            // One line per upload: request size and the rows the server
            // wrote for it (absent when the response did not say).
            eprintln!(
                "context_composition_v2_upload source={} payload_bytes={} daily_rollup_rows_written={}",
                source.label(),
                receipt.payload_bytes,
                receipt
                    .rows_written
                    .map_or_else(|| "unknown".to_string(), |rows| rows.to_string()),
            );
        }
        UploadOutcome::Unchanged => stats.upload_unchanged += 1,
        UploadOutcome::Failed => stats.upload_failed += 1,
    }
    if result.start_lost {
        stats.count("uploads_start_lost", 1);
    }
    if result.receipt_unread {
        stats.receipt_unread = true;
        stats.count("receipt_unread", 1);
    }
    // Only a start whose first day has come leaves a folder out this way: before
    // that day, and with an unclear start, no folder is looked at.
    stats.upload_left_no_day += u64::from(result.left_no_day);
    stats.upload_dropped_non_v2 += result.dropped_non_v2;
    stats.upload_dropped_unsafe += result.dropped_unsafe;
}

/// Scopes not read in this run: retry an unacknowledged change, or refresh
/// a week-old upload. A scope no pin named for `KEEP_DAYS` is left alone.
/// Whether the scopes were looked at: not before the start's first day.
fn upload_other_scopes(
    run: &Run,
    source: Source,
    index: &mut Index,
    done: &BTreeSet<String>,
    target: &mut UploadTarget,
    window: Window,
    stats: &mut SourceStats,
) -> bool {
    // Until the start's first day, and in a pass that waits, each folder's
    // receipt only remembers the start.
    let waits = target.uploader.daily_names() == DailyNames::Wait
        || target.start.is_some_and(|first| first > window.today);
    if target.start.map_or(waits, |first| first == Day::MAX) {
        return false;
    }
    for (scope_id, generation) in index.scope_generations.clone() {
        let scope_id = &scope_id;
        if done.contains(scope_id)
            || scope_retired(index, scope_id, window.today)
            || index.quarantined_scopes.contains_key(scope_id)
        {
            continue;
        }
        let ack_path = super::upload::ack_path(&run.state_dir, source, scope_id);
        let Ok(saved) = super::upload::UploadAck::load(&ack_path) else {
            count_upload(source, UploadResult::unread(), stats);
            continue;
        };
        if target.start_lost(saved.as_ref()) {
            // Not loaded: it waits for a new sign-in.
            stats.count("uploads_start_lost", 1);
            continue;
        }
        if waits {
            let begun = target.start_to_remember(saved.as_ref());
            if let Some(Ok(write)) = begun.map(|ack| ack.save(&ack_path)) {
                stats.record_ack(write);
            }
            continue;
        }
        let ack = saved.filter(|ack| ack.destination == target.receipt_key());
        let due = ack.as_ref().map_or(true, |ack| {
            ack.generation < generation
                || ack.upload_shape_changed(target)
                || run.now.unix_timestamp() - ack.posted_at >= super::UPLOAD_STALENESS_SECS
        });
        if !due {
            continue;
        }
        let path = scope_path(&run.state_dir, source, scope_id);
        // An upload is built from the totals, whose hash `load_scope`
        // checks; shards are checked when a read first loads them.
        let loaded = load_scope(&path, source, scope_id);
        let mut scope = match loaded {
            Ok(Some(scope)) => scope,
            _ => {
                stats.bad_state += 1;
                quarantine_scope(run, source, scope_id, &path, index, window.today, stats);
                continue;
            }
        };
        scope.agg.prune(window);
        crate::start_token_meter::assert_no_meter("composition upload");
        let result = upload_checked(
            &run.state_dir,
            source,
            &scope,
            target,
            run.now,
            window,
            run.roster.as_ref(),
            Some((run, &index.gate)),
            None,
        );
        count_upload(source, result, stats);
    }
    !waits
}
