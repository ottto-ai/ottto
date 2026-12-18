//! Forward-only session-day accounting, consent fences and receipt decisions.
use super::checkpoint::{install_path, read_json, write_json, Index, InstallRecord, ParseState};
use super::file::{LineSink, Source};
use super::harvest::{state_dir, Mode, Run, SourceStats};
use super::scope::{scope_path, Scope, ScopeInfo, ShardRef};
use super::upload::{ack_path, plain_session_id, UploadAck, UploadTarget};
use crate::context_counter::{DaySums, Window};
use crate::snapshot_client::{gzip, relay_sent, relay_token_upload_response, SnapshotApiClient};
use crate::upload_policy::withheld_window_tool;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::{to_raw_value, RawValue};
use std::{collections::BTreeMap, fs::File, path::Path};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Hint {
    destination: String,
    labels: bool,
    changed: Option<String>,
    at: i64,
    folders: bool,
}

fn destination() -> Result<Option<String>> {
    let a = ottto_core::FileAccountStore::default().load()?;
    let api = crate::snapshot_sync::snapshot_api_base_url()?;
    Ok(a.organization
        .zip(a.user)
        .map(|(o, u)| crate::context_footprint::sha256_hex(&[&o.id, &u.id, &api])))
}

pub(super) fn binding_current(
    device: Option<&ottto_core::LocalDeviceBinding>,
    expected: &str,
) -> bool {
    let same_account =
        expected.is_empty() || destination().ok().flatten().as_deref() == Some(expected);
    same_account
        && ottto_core::FileDeviceStore::default()
            .load()
            .is_ok_and(|current| current.as_ref() == device && current.is_some())
}

impl Hint {
    fn same_counting(&self, other: &Self) -> bool {
        self.destination == other.destination
            && self.labels == other.labels
            && self.changed == other.changed
    }

    pub(super) fn live(h: crate::snapshot_client::ActivityHintResponse) -> Option<Self> {
        if !h.context_footprint_harvest_enabled || !h.session_days? {
            return Some(Self::default());
        }
        let at = OffsetDateTime::parse(&h.server_time, &Rfc3339).ok()?;
        Some(Self {
            destination: destination().ok()??,
            labels: crate::upload_policy::SnapshotUploadPolicy::from_hint(&h).names(),
            changed: h.window_counts_changed_at,
            at: at.unix_timestamp_nanos().try_into().ok()?,
            folders: h.config_root_enabled,
        })
    }
}

// The small installation index is independent of the worker's pending pin writes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Gate {
    pub(super) epoch: u64,
    current: Hint,
    // Only the current destination can be confirmed. Changing it starts a new epoch.
    #[serde(default)]
    confirmed: bool,
    since_nanos: i64,
    latest: BTreeMap<String, i64>,
    erased_through: BTreeMap<String, u64>,
    erased_all_through: u64,
    checked_at: i64,
    #[serde(skip)]
    fresh_hint: bool,
}

fn lock(dir: &Path) -> Result<File> {
    let file = File::open(dir)?;
    file.lock()?;
    Ok(file)
}

const MAX_HINT_AGE_SECS: i64 = 6 * 60 * 60;

pub(crate) fn window_credential_change(erase: bool) -> Option<File> {
    let dir = state_dir(&ottto_core::default_support_dir());
    credential_change(&dir, erase, false, destination)
}

pub(crate) fn finish_window_switch() -> Option<File> {
    let dir = state_dir(&ottto_core::default_support_dir());
    credential_change(&dir, false, true, destination)
}

// Keep the guard through the local binding replacement. A missing destination on
// logout is ambiguous, so cover all accounts in that case.
fn credential_change(
    dir: &Path,
    erase: bool,
    resumed_only: bool,
    destination: impl FnOnce() -> Result<Option<String>>,
) -> Option<File> {
    let Ok(guard) = super::checkpoint::create_dir_durable(dir)
        .map_err(anyhow::Error::from)
        .and_then(|()| lock(dir))
    else {
        eprintln!("session_days credential_fence_failed=1");
        return None;
    };
    let dest = if erase {
        destination().ok().flatten()
    } else {
        None
    };
    for source in [Source::Claude, Source::Codex] {
        let path = install_path(dir, source.label());
        let mut epoch = 0;
        match read_json::<InstallRecord>(&path) {
            Ok(None) => continue,
            Ok(Some(mut saved)) => {
                let gate = &mut saved.gate;
                if resumed_only && !gate.counting() {
                    continue;
                }
                epoch = gate.epoch;
                if erase {
                    if let Some(id) = &dest {
                        gate.erased_through.insert(id.clone(), epoch);
                    } else {
                        gate.erased_all_through = epoch;
                    }
                }
                gate.credential_change();
                if write_json(&path, &saved).is_ok() {
                    continue;
                }
            }
            Err(()) => {}
        }
        if write_json(&path, &recovered_install(epoch)).is_err() {
            eprintln!("session_days credential_fence_failed=1");
        }
    }
    Some(guard)
}

fn recovered_install(epoch: u64) -> InstallRecord {
    // Leave the ordinary incrementing range on loss of the epoch counter.
    let boundary = epoch.max(OffsetDateTime::now_utc().unix_timestamp_nanos() as u64);
    InstallRecord {
        schema: super::STATE_SCHEMA,
        gate: Gate {
            epoch: boundary.saturating_add(1),
            erased_all_through: boundary,
            ..Default::default()
        },
        ..Default::default()
    }
}

pub(super) fn install(dir: &Path, source: Source, cutoff: i64, reset: bool) -> Result<u64> {
    super::checkpoint::create_dir_durable(dir)?;
    let _guard = lock(dir)?;
    let path = install_path(dir, source.label());
    let mut saved = match read_json::<InstallRecord>(&path) {
        Ok(Some(saved)) => saved,
        Ok(None) if !reset => InstallRecord::default(),
        _ => recovered_install(0),
    };
    saved.schema = super::STATE_SCHEMA;
    saved.cutoff = cutoff;
    Ok(if reset {
        write_json(&path, &saved)?
    } else {
        super::checkpoint::write_packed(&path, &saved)?
    })
}

// The marker distinguishes a lost manifest from uncommitted shards.
// It subsequently doubles as a high water mark for projected revisions.
pub(super) fn mark_committed(path: &Path, generation: u64, stats: &mut SourceStats) -> bool {
    let committed = path.with_extension("committed");
    if !committed.is_file() {
        match write_json(&committed, &generation) {
            Ok(bytes) => stats.state_bytes += bytes,
            Err(_) => {
                stats.scopes_failed += 1;
                return false;
            }
        }
    }
    true
}

impl Gate {
    pub(super) fn disable(run: &Run, source: Source) {
        let mut stats = SourceStats::default();
        Gate::refresh(
            run,
            source,
            Some(Default::default()),
            None,
            None,
            &mut stats,
        );
        if stats.state_bytes > 0 {
            eprintln!("session_days disabled=1 state_bytes={}", stats.state_bytes);
        }
    }

    pub(super) fn counting(&self) -> bool {
        !self.current.destination.is_empty()
    }

    fn active(&self) -> bool {
        self.counting()
            && self
                .latest
                .get(&self.current.destination)
                .is_some_and(|at| self.current.at >= *at)
    }

    fn recent(&self) -> bool {
        let age = OffsetDateTime::now_utc()
            .unix_timestamp()
            .saturating_sub(self.checked_at);
        (0..=MAX_HINT_AGE_SECS).contains(&age)
    }

    fn credential_change(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        self.confirmed = false;
        self.current = Hint::default();
    }

    fn observe(&mut self, h: Hint, now: i64) {
        if !h.same_counting(&self.current) {
            self.confirmed = false;
            self.epoch = self.epoch.saturating_add(1);
            self.since_nanos = now;
        }
        if !h.destination.is_empty() {
            let latest = self.latest.entry(h.destination.clone()).or_default();
            if h.at < *latest {
                self.confirmed = false;
            }
            *latest = (*latest).max(h.at);
        }
        self.current = h;
        self.checked_at = now / 1_000_000_000;
        self.fresh_hint = true;
    }

    // The index is saved at pass end anyway. Keep the newest successful
    // observation there without rewriting the install file on every GET.
    fn restore_check(&mut self, check: &mut Option<(u64, i64)>) {
        if self.counting() {
            if !self.fresh_hint
                && let Some((epoch, at)) = *check
                && epoch == self.epoch
            {
                self.checked_at = self.checked_at.max(at);
            }
            *check = Some((self.epoch, self.checked_at));
        }
    }

    pub(super) fn begin_pass(
        run: &Run,
        source: Source,
        mut target: Option<&mut UploadTarget>,
        check: &mut Option<(u64, i64)>,
        stats: &mut SourceStats,
    ) -> Self {
        let hint = target.as_mut().and_then(|t| t.uploader.window_hint());
        let Some(mut gate) = Self::refresh(run, source, hint, target.as_deref(), None, stats)
        else {
            return Self::default();
        };
        gate.restore_check(check);
        if let Some(target) = target {
            target.details_enabled &= !(gate.active() && gate.recent() && gate.confirmed);
        }
        gate
    }

    fn same_pass(&self, pass: &Self) -> bool {
        self.epoch == pass.epoch && self.current.same_counting(&pass.current)
    }

    fn locked(run: &Run, source: Source) -> Option<(InstallRecord, File)> {
        let guard = lock(&run.state_dir).ok()?;
        let saved = read_json(&install_path(&run.state_dir, source.label())).ok()??;
        Some((saved, guard))
    }

    // None means the GET failed. Only a decoded hint can withdraw consent.
    fn refresh(
        run: &Run,
        source: Source,
        hint: Option<Hint>,
        target: Option<&UploadTarget>,
        pass: Option<&Self>,
        stats: &mut SourceStats,
    ) -> Option<Self> {
        let (mut saved, _guard) = Self::locked(run, source)?;
        let gate = &mut saved.gate;
        let expected = hint.as_ref().unwrap_or(&gate.current);
        if pass.is_some_and(|p| !gate.same_pass(p))
            || target.is_some_and(|t| !t.uploader.binding_current(&expected.destination))
        {
            return None;
        }
        if let Some(hint) = hint {
            let before = (
                gate.epoch,
                gate.confirmed,
                gate.day(&hint.destination),
                gate.current.folders,
                gate.active(),
            );
            gate.observe(
                hint,
                OffsetDateTime::now_utc()
                    .unix_timestamp_nanos()
                    .try_into()
                    .ok()?,
            );
            if before
                != (
                    gate.epoch,
                    gate.confirmed,
                    gate.day(&gate.current.destination),
                    gate.current.folders,
                    gate.active(),
                )
            {
                stats.state_bytes +=
                    write_json(&install_path(&run.state_dir, source.label()), &saved).ok()?;
            }
        } else if let Some(pass) = pass {
            return Some(pass.clone());
        }
        Some(saved.gate)
    }

    pub(super) fn erase(&self, records: &mut Vec<Record>) {
        let before = records.len();
        records.retain(|r| {
            r.epoch > self.erased_all_through
                && self
                    .erased_through
                    .get(&r.destination)
                    .is_none_or(|n| r.epoch > *n)
        });
        if before > records.len() {
            eprintln!("session_days erased={}", before - records.len());
        }
    }
    fn day(&self, dest: &str) -> i32 {
        (self.latest.get(dest).copied().unwrap_or_default() / 86_400_000_000_000) as i32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Record {
    destination: String,
    epoch: u64,
    pub(super) through: u64,
    generation: u64,
    start: u64,
    session: Box<str>,
    agent: bool,
    withheld: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) next_model: Option<Box<str>>,
    window: Option<Box<Window>>,
    units: BTreeMap<i32, (u64, DaySums)>,
    floor: i32,
    #[serde(skip)]
    limit: Option<i32>,
}

pub(super) fn heap(records: &[Record]) -> usize {
    let mut bytes = std::mem::size_of_val(records);
    for r in records {
        bytes += r.next_model.as_deref().map_or(0, str::len);
        bytes += r.window.as_deref().map_or(0, Window::heap_bytes);
        bytes += r.units.values().map(|(_, s)| s.heap_bytes()).sum::<usize>();
    }
    bytes
}

fn generation(last: &mut u64, now: u64) -> Option<u64> {
    *last = now.max(last.checked_add(1)?);
    let random = getrandom::u64().ok()? >> 43;
    (*last < 1 << 42).then_some((*last << 21) | random)
}

pub(super) fn finish(records: &mut [Record], revision: u64, close: bool) -> bool {
    let Some(r) = records.last_mut() else {
        return false;
    };
    let Some(w) = &mut r.window else { return false };
    if close {
        w.close();
    } else {
        w.idle();
    }
    for mut sums in w.drain() {
        sums.day = sums.day.max(r.floor);
        let unit = r.units.entry(sums.day).or_default();
        unit.0 = revision;
        unit.1.day = sums.day;
        unit.1.merge(&sums);
    }
    if close {
        r.limit = None;
        r.window = None;
    }
    true
}

impl Record {
    pub(super) fn changed(&self, generation: u64) -> bool {
        self.units.values().any(|(rev, _)| *rev == generation)
    }
    pub(super) fn has_units(&self) -> bool {
        !self.units.is_empty()
    }
}

pub(super) fn birth_nanos(metadata: &std::fs::Metadata) -> Option<i64> {
    metadata
        .created()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos()
        .try_into()
        .ok()
}

impl Index {
    #[expect(
        clippy::too_many_arguments,
        reason = "checkpoint bounds and pass identity"
    )]
    pub(super) fn begin_counts(
        &mut self,
        s: &mut ParseState,
        mode: Mode,
        offset: u64,
        end: u64,
        born: Option<i64>,
        revision: u64,
        now: u64,
    ) {
        let gate = &self.gate;
        let records = &mut s.counts;
        let forward = mode == Mode::Forward && gate.counting();
        let fresh = records.is_empty()
            && offset == 0
            && gate.since_nanos > 0
            && born.is_some_and(|b| b >= gate.since_nanos);
        if !forward
            || !records.last().is_some_and(|r| {
                r.epoch == gate.epoch
                    && r.destination == gate.current.destination
                    && r.through == offset
            })
        {
            finish(records, revision, true);
            records.retain(|r| !r.units.is_empty());
            if !gate.counting() || !plain_session_id(&s.session) {
                return;
            }
            let Some(id) = generation(&mut self.last_window_ms, now) else {
                return;
            };
            let start = if forward && fresh { 0 } else { end };
            records.push(Record {
                destination: gate.current.destination.clone(),
                epoch: gate.epoch,
                through: start,
                generation: id,
                start,
                session: s.session.clone(),
                agent: s.agent_author,
                withheld: !gate.current.labels,
                next_model: None,
                window: (start == 0 && forward && fresh).then(Box::default),
                units: BTreeMap::new(),
                floor: 0,
                limit: None,
            });
            if !forward || !fresh {
                return;
            }
        }
        let r = records.last_mut().unwrap();
        // An empty repair has no additive boundary yet. Consume the first
        // regrowth without counting and wait for the next owned compaction.
        if r.start == 0 && r.window.is_none() {
            r.start = end;
            r.through = end;
            return;
        }
        let limit = gate.day(&r.destination) + 1;
        r.limit = Some(limit);
        if let Some(w) = &mut r.window {
            w.limit_day(limit);
        }
    }
}

impl LineSink<'_> {
    pub(super) fn counter_labels(&self, state: &ParseState) -> bool {
        let current = state.counts.last();
        current.is_some_and(|r| r.limit.is_some() && !r.withheld)
    }
    pub(super) fn counter<'a>(
        &mut self,
        state: &'a mut ParseState,
        copied: bool,
    ) -> Option<&'a mut Window> {
        let r = state.counts.last_mut()?;
        (!copied && r.limit.is_some()).then_some(())?;
        r.window.as_deref_mut()
    }
    pub(super) fn compacted(
        &mut self,
        state: &mut ParseState,
        copied: bool,
        input: Option<u64>,
        at: Option<i64>,
    ) {
        if let Some(w) = self.counter(state, copied) {
            w.compacted(input, at);
        } else if let Some(r) = state.counts.last_mut().filter(|_| !copied) {
            if let Some(limit) = r.limit {
                r.window.get_or_insert_with(Box::default).limit_day(limit);
            }
        }
    }
    pub(super) fn suspect_request(&mut self, state: &mut ParseState, copied: bool) {
        if let Some(w) = self.counter(state, copied) {
            w.suspect_request();
        }
    }
}

impl Gate {
    /// Restore only the counts from the previous immutable shards if local
    /// consent moved. Keep the lock through publication of the manifest.
    #[expect(clippy::too_many_arguments, reason = "one call site, all pass state")]
    pub(super) fn fence_commit(
        &self,
        run: &Run,
        source: Source,
        scope: &mut Scope,
        path: &Path,
        generation: u64,
        prior: Option<BTreeMap<u16, ShardRef>>,
        stats: &mut SourceStats,
    ) -> Option<Option<File>> {
        let Some(prior) = prior else {
            return Some(None);
        };
        #[cfg(test)]
        tests::before_commit(run, source);
        let (saved, guard) = Self::locked(run, source)?;
        if !saved.gate.same_pass(self) {
            let mut old = Scope::new(&scope.scope_id, scope.info.clone());
            old.shards = prior;
            for id in scope.shards.keys().copied().collect::<Vec<_>>() {
                if scope.shards[&id].generation != generation {
                    continue;
                }
                old.files.clear();
                old.load_shard(path, id).ok()?;
                scope.load_shard(path, id).ok()?;
                for (key, cp) in &mut scope.files {
                    cp.parse.counts = old
                        .files
                        .remove(key)
                        .map(|cp| cp.parse.counts)
                        .unwrap_or_default();
                    saved.gate.erase(&mut cp.parse.counts);
                }
                stats.state_bytes += scope.save_shard(path, id, generation).ok()?;
                scope.files.clear();
            }
        }
        Some(Some(guard))
    }
}

/// The model rule both sides apply: provider/model ids pass; anything shaped like a
/// path, a file name or an opaque id becomes an unknown model.
pub(super) fn model_id_ok(id: &str) -> bool {
    const ROOTS: [&str; 10] = [
        "users", "home", "tmp", "var", "private", "volumes", "opt", "etc", "mnt", "root",
    ];
    let segments: Vec<&str> = id.split('/').collect();
    let segment_ok = |s: &&str| {
        s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:@+-".contains(&b))
    };
    let hex_run = id
        .split(|c: char| !c.is_ascii_hexdigit())
        .any(|run| run.len() >= 16);
    let uuid = id
        .as_bytes()
        .windows(36)
        .any(|w| std::str::from_utf8(w).is_ok_and(crate::hex::is_uuid));
    let extension = segments
        .last()
        .and_then(|s| s.rsplit_once('.'))
        .is_some_and(|(_, e)| {
            super::file::FILE_TYPES
                .split_ascii_whitespace()
                .any(|t| t.eq_ignore_ascii_case(e))
        });
    (1..=128).contains(&id.len())
        && (1..=3).contains(&segments.len())
        && segments.iter().all(segment_ok)
        && id.bytes().any(|b| b.is_ascii_alphabetic())
        && !ROOTS.iter().any(|r| segments[0].eq_ignore_ascii_case(r))
        && !hex_run
        && !uuid
        && !extension
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Receipt {
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wire_revision: Option<u64>,
    answered: bool,
    invalid_build: Option<String>,
    withheld: bool,
    folder: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    frozen: Vec<Box<RawValue>>,
}

pub(super) fn receipts(run: &Run, source: Source, id: &str) -> UploadAck {
    read_json(&ack_path(&run.state_dir, source, id))
        .ok()
        .flatten()
        .unwrap_or_default()
}

impl Gate {
    pub(super) fn clear(&self, records: &mut [Record], ack: &UploadAck, caught_up: bool) {
        for r in records {
            let latest = r.units.keys().next_back().copied();
            let today = self.day(&r.destination);
            r.units.retain(|&day, (revision, _)| {
                let key = format!("{}/{}/{day}", r.destination, r.generation);
                let confirmed = ack
                    .windows
                    .get(&key)
                    .is_some_and(|a| a.answered && a.revision == *revision);
                if confirmed && day < today && (caught_up || latest > Some(day)) {
                    r.floor = r.floor.max(day + 1);
                    return false;
                }
                true
            });
        }
    }
}

impl Receipt {
    // Only complete revisions settle. A stale or expired revision is final
    // but is not evidence that the server has started serving these rows.
    fn answer(&mut self, results: &[Answer], pieces: usize, build: &str) -> bool {
        if results.len() != pieces || pieces == 0 {
            return false;
        }
        if results.contains(&Answer::Invalid) {
            self.invalid_build = Some(build.to_owned());
            return false;
        }
        self.answered = true;
        self.invalid_build = None;
        self.frozen.clear();
        results.iter().all(|answer| *answer == Answer::Accepted)
    }

    fn owed(&self, revision: u64, build: &str) -> bool {
        self.invalid_build.as_deref() != Some(build) && (!self.answered || revision > self.revision)
    }

    fn project(&self, sums: &DaySums) -> (DaySums, usize) {
        let mut sums = sums.clone();
        let mut hidden = 0;
        for (_, rows) in &mut sums.windows {
            for (_, model, _) in rows {
                if model.as_deref().is_some_and(|m| !model_id_ok(m)) {
                    *model = None;
                    hidden += 1;
                }
            }
        }
        let tool = |t: &str| -> Box<str> {
            if self.withheld {
                withheld_window_tool(t)
            } else {
                t
            }
            .into()
        };
        let rename = |k: &crate::context_counter::Key| {
            let mut key = k.clone();
            key.1 = key.1.as_deref().map(tool);
            key
        };
        let projected = sums.renamed(rename, tool);
        (projected, hidden)
    }
}

const PIECE_BYTES: usize = 640 * 1024;
const POST_BYTES: usize = 512_000;
const POST_UNITS: usize = 2_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Accepted,
    Final,
    Invalid,
}

fn answers(words: &[String], expected: usize) -> Option<Vec<Answer>> {
    if words.len() != expected {
        return None;
    }
    words
        .iter()
        .map(|word| match word.as_str() {
            "stored" | "replaced" | "duplicate" => Some(Answer::Accepted),
            "expired" | "stale" => Some(Answer::Final),
            "invalid" => Some(Answer::Invalid),
            _ => None,
        })
        .collect()
}

pub(super) enum Reply {
    Refused,
    Answers(Vec<String>),
}

pub(super) fn post(client: &SnapshotApiClient, token: &str, body: &[u8]) -> Result<Reply> {
    let encoded = gzip(body).ok_or_else(|| anyhow!("window compression failed"))?;
    let request = client
        .relay_token_post("/api/v1/context-composition/session-days", token)
        .set("Content-Type", "application/json")
        .set("Content-Encoding", "gzip");
    let sent = relay_sent(token, request.send_bytes(&encoded));
    if matches!(sent, Err(ureq::Error::Status(400 | 403 | 413, _))) {
        return Ok(Reply::Refused);
    }
    let reply = match relay_token_upload_response(sent, "session days") {
        Err(error) if error.is::<crate::snapshot_client::UploadRefused>() => {
            return Ok(Reply::Refused)
        }
        other => other?,
    };
    match reply["accepted"].as_bool() {
        Some(false) => Ok(Reply::Refused),
        Some(true) => Ok(Reply::Answers(Vec::deserialize(&reply["results"])?)),
        None => Err(anyhow!("missing session-day acceptance")),
    }
}

impl Receipt {
    fn freeze(&mut self, r: &Record, s: &DaySums, key: &str, info: &ScopeInfo) -> Result<usize> {
        let (s, hidden) = self.project(s);
        let file = crate::hex::sha256_lower(format!("ottto-session-day-file:{key}").as_bytes());
        let date = OffsetDateTime::from_unix_timestamp(i64::from(s.day) * 86400)?.date();
        let mut base = json!({
            "session_id": r.session,
            "day": date.to_string(),
            "file_key": &file[..32],
            "generation": r.generation,
            "start_offset": r.start,
            "revision": self.wire_revision.unwrap_or(self.revision),
            "workspace_hash": info.workspace_hash,
            "agent_thread": r.agent,
            "names_withheld": self.withheld,
            "rows": [],
            "piece": 0
        });
        if let Some(hash) = &info.identity.repository_hash {
            base["repository_hash"] = json!(hash);
        }
        if let Some(id) = &self.folder {
            base["config_root_id"] = json!(id);
        }
        let rows = s.wire_rows();
        let h = s.head;
        let values = json!({
            "requests": h[0],
            "unmeasured_requests": h[1],
            "windows_started": h[2],
            "start_input_sum": h[3],
            "compactions": h[4],
            "compaction_input_sum": h[5],
            "unplaced_tokens": h[6],
            "removed_tokens": h[7],
            "suspect_requests": h[8],
            "pieces": rows.len() + 1
        });
        let mut piece = base.clone();
        for (name, value) in values.as_object().unwrap() {
            piece[name] = value.clone();
        }
        if !s.tools.is_empty() {
            piece["tools"] = json!(s.tools);
        }
        let mut pieces = vec![piece];
        let mut size = pieces[0].to_string().len();
        anyhow::ensure!(size <= PIECE_BYTES);
        for row in rows {
            let row = json!(row);
            let bytes = row.to_string().len() + 1;
            let mut rows = pieces.last_mut().unwrap()["rows"].as_array_mut().unwrap();
            if size + bytes > PIECE_BYTES || rows.len() == 5000 {
                base["piece"] = json!(pieces.len());
                size = base.to_string().len();
                anyhow::ensure!(size + bytes <= PIECE_BYTES);
                pieces.push(base.clone());
                rows = pieces.last_mut().unwrap()["rows"].as_array_mut().unwrap();
            }
            size += bytes;
            rows.push(row);
        }
        pieces[0]["pieces"] = json!(pieces.len());
        self.frozen = pieces.iter().map(to_raw_value).collect::<Result<_, _>>()?;
        Ok(hidden)
    }
}

// Count the envelope once and commas only between units. A single large
// piece travels alone, so taking a batch always advances a nonempty queue.
fn batch<'a>(ack: &'a UploadAck, queue: &[(String, usize)], overhead: usize) -> Vec<&'a RawValue> {
    let mut size = overhead;
    let mut units = Vec::new();
    for (key, index) in queue.iter().take(POST_UNITS) {
        let piece = &ack.windows[key].frozen[*index];
        size += piece.get().len() + usize::from(!units.is_empty());
        if !units.is_empty() && size > POST_BYTES {
            break;
        }
        units.push(piece.as_ref());
    }
    units
}

impl SourceStats {
    fn count(&mut self, key: &str, n: usize) {
        *self.windows.entry(key.to_owned()).or_default() += n;
    }
}

struct Delivery {
    ack: UploadAck,
    queue: Vec<(String, usize)>,
    held: bool,
    dirty: bool,
}

struct Projections {
    prior: BTreeMap<String, Receipt>,
    sequence: u64,
    frozen: bool,
    delivery: Delivery,
}

impl Projections {
    fn stage(
        &mut self,
        sender: &Sender<'_>,
        record: &Record,
        file: &Path,
        key: &str,
        info: &ScopeInfo,
        stats: &mut SourceStats,
    ) -> Result<(), ()> {
        let gate = sender.gate;
        let withheld = record.withheld || !gate.current.labels;
        for (&day, &(revision, ref sums)) in &record.units {
            let id = format!("{}/{}/{day}", record.destination, record.generation);
            let prior = self.prior.remove(&id).unwrap_or_default();
            let receipt = self.delivery.ack.windows.entry(id.clone()).or_insert(prior);
            if receipt.answered && receipt.revision == revision {
                continue;
            }
            if record.destination != gate.current.destination
                || day > gate.day(&record.destination)
                || !receipt.owed(revision, sender.build)
            {
                self.delivery.held = true;
                continue;
            }
            let folder = sender.folders.as_ref().and_then(|p| p.transcript_id(file));
            if receipt.revision != revision
                || receipt.frozen.is_empty()
                || receipt.withheld != withheld
                || receipt.folder != folder
            {
                if !gate.fresh_hint {
                    self.delivery.held = true;
                    continue;
                }
                let last = receipt.wire_revision.unwrap_or(receipt.revision);
                self.sequence = self
                    .sequence
                    .max(revision)
                    .max(last.checked_add(1).ok_or(())?);
                let mut next = Receipt {
                    revision,
                    wire_revision: Some(self.sequence),
                    withheld,
                    folder,
                    ..Default::default()
                };
                let Ok(hidden) = next.freeze(record, sums, key, info) else {
                    stats.count("oversize", 1);
                    self.delivery.held = true;
                    continue;
                };
                stats.count("nulled", hidden);
                self.frozen = true;
                *receipt = next;
            }
            self.delivery
                .queue
                .extend((0..receipt.frozen.len()).map(|i| (id.clone(), i)));
        }
        Ok(())
    }
}

struct Sender<'a> {
    gate: &'a Gate,
    build: &'a str,
    folders: Option<crate::snapshot_roots::folders::Page>,
}

impl Sender<'_> {
    // Stage an entire scope before changing either its receipts or the
    // durable sequence. A damaged shard must never look like a removal.
    fn prepare(
        &self,
        run: &Run,
        source: Source,
        id: &str,
        stats: &mut SourceStats,
    ) -> Result<Delivery, ()> {
        let path = scope_path(&run.state_dir, source, id);
        let mut scope = super::scope::load_scope(&path, source, id)?.ok_or(())?;
        let file = ack_path(&run.state_dir, source, id);
        let mut ack = UploadAck::load(&file).map_err(|_| ())?.unwrap_or_default();
        // The existing committed marker is a scope-local sequence independent
        // of both the ack and the discovery index. Reserve before publishing
        // new pieces so loss of either cannot reuse a wire revision.
        let marker = path.with_extension("committed");
        let previous = read_json::<u64>(&marker)?.unwrap_or_default();
        let mut staged = Projections {
            prior: std::mem::take(&mut ack.windows),
            sequence: previous.checked_add(1).ok_or(())?.max(scope.generation),
            frozen: false,
            delivery: Delivery {
                ack,
                queue: Vec::new(),
                held: false,
                dirty: false,
            },
        };
        for shard in scope.shards.keys().copied().collect::<Vec<_>>() {
            scope.load_shard(&path, shard)?;
            stats.peak_accounted_bytes = stats.peak_accounted_bytes.max(scope.accounted_bytes());
            for (key, cp) in &mut scope.files {
                self.gate.erase(&mut cp.parse.counts);
                for record in &cp.parse.counts {
                    staged.stage(self, record, cp.path.as_ref(), key, &scope.info, stats)?;
                }
            }
        }
        let mut delivery = staged.delivery;
        delivery
            .ack
            .windows
            .retain(|_, receipt| receipt.revision != 0);
        if staged.frozen {
            stats.state_bytes += write_json(&marker, &staged.sequence).map_err(|_| ())?;
            stats.state_bytes += delivery.ack.save(&file).map_err(|_| ())?;
        } else {
            delivery.dirty = !staged.prior.is_empty();
        }
        Ok(delivery)
    }

    fn fence(
        &self,
        run: &Run,
        source: Source,
        target: &UploadTarget,
    ) -> Option<(InstallRecord, File)> {
        Gate::locked(run, source).filter(|(saved, _)| {
            saved.gate.same_pass(self.gate)
                && saved.gate.active()
                && saved.gate.current.folders == self.gate.current.folders
                && self.gate.recent()
                && target
                    .uploader
                    .binding_current(&self.gate.current.destination)
        })
    }
}

pub(super) fn send(
    run: &Run,
    source: Source,
    index: &mut Index,
    target: &mut UploadTarget,
    stats: &mut SourceStats,
) -> Option<()> {
    let pass = &index.gate;
    (pass.counting() && !stats.cut).then_some(())?;
    let hint = target.uploader.window_hint();
    let Some(mut gate) = Gate::refresh(run, source, hint, Some(target), Some(pass), stats) else {
        stats.count("fenced", 1);
        return None;
    };
    gate.restore_check(&mut index.window_check);
    if !gate.same_pass(pass)
        || !gate.active()
        || !gate.recent()
        || gate.current.folders != pass.current.folders
    {
        stats.count("fenced", 1);
        return None;
    }
    let build =
        ottto_core::compiled_build_id().unwrap_or_else(ottto_core::compiled_release_version);
    let folders = if gate.current.folders {
        let (product, _) = super::harvest::source_order(0)
            .into_iter()
            .find(|p| p.1 == source)?;
        let home = crate::snapshot_sync::home_dir().ok()?;
        crate::snapshot_roots::folders::Page::capture(product, &home, &[]).ok()
    } else {
        None
    };
    let sender = Sender {
        gate: &gate,
        folders,
        build: &build,
    };
    let mut body = json!({
        "contract": "context_composition_session_days:v2",
        "agent_source": source.label(),
        "machine_id": target.machine_id,
        "collector_version": super::COLLECTOR_VERSION,
        "counting_version": 1,
        "captured_at": run.now.format(&Rfc3339).ok()?,
        "units": []
    });
    let overhead = body.to_string().len();
    for id in index.owed_windows.clone() {
        if index.quarantined_scopes.contains_key(&id) {
            continue;
        }
        stats.count("scopes_loaded", 1);
        let Ok(mut delivery) = sender.prepare(run, source, &id, stats) else {
            stats.count("scope_failed", 1);
            continue;
        };
        let mut queue = delivery.queue.as_slice();
        let mut results = Vec::new();
        let mut stop = false;
        while !queue.is_empty() {
            let units = batch(&delivery.ack, queue, overhead);
            let (keys, rest) = queue.split_at(units.len());
            queue = rest;
            body["units"] = json!(units);
            let bytes = serde_json::to_vec(&body).ok()?;
            #[cfg(test)]
            tests::body_prepared(run);
            if sender.fence(run, source, target).is_none() {
                stats.count("fenced", 1);
                return None;
            }
            stats.count("units", keys.iter().filter(|(_, i)| *i == 0).count());
            stats.count("pieces", keys.len());
            stats.count("bytes", bytes.len());
            let Ok(reply) = target.uploader.post_windows(&bytes) else {
                stop = true;
                delivery.held = true;
                break;
            };
            let Some((mut saved, _guard)) = sender.fence(run, source, target) else {
                stats.count("fenced", 1);
                return None;
            };
            let before = saved.gate.confirmed;
            match reply {
                Reply::Refused => {
                    stats.count("refused", 1);
                    saved.gate.confirmed = false;
                    delivery.held = true;
                    stop = true;
                }
                Reply::Answers(words) => {
                    let Some(valid) = answers(&words, keys.len()) else {
                        delivery.held = true;
                        results.clear();
                        continue;
                    };
                    for ((k, piece), (word, answer)) in keys.iter().zip(words.iter().zip(valid)) {
                        stats.count(word, 1);
                        let a = delivery.ack.windows.get_mut(k)?;
                        if *piece == 0 {
                            results.clear();
                        }
                        results.push(answer);
                        let pieces = a.frozen.len();
                        if *piece + 1 == pieces && results.len() == pieces {
                            saved.gate.confirmed |= a.answer(&results, pieces, &build);
                            delivery.held |= !a.answered;
                            delivery.dirty = true;
                            results.clear();
                        }
                    }
                }
            }
            if saved.gate.confirmed != before {
                let path = install_path(&run.state_dir, source.label());
                stats.state_bytes += write_json(&path, &saved).ok()?;
            }
            if stop {
                break;
            }
        }
        if delivery.dirty {
            match delivery.ack.save(&ack_path(&run.state_dir, source, &id)) {
                Ok(bytes) => stats.state_bytes += bytes,
                Err(_) => {
                    stats.count("scope_failed", 1);
                    delivery.held = true;
                }
            }
        }
        if !delivery.held {
            index.owed_windows.remove(&id);
        }
        if stop {
            return None;
        }
    }
    Some(())
}
#[cfg(test)]
pub(super) mod tests;
