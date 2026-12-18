//! Forward-only session-day accounting, consent fences and receipt decisions.
use super::checkpoint::{
    install_path, read_json, write_json, write_packed, Index, InstallRecord, ParseState,
};
use super::file::{LineSink, Source};
use super::harvest::{disk_scopes, state_dir, Mode, Run, SourceStats};
use super::scope::{scope_path, Scope, ScopeInfo, StoredScope};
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

impl Hint {
    fn same_counting(&self, other: &Self) -> bool {
        self.destination == other.destination
            && self.labels == other.labels
            && self.changed == other.changed
    }

    pub(super) fn live(h: crate::snapshot_client::ActivityHintResponse) -> Option<Self> {
        (h.session_days && h.context_footprint_harvest_enabled).then_some(())?;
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
pub(super) struct Gate {
    pub(super) epoch: u64,
    current: Hint,
    // Only the current destination can be confirmed. Changing it starts a new epoch.
    #[serde(default)]
    confirmed: bool,
    since: i64,
    latest: BTreeMap<String, i64>,
    erased: BTreeMap<String, u64>,
}

fn lock(dir: &Path) -> Result<File> {
    let file = File::open(dir)?;
    file.lock()?;
    Ok(file)
}

pub(crate) fn window_credential_change(erase: bool) -> Result<File> {
    let dir = state_dir(&ottto_core::default_support_dir());
    super::checkpoint::create_dir_durable(&dir)?;
    let guard = lock(&dir)?;
    for source in [Source::Claude, Source::Codex] {
        let path = install_path(&dir, source.label());
        let Some(mut saved) =
            read_json::<InstallRecord>(&path).map_err(|_| anyhow!("invalid installation"))?
        else {
            continue;
        };
        let gate = &mut saved.gate;
        gate.credential_change();
        if let Some(dest) = erase.then(destination).transpose()?.flatten() {
            for id in disk_scopes(&dir, source) {
                let manifest = scope_path(&dir, source, &id);
                if let Ok(Some(scope)) = read_json::<StoredScope>(&manifest) {
                    gate.erased.insert(format!("{dest}/{id}"), scope.generation);
                }
            }
        }
        write_json(&path, &saved)?;
    }
    Ok(guard)
}

impl Gate {
    pub(super) fn active(&self) -> bool {
        !self.current.destination.is_empty()
    }

    fn credential_change(&mut self) {
        self.epoch += 1;
        self.confirmed = false;
        self.current = Hint::default();
    }

    fn observe(&mut self, hint: Option<Hint>, now: i64) {
        let h = hint
            .filter(|h| h.at >= *self.latest.get(&h.destination).unwrap_or(&0))
            .unwrap_or_default();
        if !h.same_counting(&self.current) {
            self.confirmed = false;
            self.epoch += 1;
            self.since = now;
        }
        self.latest.insert(h.destination.clone(), h.at);
        self.current = h;
    }

    // Decide once for all composition uploads in this pass. A confirmation
    // received later in the pass only changes the next one.
    pub(super) fn begin_pass(
        run: &Run,
        source: Source,
        mut target: Option<&mut UploadTarget>,
    ) -> Self {
        let Some((saved, _guard)) = Self::refresh(run, source, target.as_deref_mut()) else {
            return Self::default();
        };
        let gate = saved.gate;
        if let Some(target) = target {
            target.details_enabled &= !(gate.active() && gate.confirmed);
        }
        gate
    }

    fn permits_post(&self, pass: &Self) -> bool {
        self.epoch == pass.epoch
            && self.current.same_counting(&pass.current)
            && self.current.folders == pass.current.folders
            && self.current.at >= pass.current.at
    }

    pub(super) fn refresh(
        run: &Run,
        source: Source,
        target: Option<&mut UploadTarget>,
    ) -> Option<(InstallRecord, File)> {
        let path = install_path(&run.state_dir, source.label());
        let guard = lock(&run.state_dir).ok()?;
        let hint = target.and_then(|t| t.uploader.window_hint());
        let mut saved = read_json::<InstallRecord>(&path).ok()??;
        let before = (saved.gate.epoch, saved.gate.current.at);
        saved.gate.observe(hint, run.now.unix_timestamp());
        if before != (saved.gate.epoch, saved.gate.current.at) {
            write_json(&path, &saved).ok()?;
        }
        Some((saved, guard))
    }

    pub(super) fn erase(&self, scope: &str, records: &mut Vec<Record>) {
        let before = records.len();
        records.retain(|r| {
            let key = format!("{}/{scope}", r.destination);
            self.erased.get(&key).is_none_or(|n| r.created > *n)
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
    created: u64,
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
        let forward = mode == Mode::Forward && gate.active();
        let fresh = records.is_empty() && offset == 0 && born.is_some_and(|b| b > gate.since);
        if !forward
            || !records.last().is_some_and(|r| {
                r.epoch == gate.epoch
                    && r.destination == gate.current.destination
                    && r.through == offset
            })
        {
            finish(records, revision, true);
            records.retain(|r| !r.units.is_empty());
            if !gate.active() || !plain_session_id(&s.session) {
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
                created: revision,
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
    /// Re-checks the counting state right before a scope commit. When it changed while
    /// the pass ran, the counts this pass replaced are put back in every shard it
    /// rewrote, so nothing counted under the old state is published. Returns the lock.
    #[expect(clippy::too_many_arguments, reason = "one call site, all pass state")]
    pub(super) fn fence_commit(
        &self,
        run: &Run,
        source: Source,
        target: Option<&mut UploadTarget>,
        scope: &mut Scope,
        path: &Path,
        generation: u64,
        mut prior: BTreeMap<String, Vec<Record>>,
        stats: &mut SourceStats,
    ) -> Option<Option<(InstallRecord, File)>> {
        let fence = Gate::refresh(run, source, target.filter(|_| self.active()));
        let same = fence
            .as_ref()
            .is_some_and(|(saved, _)| saved.gate.epoch == self.epoch);
        if self.active() && !same {
            for id in scope.shards.keys().copied().collect::<Vec<_>>() {
                if scope.shards[&id].generation == generation {
                    scope.load_shard(path, id).ok()?;
                    for (key, cp) in &mut scope.files {
                        cp.parse.counts = prior.remove(key).unwrap_or_default();
                    }
                    stats.state_bytes += scope.save_shard(path, id, generation).ok()?;
                    scope.files.clear();
                }
            }
        }
        Some(fence)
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
    answered: bool,
    invalid_build: Option<String>,
    withheld: bool,
    exact: bool,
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
    fn answer(&mut self, results: &[&str], pieces: usize, build: &str) {
        if results.len() != pieces || pieces == 0 {
            return;
        }
        if results.contains(&"invalid") {
            self.invalid_build = Some(build.to_owned());
        } else if results.iter().all(|word| final_answer(word)) {
            self.answered = true;
            self.invalid_build = None;
        }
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

const CONFIRMING: [&str; 3] = ["stored", "replaced", "duplicate"];
const PIECE_BYTES: usize = 640 * 1024;
const POST_BYTES: usize = 512_000;
const POST_UNITS: usize = 2_000;

fn final_answer(word: &str) -> bool {
    CONFIRMING.contains(&word) || matches!(word, "expired" | "stale")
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
            "revision": self.revision,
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

impl Reply {
    // A malformed array confirms nothing, even if its first word is valid.
    fn confirmation(&self, expected: usize, previous: bool) -> Option<bool> {
        let Self::Answers(words) = self else {
            return Some(false);
        };
        if words.len() != expected || words.iter().any(|w| w != "invalid" && !final_answer(w)) {
            return None;
        }
        Some(previous || words.iter().any(|w| CONFIRMING.contains(&w.as_str())))
    }
}

pub(super) fn send(
    run: &Run,
    source: Source,
    index: &Index,
    target: &mut UploadTarget,
    stats: &mut super::harvest::SourceStats,
) -> Option<()> {
    let gate = &index.gate;
    let h = &gate.current;
    (gate.active() && !stats.cut).then_some(())?;
    let build =
        ottto_core::compiled_build_id().unwrap_or_else(ottto_core::compiled_release_version);
    let products = super::harvest::source_order(0);
    let (product, _) = products.into_iter().find(|p| p.1 == source)?;
    let folders = if h.folders {
        let home = crate::snapshot_sync::home_dir().ok()?;
        crate::snapshot_roots::folders::Page::capture(product, &home, &[]).ok()
    } else {
        None
    };
    let mut count = |key: &str, n| *stats.windows.entry(key.to_owned()).or_default() += n;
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
    for id in index.scope_generations.keys() {
        if index.quarantined_scopes.contains_key(id) {
            continue;
        }
        let path = scope_path(&run.state_dir, source, id);
        let Ok(Some(mut scope)) = super::scope::load_scope(&path, source, id) else {
            continue;
        };
        let file = ack_path(&run.state_dir, source, id);
        let mut ack = read_json::<UploadAck>(&file).ok()?.unwrap_or_default();
        let mut old = std::mem::take(&mut ack.windows);
        let mut pending = Vec::new();
        for shard in scope.shards.keys().copied().collect::<Vec<_>>() {
            scope.load_shard(&path, shard).ok()?;
            for (key, cp) in &mut scope.files {
                gate.erase(id, &mut cp.parse.counts);
                for r in &cp.parse.counts {
                    for (&day, &(rev, ref sums)) in &r.units {
                        let k = format!("{}/{}/{day}", r.destination, r.generation);
                        let a = old.remove(&k).unwrap_or_default();
                        let a = ack.windows.entry(k.clone()).or_insert(a);
                        if r.destination != h.destination
                            || day > gate.day(&r.destination)
                            || !a.owed(rev, &build)
                        {
                            continue;
                        }
                        if a.revision != rev || a.frozen.is_empty() {
                            a.revision = rev;
                            a.answered = false;
                            a.withheld = r.withheld || !h.labels;
                            let path = cp.path.as_ref();
                            a.folder = folders.as_ref().and_then(|p| p.transcript_id(path));
                            a.frozen.clear();
                            match a.freeze(r, sums, key, &scope.info) {
                                Ok(n) => count("nulled", n),
                                Err(_) => count("oversize", 1),
                            }
                        }
                        if (a.withheld || h.labels) && (a.folder.is_none() || h.folders) {
                            pending.extend((0..a.frozen.len()).map(|i| (k.clone(), i)));
                        }
                    }
                }
            }
        }
        if pending.is_empty() && old.is_empty() {
            continue;
        }
        stats.state_bytes += write_packed(&file, &ack).ok()?;
        let mut queue = pending.as_slice();
        let mut answers = BTreeMap::<_, Vec<String>>::new();
        while !queue.is_empty() {
            let units = batch(&ack, queue, overhead);
            let (keys, rest) = queue.split_at(units.len());
            queue = rest;
            body["units"] = json!(units);
            let bytes = serde_json::to_vec(&body).ok()?;
            #[cfg(test)]
            tests::body_prepared(run);
            let Some((mut saved, guard)) = Gate::refresh(run, source, Some(target))
                .filter(|(saved, _)| saved.gate.permits_post(gate))
            else {
                count("fenced", 1);
                return None;
            };
            count("units", keys.iter().filter(|(_, i)| *i == 0).count());
            count("pieces", keys.len());
            count("bytes", bytes.len());
            let Ok(reply) = target.uploader.post_windows(&bytes) else {
                continue;
            };
            let Some(confirmed) = reply.confirmation(keys.len(), saved.gate.confirmed) else {
                continue;
            };
            if confirmed != saved.gate.confirmed {
                saved.gate.confirmed = confirmed;
                let path = install_path(&run.state_dir, source.label());
                stats.state_bytes += write_json(&path, &saved).ok()?;
            }
            drop(guard);
            let Reply::Answers(words) = reply else {
                count("refused", 1);
                continue;
            };
            for ((k, _), word) in keys.iter().zip(words) {
                count(&word, 1);
                answers.entry(k).or_default().push(word);
            }
        }
        for (k, words) in answers {
            let a = ack.windows.get_mut(k)?;
            let results = words.iter().map(String::as_str).collect::<Vec<_>>();
            a.answer(&results, a.frozen.len(), &build);
            if a.answered {
                a.frozen.clear();
            }
        }
        stats.state_bytes += write_packed(&file, &ack).ok()?;
    }
    Some(())
}
#[cfg(test)]
pub(super) mod tests;
