//! MCP tool-name catalog (`mcp_tool_catalog.v1`), Claude Code only: at the
//! inventory job (daemon start, then every 6 hours) each new list of MCP tool
//! names a Claude Code session deferred at its start is sent once, never tied
//! to a session, so the server can name the tools behind start rows.
//!
//! It adds no thread, timer or uploader: it runs inside the inventory job,
//! under its relay token. It needs the server's contract on a fresh hint,
//! Readable labels, MCP inventory harvesting and local uploads, and locally
//! the Claude source on and the kill switch absent. Names are read from
//! Claude Code's own transcripts at send time; nothing on disk holds a name.
//!
//! Consent lives in process memory for one daemon run: the inventory job's
//! first On hint in a run establishes it (`allowed_since`), and any Off hint,
//! gate refusal, local stop or forget ends it. Only sessions started after
//! that instant in the same run are read, so a revoke can never be lost on
//! disk and a restart never reuses an old consent.
//!
//! Read once: a tick lists the transcripts born in `[cursor, now - 10 min)`,
//! moves the cursor to the window's end and only then reads each opening,
//! so no opening is read twice. Only a server epoch change in the same run
//! resets the cursor to `allowed_since`, for one more pass. Lists not yet
//! accepted stay in memory until they settle, consent ends or the run ends.
//!
//! On disk: one name-free record per source in `mcp_inventory/`: the
//! destination's hash, the server epoch and the hashes of lists the server
//! has settled (stored, duplicate or refused for good), so a list is sent
//! once across runs. A closed gate and forgetting this Mac delete it; a
//! local stop keeps it. Every record write runs in the source erasure turn.

use super::local_harvest_disabled;
use crate::snapshot_client::{ActivityHintResponse, SnapshotApiClient};
use crate::snapshots::{
    replay_claude_opening, CatalogList, CatalogOpening, CatalogSkip, SnapshotSource,
    SnapshotUploadPolicy,
};
use anyhow::Result;
use ottto_core::LocalDeviceBinding;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub(crate) const CONTRACT: &str = "mcp_tool_catalog.v1";
const AGENT_SOURCE: &str = "claude-code";
/// A transcript born this recently waits for the next tick, so its opening
/// has usually closed before its one read.
const SETTLE: Duration = Duration::from_secs(10 * 60);
/// The receiver's decoded-body limit (1 MiB).
const BODY_LIMIT_BYTES: usize = 1024 * 1024;
const RECORD_VERSION: u32 = 1;
/// Rejections the server makes for good: the list is settled, never resent.
const FINAL_REASONS: [&str; 5] = [
    "hash_mismatch",
    "count_mismatch",
    "chars_mismatch",
    "bad_name",
    "consent_window",
];
/// Refusals that report the server's gate closed: consent ends as on a
/// closed hint.
const GATE_CLOSED_REASONS: [&str; 2] = ["harvest_off", "labels_off"];
/// The refusal that reports this Mac's source switched off: a local stop.
const SOURCE_OFF_REASON: &str = "source_disabled";

/// Consent established in this run: when collection was first allowed, the
/// server epoch, the destination's hash and the read cursor (all Unix
/// nanoseconds).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Consent {
    allowed_since: i128,
    epoch: u64,
    identity: String,
    cursor: i128,
}

/// Per support folder and source: the permit generation (bumped whenever
/// permits end), the issue time of the last applied hint, this run's
/// consent, a closed gate whose record deletion failed (its sent hashes are
/// not trusted again in this run), the uninstall fence, and the lists not
/// yet settled (names in memory only).
#[derive(Default)]
struct Owner {
    generation: u64,
    applied_issued_at: Option<SystemTime>,
    consent: Option<Consent>,
    revoked: bool,
    fenced: bool,
    pending: BTreeMap<String, Pending>,
}

impl Owner {
    fn end_permits(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.pending.clear();
    }

    /// A closed gate: consent ends and the record goes.
    fn close_gate(&mut self, path: &Path) {
        self.end_permits();
        self.consent = None;
        self.revoked = remove(path).is_err();
    }

    /// A local stop (`forget` false: the record stays) or forget (the record
    /// goes). Hints fetched before now are dropped.
    fn stop(&mut self, path: &Path, forget: bool) {
        self.end_permits();
        self.consent = None;
        self.applied_issued_at = Some(SystemTime::now());
        if forget {
            self.revoked |= remove(path).is_err();
        }
    }

    fn permit(&self, key: &OwnerKey) -> Option<Permit> {
        let consent = self.consent.as_ref()?;
        Some(Permit {
            key: key.clone(),
            generation: self.generation,
            epoch: consent.epoch,
            identity: consent.identity.clone(),
        })
    }
}

#[derive(Debug, Clone)]
struct Pending {
    list: CatalogList,
    first_seen_nanos: i128,
    /// No body the receiver takes can hold it: kept and counted each tick,
    /// never posted again.
    too_large: bool,
}

type OwnerKey = (PathBuf, &'static str);
static OWNERS: Mutex<BTreeMap<OwnerKey, Owner>> = Mutex::new(BTreeMap::new());

fn with_owner<T>(key: &OwnerKey, f: impl FnOnce(&mut Owner) -> T) -> T {
    let mut owners = OWNERS.lock().unwrap_or_else(PoisonError::into_inner);
    f(owners.entry(key.clone()).or_default())
}

fn owner_key(support_dir: &Path, source: SnapshotSource) -> OwnerKey {
    (support_dir.to_path_buf(), source.api_slug())
}

/// The name-free record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u32,
    identity_sha256: String,
    epoch: u64,
    /// Hashes of the lists the server settled.
    sent: BTreeSet<String>,
}

pub(crate) fn record_path(support_dir: &Path, source: SnapshotSource) -> PathBuf {
    support_dir
        .join("mcp_inventory")
        .join(format!("{}.tool_catalog.json", source.api_slug()))
}

/// Absent, unreadable, corrupt or another version: no record.
fn load(path: &Path) -> Option<Record> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice::<Record>(&bytes)
        .ok()
        .filter(|record| record.v == RECORD_VERSION)
}

/// Owner-only, temp + fsync + rename, then the folder is synced.
fn save(path: &Path, record: &Record) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    ottto_core::write_owner_only_file_atomic(path, &bytes)?;
    sync_parent(path)
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => sync_parent(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn sync_parent(path: &Path) -> std::io::Result<()> {
    match path.parent().map(std::fs::File::open) {
        Some(Ok(dir)) => dir.sync_all(),
        Some(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Some(Err(error)) => Err(error),
        None => Ok(()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// The receiver's list hash: SHA-256 over the server name and each name,
/// each followed by a newline, in the order sent (here: byte order).
pub(crate) fn list_hash(server_name: &str, tool_names: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(server_name.as_bytes());
    hasher.update(b"\n");
    for name in tool_names {
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
    }
    format!("{:x}", hasher.finalize())
}

fn rfc3339_nanos(value: &str) -> Option<i128> {
    Some(
        OffsetDateTime::parse(value, &Rfc3339)
            .ok()?
            .unix_timestamp_nanos(),
    )
}

fn system_nanos(at: SystemTime) -> i128 {
    at.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i128::try_from(since.as_nanos()).ok())
        .unwrap_or(0)
}

/// `first_seen_at`: rounded up to the second, so it never moves before the
/// instant collection was allowed.
fn first_seen_at(nanos: i128) -> Option<String> {
    let seconds = i64::try_from(nanos.div_euclid(1_000_000_000)).ok()?;
    let seconds = if nanos.rem_euclid(1_000_000_000) == 0 {
        seconds
    } else {
        seconds.checked_add(1)?
    };
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// The server half of the gate, from one fresh hint (never a remembered one).
fn hint_open(hint: &ActivityHintResponse) -> bool {
    hint.mcp_tool_catalog_contract.as_deref() == Some(CONTRACT)
        && hint.mcp_tool_catalog_epoch.is_some()
        && hint
            .mcp_tool_catalog_consent_since
            .as_deref()
            .and_then(rfc3339_nanos)
            .is_some()
        && SnapshotUploadPolicy::from_hint(hint).names()
        && hint.mcp_inventory_harvest_enabled
        && hint.local_usage_reconciliation_enabled
}

/// The local half: the kill switch is absent and the source is granted and
/// not paused.
fn local_open(support_dir: &Path, source: SnapshotSource, device: &LocalDeviceBinding) -> bool {
    !local_harvest_disabled(support_dir)
        && crate::snapshot_sync::enabled_snapshot_sources_in(device, support_dir).contains(&source)
}

/// Where a hint was seen: the destination it was fetched for.
pub(crate) struct Seen<'a> {
    pub(crate) support_dir: &'a Path,
    pub(crate) source: SnapshotSource,
    pub(crate) device: &'a LocalDeviceBinding,
    /// `destination_identity` (device, machine, API base URL).
    pub(crate) identity: &'a str,
}

/// Leave to read and send under one generation, epoch and destination.
pub(crate) struct Permit {
    key: OwnerKey,
    generation: u64,
    epoch: u64,
    identity: String,
}

impl Permit {
    fn valid_in(&self, owner: &Owner) -> bool {
        !owner.fenced
            && owner.generation == self.generation
            && owner.consent.as_ref().is_some_and(|consent| {
                consent.epoch == self.epoch && consent.identity == self.identity
            })
    }

    fn valid(&self) -> bool {
        with_owner(&self.key, |owner| self.valid_in(owner))
    }
}

/// What a hint may do: every hint can end consent; the send-time hint can
/// also confirm the current permit; only the inventory job's tick hint can
/// establish consent or arm a new epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Revoke,
    Confirm,
    Establish,
}

/// A hint another pass fetched (the 5-minute pass, the terminal receipt);
/// `issued_at` is when its fetch began. It can only end consent.
pub(crate) fn observe_hint(
    support_dir: &Path,
    source: SnapshotSource,
    device: &LocalDeviceBinding,
    hint: &ActivityHintResponse,
    issued_at: SystemTime,
) {
    let seen = Seen {
        support_dir,
        source,
        device,
        identity: "",
    };
    observe(&seen, hint, issued_at, issued_at, Mode::Revoke);
}

/// One owner for every hint. A hint whose fetch began before the last one
/// applied (or before a local stop) is dropped and grants nothing. A hint
/// naming another epoch than this run's consent ends its permits at once.
/// `now` is the local clock read when the hint was received.
fn observe(
    seen: &Seen<'_>,
    hint: &ActivityHintResponse,
    issued_at: SystemTime,
    now: SystemTime,
    mode: Mode,
) -> Option<Permit> {
    if seen.source != SnapshotSource::ClaudeCode {
        return None;
    }
    let hint_open = hint_open(hint);
    let key = owner_key(seen.support_dir, seen.source);
    let path = record_path(seen.support_dir, seen.source);
    if !hint_open && closed_and_idle(&key, issued_at) && !path.exists() {
        // Nothing held and nothing on disk: only the hint's order is kept.
        return None;
    }
    let local_open = hint_open && local_open(seen.support_dir, seen.source, seen.device);
    let identity = sha256_hex(seen.identity.as_bytes());
    crate::snapshot_sync::with_source_erasure_turn(|| {
        with_owner(&key, |owner| {
            if owner.fenced || owner.applied_issued_at.is_some_and(|last| issued_at < last) {
                return None;
            }
            owner.applied_issued_at = Some(issued_at);
            if !hint_open {
                owner.close_gate(&path);
                return None;
            }
            if !local_open {
                owner.stop(&path, false);
                return None;
            }
            let epoch = hint.mcp_tool_catalog_epoch?;
            let current = owner
                .consent
                .as_ref()
                .is_some_and(|consent| consent.epoch == epoch);
            if owner.consent.is_some() && !current {
                // Old-epoch work ends now; only the tick arms the new epoch.
                owner.end_permits();
            }
            match mode {
                Mode::Revoke => return None,
                Mode::Confirm => {
                    return owner
                        .permit(&key)
                        .filter(|permit| current && permit.identity == identity);
                }
                Mode::Establish => {}
            }
            if current
                && owner
                    .consent
                    .as_ref()
                    .is_some_and(|consent| consent.identity == identity)
            {
                return owner.permit(&key);
            }
            establish(owner, &path, hint, now, epoch, identity)?;
            owner.permit(&key)
        })
    })
}

/// A closed hint where nothing is held: records its issue time (so an older
/// On in flight is dropped) and reports idle, without the erasure turn.
fn closed_and_idle(key: &OwnerKey, issued_at: SystemTime) -> bool {
    with_owner(key, |owner| {
        let idle = owner.consent.is_none() && !owner.revoked && owner.pending.is_empty();
        if idle && !owner.fenced && owner.applied_issued_at.is_none_or(|last| issued_at >= last) {
            owner.applied_issued_at = Some(issued_at);
        }
        idle
    })
}

/// Arms consent for `epoch` at `identity`. In a run that already held
/// consent for this destination (an epoch change), `allowed_since` stays and
/// the cursor goes back to it: one more pass, and the record's sent hashes
/// are cleared. Otherwise consent starts now and the record's sent hashes
/// carry over when destination and epoch match.
fn establish(
    owner: &mut Owner,
    path: &Path,
    hint: &ActivityHintResponse,
    now: SystemTime,
    epoch: u64,
    identity: String,
) -> Option<()> {
    let resend = owner
        .consent
        .as_ref()
        .filter(|consent| consent.identity == identity)
        .map(|consent| consent.allowed_since);
    let allowed_since = match resend {
        Some(allowed_since) => allowed_since,
        None => allowed_since(hint, now)?,
    };
    owner.end_permits();
    owner.consent = None;
    let kept = (!owner.revoked && resend.is_none())
        .then(|| load(path))
        .flatten()
        .filter(|record| record.identity_sha256 == identity && record.epoch == epoch);
    let record = Record {
        v: RECORD_VERSION,
        identity_sha256: identity.clone(),
        epoch,
        sent: kept.map(|record| record.sent).unwrap_or_default(),
    };
    if load(path).as_ref() != Some(&record) {
        save(path, &record).ok()?;
    }
    owner.revoked = false;
    owner.consent = Some(Consent {
        allowed_since,
        epoch,
        identity,
        cursor: allowed_since,
    });
    Some(())
}

/// The later of the local clock at receipt, the hint's `server_time` and its
/// `consent_since`.
fn allowed_since(hint: &ActivityHintResponse, now: SystemTime) -> Option<i128> {
    let consent_since = hint
        .mcp_tool_catalog_consent_since
        .as_deref()
        .and_then(rfc3339_nanos)?;
    let server_time = rfc3339_nanos(&hint.server_time).unwrap_or(0);
    Some(system_nanos(now).max(server_time).max(consent_since))
}

/// Pause or grant drop, called inside the source erasure turn: consent
/// ends, the record stays.
pub(crate) fn stop_locked(support_dir: &Path, source: SnapshotSource) {
    let key = owner_key(support_dir, source);
    with_owner(&key, |owner| {
        owner.stop(&record_path(support_dir, source), false)
    });
}

/// Logout, kill switch (`forget` false: the record stays) or forgetting
/// this Mac (`forget` true: the record goes).
pub(crate) fn stop(support_dir: &Path, forget: bool) {
    let source = SnapshotSource::ClaudeCode;
    let key = owner_key(support_dir, source);
    let path = record_path(support_dir, source);
    if !forget {
        // Memory only: no file changes, so no erasure turn.
        with_owner(&key, |owner| owner.stop(&path, false));
        return;
    }
    crate::snapshot_sync::with_source_erasure_turn(|| {
        with_owner(&key, |owner| owner.stop(&path, true));
    });
}

/// Uninstall: no later write or send in this process.
pub(crate) fn fence_for_uninstall(support_dir: &Path) {
    with_owner(
        &owner_key(support_dir, SnapshotSource::ClaudeCode),
        |owner| {
            owner.end_permits();
            owner.consent = None;
            owner.fenced = true;
        },
    );
}

/// What one tick did; counts only (logged as `mcp_tool_catalog_metrics`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) status: &'static str,
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    pub(crate) no_birth: u64,
    pub(crate) gone: u64,
    pub(crate) read_failed: u64,
    pub(crate) listing_incomplete: bool,
    pub(crate) unclosed: u64,
    pub(crate) undated: u64,
    pub(crate) not_owned: u64,
    pub(crate) saturated: u64,
    pub(crate) before_consent: u64,
    pub(crate) outside_window: u64,
    pub(crate) bad_lines: u64,
    pub(crate) mismatch: u64,
    pub(crate) unresolved: u64,
    pub(crate) unnamed: u64,
    pub(crate) withheld: u64,
    pub(crate) already_sent: u64,
    pub(crate) new_lists: u64,
    pub(crate) posts: u64,
    pub(crate) post_failed: u64,
    pub(crate) stored: u64,
    pub(crate) duplicate: u64,
    pub(crate) rejected_final: u64,
    pub(crate) kept: u64,
    pub(crate) malformed: u64,
    pub(crate) gate_refused: u64,
    pub(crate) too_large: u64,
    pub(crate) write_failed: u64,
    pub(crate) pending: u64,
}

impl Outcome {
    fn status(status: &'static str) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "status={} files={} bytes={} no_birth={} gone={} read_failed={} listing_incomplete={} \
             unclosed={} undated={} not_owned={} saturated={} before_consent={} outside_window={} \
             bad_lines={} mismatch={} unresolved={} unnamed={} withheld={} already_sent={} \
             new_lists={} posts={} post_failed={} stored={} duplicate={} rejected_final={} kept={} \
             malformed={} gate_refused={} too_large={} write_failed={} pending={}",
            self.status,
            self.files,
            self.bytes,
            self.no_birth,
            self.gone,
            self.read_failed,
            self.listing_incomplete,
            self.unclosed,
            self.undated,
            self.not_owned,
            self.saturated,
            self.before_consent,
            self.outside_window,
            self.bad_lines,
            self.mismatch,
            self.unresolved,
            self.unnamed,
            self.withheld,
            self.already_sent,
            self.new_lists,
            self.posts,
            self.post_failed,
            self.stored,
            self.duplicate,
            self.rejected_final,
            self.kept,
            self.malformed,
            self.gate_refused,
            self.too_large,
            self.write_failed,
            self.pending
        )
    }
}

/// The tick's network and file-system edges, injected so tests drive them.
pub(crate) struct Io<'a> {
    /// The source's transcript roots (`registered_scan_roots`).
    pub(crate) roots: &'a dyn Fn() -> Result<Vec<PathBuf>>,
    /// A fresh activity hint and the instant its fetch began.
    pub(crate) fetch_hint: &'a dyn Fn() -> Result<(ActivityHintResponse, SystemTime)>,
    /// One POST; `Ok(None)` is HTTP 413.
    pub(crate) post: &'a dyn Fn(&[u8]) -> Result<Option<Value>>,
}

/// The production edges for one inventory tick.
pub(crate) fn run_tick(
    client: &SnapshotApiClient,
    relay_token: &str,
    seen: &Seen<'_>,
    home: &Path,
    hint: &ActivityHintResponse,
    issued_at: SystemTime,
) -> Outcome {
    let roots = || crate::snapshot_roots::registered_scan_roots(seen.source, home);
    let fetch_hint = || {
        let issued_at = SystemTime::now();
        crate::snapshot_sync::small_source_upload(seen.source, || {
            client.get_activity_hint(relay_token)
        })
        .map(|hint| (hint, issued_at))
    };
    let post = |body: &[u8]| {
        crate::snapshot_sync::small_source_upload(seen.source, || {
            client.upload_mcp_tool_catalog(relay_token, body)
        })
    };
    let io = Io {
        roots: &roots,
        fetch_hint: &fetch_hint,
        post: &post,
    };
    tick(seen, &io, hint, issued_at, SystemTime::now())
}

/// One inventory tick: observe the job's hint, list the new openings, claim
/// their window, read each once, then send what is pending. `now` is the
/// local clock.
pub(crate) fn tick(
    seen: &Seen<'_>,
    io: &Io<'_>,
    hint: &ActivityHintResponse,
    issued_at: SystemTime,
    now: SystemTime,
) -> Outcome {
    let Some(permit) = observe(seen, hint, issued_at, now, Mode::Establish) else {
        return Outcome::status("no_permit");
    };
    let mut outcome = Outcome::status("done");
    let path = record_path(seen.support_dir, seen.source);
    let upper = system_nanos(now).saturating_sub(SETTLE.as_nanos() as i128);
    let consent = with_owner(&permit.key, |owner| {
        owner
            .consent
            .as_ref()
            .filter(|_| permit.valid_in(owner))
            .map(|consent| (consent.allowed_since, consent.cursor))
    });
    let Some((allowed_since, cursor)) = consent else {
        return Outcome::status("stopped");
    };
    let Some(record) = load(&path)
        .filter(|record| record.identity_sha256 == permit.identity && record.epoch == permit.epoch)
    else {
        return Outcome::status("no_record");
    };
    let window = cursor..upper;
    let mut fresh: BTreeMap<String, Pending> = BTreeMap::new();
    if !window.is_empty() {
        let mut candidates = Vec::new();
        match (io.roots)() {
            Ok(roots) => {
                outcome.listing_incomplete =
                    !list_window(&roots, &window, &mut candidates, &mut outcome);
                // The window is claimed before any opening is read: what a
                // failed listing or a crash misses is lost, never read twice.
                let claimed = with_owner(&permit.key, |owner| {
                    if !permit.valid_in(owner) {
                        return false;
                    }
                    if let Some(consent) = owner.consent.as_mut() {
                        consent.cursor = consent.cursor.max(upper);
                    }
                    true
                });
                if !claimed {
                    return Outcome::status("stopped");
                }
            }
            Err(_) => outcome.listing_incomplete = true,
        }
        candidates.sort();
        let keep = || permit.valid();
        for (_, path) in candidates {
            if !keep() {
                return Outcome::status("stopped");
            }
            read_one(
                &path,
                &window,
                allowed_since,
                &keep,
                &record.sent,
                &mut fresh,
                &mut outcome,
            );
        }
    }
    let merged = with_owner(&permit.key, |owner| {
        if !permit.valid_in(owner) {
            return false;
        }
        for (hash, list) in std::mem::take(&mut fresh) {
            owner
                .pending
                .entry(hash)
                .and_modify(|kept| {
                    kept.first_seen_nanos = kept.first_seen_nanos.min(list.first_seen_nanos)
                })
                .or_insert(list);
        }
        true
    });
    if !merged {
        return Outcome::status("stopped");
    }
    send(seen, io, &permit, &path, &mut outcome);
    outcome.pending = with_owner(&permit.key, |owner| owner.pending.len() as u64);
    outcome
}

/// Every Claude transcript under `roots` born in `window`, without
/// following links. False when a folder could not be listed (a root that
/// does not exist is empty).
fn list_window(
    roots: &[PathBuf],
    window: &Range<i128>,
    out: &mut Vec<(i128, PathBuf)>,
    outcome: &mut Outcome,
) -> bool {
    let mut complete = true;
    let mut folders: Vec<PathBuf> = roots.to_vec();
    while let Some(folder) = folders.pop() {
        let entries = match std::fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "jsonl") {
                match entry
                    .metadata()
                    .ok()
                    .map(|metadata| crate::snapshots::file_birth_nanos(&metadata))
                {
                    Some(Some(birth)) if window.contains(&birth) => out.push((birth, path)),
                    Some(Some(_)) => {}
                    Some(None) => outcome.no_birth += 1,
                    None => {}
                }
            }
        }
    }
    complete
}

/// Reads one opening and keeps its new lists in `fresh`.
fn read_one(
    path: &Path,
    window: &Range<i128>,
    allowed_since: i128,
    keep: &dyn Fn() -> bool,
    sent: &BTreeSet<String>,
    fresh: &mut BTreeMap<String, Pending>,
    outcome: &mut Outcome,
) {
    let (opening, bytes) = match replay_claude_opening(path, window, allowed_since, keep) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            outcome.gone += 1;
            return;
        }
        Err(_) => {
            outcome.read_failed += 1;
            return;
        }
    };
    outcome.bytes += bytes;
    if bytes > 0 {
        outcome.files += 1;
    }
    let (start, lists) = match opening {
        CatalogOpening::Lists { start_nanos, lists } => (start_nanos, lists),
        CatalogOpening::Unclosed => {
            outcome.unclosed += 1;
            return;
        }
        CatalogOpening::Undated => {
            outcome.undated += 1;
            return;
        }
        CatalogOpening::NotOwned => {
            outcome.not_owned += 1;
            return;
        }
        CatalogOpening::Saturated => {
            outcome.saturated += 1;
            return;
        }
        CatalogOpening::BeforeConsent => {
            outcome.before_consent += 1;
            return;
        }
        CatalogOpening::OutsideWindow => {
            outcome.outside_window += 1;
            return;
        }
        CatalogOpening::Malformed => {
            outcome.bad_lines += 1;
            return;
        }
        CatalogOpening::Stopped => return,
    };
    for list in lists {
        let list = match list {
            Ok(list) => list,
            Err(CatalogSkip::Mismatch) => {
                outcome.mismatch += 1;
                continue;
            }
            Err(CatalogSkip::Unnamed) => {
                outcome.unnamed += 1;
                continue;
            }
            Err(CatalogSkip::Withheld) => {
                outcome.withheld += 1;
                continue;
            }
            Err(CatalogSkip::Unresolved) => {
                outcome.unresolved += 1;
                continue;
            }
        };
        let hash = list_hash(&list.server_name, &list.tool_names);
        if sent.contains(&hash) {
            outcome.already_sent += 1;
            continue;
        }
        match fresh.get_mut(&hash) {
            Some(kept) => kept.first_seen_nanos = kept.first_seen_nanos.min(start),
            None => {
                outcome.new_lists += 1;
                fresh.insert(
                    hash,
                    Pending {
                        list,
                        first_seen_nanos: start,
                        too_large: false,
                    },
                );
            }
        }
    }
}

/// One list on the wire.
fn list_json(hash: &str, pending: &Pending) -> Option<Value> {
    Some(json!({
        "server_name": pending.list.server_name,
        "list_hash": hash,
        "tool_names": pending.list.tool_names,
        "deferred_count": pending.list.tool_names.len(),
        "deferred_chars": pending.list.deferred_chars,
        "first_seen_at": first_seen_at(pending.first_seen_nanos)?,
    }))
}

fn body(lists: &[Value]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&json!({
        "contract": CONTRACT,
        "agent_source": AGENT_SOURCE,
        "client_version": ottto_core::compiled_release_version(),
        "lists": lists,
    }))?)
}

/// Sends what is pending: a fresh hint must keep the permit, then each
/// chunk is admitted (permit and local switches, in the erasure turn), sent
/// and settled.
fn send(seen: &Seen<'_>, io: &Io<'_>, permit: &Permit, path: &Path, outcome: &mut Outcome) {
    let lists: Vec<(String, Value)> = with_owner(&permit.key, |owner| {
        outcome.too_large += owner
            .pending
            .values()
            .filter(|pending| pending.too_large)
            .count() as u64;
        owner
            .pending
            .iter()
            .filter(|(_, pending)| !pending.too_large)
            .filter_map(|(hash, pending)| Some((hash.clone(), list_json(hash, pending)?)))
            .collect()
    });
    if lists.is_empty() {
        return;
    }
    let Ok((hint, issued_at)) = (io.fetch_hint)() else {
        outcome.post_failed += 1;
        return;
    };
    let admitted = observe(seen, &hint, issued_at, issued_at, Mode::Confirm);
    if admitted.is_none_or(|admitted| admitted.generation != permit.generation) {
        outcome.status = "stopped";
        return;
    }
    let envelope = body(&[]).map_or(usize::MAX, |bytes| bytes.len());
    let mut chunks: VecDeque<Vec<(String, Value)>> = VecDeque::new();
    let mut chunk = Vec::new();
    // Exact sizes: the envelope with an empty list array, each list, and a
    // comma between lists.
    let mut size = envelope;
    for (hash, list) in lists {
        let bytes = serde_json::to_vec(&list).map_or(usize::MAX, |bytes| bytes.len());
        if envelope.saturating_add(bytes) > BODY_LIMIT_BYTES {
            withhold(permit, &hash, outcome);
            continue;
        }
        let mut added = bytes.saturating_add(usize::from(!chunk.is_empty()));
        if size.saturating_add(added) > BODY_LIMIT_BYTES {
            chunks.push_back(std::mem::take(&mut chunk));
            size = envelope;
            added = bytes;
        }
        size = size.saturating_add(added);
        chunk.push((hash, list));
    }
    if !chunk.is_empty() {
        chunks.push_back(chunk);
    }
    while let Some(chunk) = chunks.pop_front() {
        let admitted = crate::snapshot_sync::with_source_erasure_turn(|| {
            permit.valid() && local_open(seen.support_dir, seen.source, seen.device)
        });
        if !admitted {
            outcome.status = "stopped";
            return;
        }
        let values: Vec<Value> = chunk.iter().map(|(_, list)| list.clone()).collect();
        let Ok(payload) = body(&values) else {
            outcome.post_failed += 1;
            return;
        };
        outcome.posts += 1;
        match (io.post)(&payload) {
            Ok(Some(response)) => settle(permit, path, &chunk, &response, outcome),
            Ok(None) if chunk.len() > 1 => {
                let mut first = chunk;
                let second = first.split_off(first.len() / 2);
                chunks.push_front(second);
                chunks.push_front(first);
            }
            Ok(None) => {
                for (hash, _) in &chunk {
                    withhold(permit, hash, outcome);
                }
            }
            Err(_) => {
                outcome.post_failed += 1;
                return;
            }
        }
    }
}

/// A list the receiver cannot take in one body: kept in memory and counted,
/// not posted again.
fn withhold(permit: &Permit, hash: &str, outcome: &mut Outcome) {
    outcome.too_large += 1;
    with_owner(&permit.key, |owner| {
        if permit.valid_in(owner) {
            if let Some(pending) = owner.pending.get_mut(hash) {
                pending.too_large = true;
            }
        }
    });
}

/// Applies one response, in the erasure turn, only while the permit holds.
/// Each result must name the list at its position. Stored, duplicate and
/// final refusals settle the list (its hash joins the record); a refusal
/// reporting the gate closed or this Mac's source off ends consent.
fn settle(
    permit: &Permit,
    path: &Path,
    chunk: &[(String, Value)],
    response: &Value,
    outcome: &mut Outcome,
) {
    crate::snapshot_sync::with_source_erasure_turn(|| {
        with_owner(&permit.key, |owner| {
            if !permit.valid_in(owner) {
                return;
            }
            let results = response
                .get("results")
                .and_then(Value::as_array)
                .filter(|results| results.len() == chunk.len());
            let Some(results) = results else {
                outcome.malformed += chunk.len() as u64;
                return;
            };
            let mut settled = Vec::new();
            let mut gate_closed = false;
            let mut source_off = false;
            for ((hash, _), result) in chunk.iter().zip(results) {
                if result.get("list_hash").and_then(Value::as_str) != Some(hash.as_str()) {
                    outcome.malformed += 1;
                    continue;
                }
                let reason = result.get("reason").and_then(Value::as_str).unwrap_or("");
                match result.get("status").and_then(Value::as_str) {
                    Some("stored") => {
                        outcome.stored += 1;
                        settled.push(hash.clone());
                    }
                    Some("duplicate") => {
                        outcome.duplicate += 1;
                        settled.push(hash.clone());
                    }
                    Some("rejected") if FINAL_REASONS.contains(&reason) => {
                        outcome.rejected_final += 1;
                        settled.push(hash.clone());
                    }
                    Some("rejected") if GATE_CLOSED_REASONS.contains(&reason) => {
                        outcome.gate_refused += 1;
                        gate_closed = true;
                    }
                    Some("rejected") if reason == SOURCE_OFF_REASON => {
                        outcome.gate_refused += 1;
                        source_off = true;
                    }
                    _ => outcome.kept += 1,
                }
            }
            if gate_closed {
                owner.close_gate(path);
                return;
            }
            if !settled.is_empty() {
                let mut record = load(path)
                    .filter(|record| {
                        record.identity_sha256 == permit.identity && record.epoch == permit.epoch
                    })
                    .unwrap_or_else(|| Record {
                        v: RECORD_VERSION,
                        identity_sha256: permit.identity.clone(),
                        epoch: permit.epoch,
                        sent: BTreeSet::new(),
                    });
                for hash in &settled {
                    owner.pending.remove(hash);
                    record.sent.insert(hash.clone());
                }
                if save(path, &record).is_err() {
                    outcome.write_failed += 1;
                }
            }
            if source_off {
                owner.stop(path, false);
            }
        })
    });
}

#[cfg(test)]
mod tests;
