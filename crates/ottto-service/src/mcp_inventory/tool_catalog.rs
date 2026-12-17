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
use std::sync::atomic::{AtomicBool, Ordering};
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
/// permits end), the authority count, the latest known Off, the newest
/// epoch seen, this run's consent, whether the record holds no sent hashes
/// since the last closed gate, a closed gate whose record change failed (its
/// sent hashes are not trusted again in this run), the uninstall fence, and
/// the lists not yet settled (names in memory only).
#[derive(Default)]
struct Owner {
    generation: u64,
    /// Bumped by every local stop, logout, kill switch, forget and account
    /// change: a pass that read its credentials before one cannot mint a
    /// permit.
    authority: u64,
    /// The latest instant an Off was known: the issue time of a closed hint
    /// or the time of a local stop. A closed hint always applies, whatever
    /// its age; an On fetched before this grants nothing.
    off_at: Option<SystemTime>,
    /// Per destination (`identity_sha256`): the newest server epoch an
    /// open hint named there; an older one never reopens work. A hint
    /// another pass fetched counts for the destination consent is held at.
    latest_epoch: BTreeMap<String, u64>,
    consent: Option<Consent>,
    /// Logout, forget or an account change is replacing the credentials:
    /// no permit is minted or valid until it ends (stays set if it fails).
    changing: bool,
    gate_clean: bool,
    revoked: bool,
    fenced: bool,
    pending: BTreeMap<String, Pending>,
}

impl Owner {
    fn end_permits(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.pending.clear();
    }

    fn note_off(&mut self, at: SystemTime) {
        self.off_at = Some(self.off_at.map_or(at, |off| off.max(at)));
    }

    /// A closed gate: consent ends and the record keeps only its final
    /// refusals (deleted when it has none).
    fn close_gate(&mut self, path: &Path) {
        self.end_permits();
        self.consent = None;
        if self.gate_clean {
            return;
        }
        let cleared = clear_sent(path);
        self.revoked = cleared.is_err();
        self.gate_clean = cleared.is_ok();
    }

    /// A local stop, logout, kill switch, forget or account change, in
    /// memory: consent and permits end and older credentials and On hints
    /// grant nothing. The caller then waits out any POST in flight.
    fn stop(&mut self) {
        self.end_permits();
        self.consent = None;
        self.authority = self.authority.wrapping_add(1);
        self.note_off(SystemTime::now());
    }

    fn permit(&self, key: &OwnerKey) -> Option<Permit> {
        let consent = self.consent.as_ref()?;
        Some(Permit {
            key: key.clone(),
            generation: self.generation,
            authority: self.authority,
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
/// Held from a POST's last permit check until its answer: every local stop
/// waits on it, so no POST starts after a stop returns. Never taken while
/// `OWNERS` or the erasure turn is wanted inside it, except `OWNERS` itself.
static DISPATCH: Mutex<()> = Mutex::new(());

/// Set in a process that must never touch the catalog (the context
/// composition worker): no hint is observed and no record is written there.
static OFF_IN_THIS_PROCESS: AtomicBool = AtomicBool::new(false);

/// Called first by a worker process: the catalog is the daemon's alone.
pub(crate) fn off_in_this_process() {
    OFF_IN_THIS_PROCESS.store(true, Ordering::SeqCst);
}

fn off_here() -> bool {
    OFF_IN_THIS_PROCESS.load(Ordering::SeqCst)
}

#[cfg(test)]
thread_local! {
    /// Runs on the sending thread just before a POST's last check.
    static BEFORE_DISPATCH: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Waits for a POST in flight to end.
fn dispatch_barrier() {
    drop(DISPATCH.lock().unwrap_or_else(PoisonError::into_inner));
}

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
    /// Hashes of the lists the server stored or already had.
    sent: BTreeSet<String>,
    /// Hashes of the lists the server refused for good: kept across gate
    /// changes; a new destination, a new epoch or forget clears them.
    #[serde(default)]
    refused: BTreeSet<String>,
}

impl Record {
    fn settled(&self, hash: &str) -> bool {
        self.sent.contains(hash) || self.refused.contains(hash)
    }
}

/// A closed gate's change on disk: the sent hashes go; a record with final
/// refusals keeps them, one without is deleted.
fn clear_sent(path: &Path) -> std::io::Result<()> {
    match load(path) {
        Some(record) if !record.refused.is_empty() => {
            if record.sent.is_empty() {
                return Ok(());
            }
            save(
                path,
                &Record {
                    sent: BTreeSet::new(),
                    ..record
                },
            )
        }
        _ => remove(path),
    }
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
    if off_here() {
        return Err(std::io::Error::other("catalog off in this process"));
    }
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    ottto_core::write_owner_only_file_atomic(path, &bytes)?;
    sync_parent(path)
}

fn remove(path: &Path) -> std::io::Result<()> {
    if off_here() {
        return Err(std::io::Error::other("catalog off in this process"));
    }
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
        && super::inventory_harvest_enabled(hint)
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
    /// [`authority`] read before this pass read its credentials.
    pub(crate) authority: u64,
}

/// The authority count a pass reads before its credentials: a later stop or
/// account change makes every hint it fetches grant nothing.
pub(crate) fn authority(support_dir: &Path) -> u64 {
    with_owner(
        &owner_key(support_dir, SnapshotSource::ClaudeCode),
        |owner| owner.authority,
    )
}

/// Leave to read and send under one generation, epoch and destination.
pub(crate) struct Permit {
    key: OwnerKey,
    generation: u64,
    /// The credential generation it was minted under: logout, forget and
    /// account change bump it once they start and again once the old
    /// credentials are gone, and the POST re-checks it under `DISPATCH`.
    authority: u64,
    epoch: u64,
    identity: String,
}

impl Permit {
    fn valid_in(&self, owner: &Owner) -> bool {
        !owner.fenced
            && !owner.changing
            && owner.generation == self.generation
            && owner.authority == self.authority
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

/// A hint another daemon pass fetched (the 5-minute pass, the terminal
/// receipt, the context-footprint harvest); `issued_at` is when its fetch
/// began. It can only end consent. Catalog fields absent there are the
/// server's closed gate (it sends them only while every switch is on); a
/// path that does not decode them (the collector check-in) never calls this.
/// Never called in a worker process.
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
        authority: 0,
    };
    observe(&seen, hint, issued_at, issued_at, Mode::Revoke);
}

/// One owner for every hint. A closed hint always ends consent, however old.
/// An open hint fetched before the latest known Off, naming an epoch older
/// than the newest seen at its destination, or (to confirm or establish)
/// fetched by a pass
/// whose credentials predate a stop grants nothing. A newer epoch ends the
/// current permits at once. `now` is the local clock at receipt.
fn observe(
    seen: &Seen<'_>,
    hint: &ActivityHintResponse,
    issued_at: SystemTime,
    now: SystemTime,
    mode: Mode,
) -> Option<Permit> {
    if seen.source != SnapshotSource::ClaudeCode || off_here() {
        return None;
    }
    let hint_open = hint_open(hint);
    let key = owner_key(seen.support_dir, seen.source);
    let path = record_path(seen.support_dir, seen.source);
    if !hint_open && closed_and_idle(&key, issued_at, &path) {
        return None;
    }
    let local_open = hint_open && local_open(seen.support_dir, seen.source, seen.device);
    let identity = sha256_hex(seen.identity.as_bytes());
    let mut stopped_locally = false;
    let permit = crate::snapshot_sync::with_source_erasure_turn(|| {
        with_owner(&key, |owner| {
            if owner.fenced {
                return None;
            }
            if !hint_open {
                owner.note_off(issued_at);
                owner.close_gate(&path);
                return None;
            }
            if owner.off_at.is_some_and(|off| issued_at < off) {
                return None;
            }
            if !local_open {
                owner.stop();
                stopped_locally = true;
                return None;
            }
            let epoch = hint.mcp_tool_catalog_epoch?;
            // The latch is per destination: another pass's hint counts for
            // the destination consent is held at (none held: no latch).
            let latched_at = match mode {
                Mode::Revoke => owner
                    .consent
                    .as_ref()
                    .map(|consent| consent.identity.clone()),
                Mode::Confirm | Mode::Establish => Some(identity.clone()),
            };
            if let Some(destination) = latched_at {
                let latest = owner.latest_epoch.entry(destination).or_insert(epoch);
                if epoch < *latest {
                    return None;
                }
                *latest = epoch;
            }
            let current = owner
                .consent
                .as_ref()
                .is_some_and(|consent| consent.epoch == epoch);
            if owner.consent.is_some() && !current {
                // Old-epoch work ends now; only the tick arms the new epoch.
                owner.end_permits();
            }
            if mode == Mode::Revoke || owner.changing || seen.authority != owner.authority {
                return None;
            }
            let same_destination = owner
                .consent
                .as_ref()
                .is_some_and(|consent| consent.identity == identity);
            if current && same_destination {
                return owner.permit(&key);
            }
            if mode == Mode::Confirm {
                return None;
            }
            establish(owner, &path, hint, now, epoch, identity)?;
            owner.permit(&key)
        })
    });
    if stopped_locally {
        // A local switch found off is a local stop: wait out a POST in flight.
        dispatch_barrier();
    }
    permit
}

/// A closed hint: its issue time joins the latest known Off. True when
/// nothing is held and the record holds no sent hashes (nothing more to do,
/// no erasure turn).
fn closed_and_idle(key: &OwnerKey, issued_at: SystemTime, path: &Path) -> bool {
    let (idle, clean) = with_owner(key, |owner| {
        owner.note_off(issued_at);
        (
            owner.consent.is_none() && !owner.revoked && owner.pending.is_empty(),
            owner.gate_clean,
        )
    });
    idle && (clean || !path.exists())
}

/// Arms consent for `epoch` at `identity`. In a run that already held
/// consent for this destination (an epoch change), the cursor goes back to
/// the run's `allowed_since` (never before the new hint's cutoff): one more
/// pass, with the sent and refused hashes cleared. Otherwise consent starts
/// now and the record's hashes carry over when destination and epoch match.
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
        Some(allowed_since) => allowed_since.max(hint_cutoff(hint)?),
        None => allowed_since(hint, now)?,
    };
    owner.end_permits();
    owner.consent = None;
    let kept = (!owner.revoked && resend.is_none())
        .then(|| load(path))
        .flatten()
        .filter(|record| record.identity_sha256 == identity && record.epoch == epoch);
    let record = match kept {
        Some(record) => record,
        None => Record {
            v: RECORD_VERSION,
            identity_sha256: identity.clone(),
            epoch,
            ..Record::default()
        },
    };
    if load(path).as_ref() != Some(&record) {
        save(path, &record).ok()?;
    }
    owner.revoked = false;
    owner.gate_clean = record.sent.is_empty();
    owner.consent = Some(Consent {
        allowed_since,
        epoch,
        identity,
        cursor: allowed_since,
    });
    Some(())
}

/// The hint's `consent_since`, Unix nanoseconds.
fn hint_cutoff(hint: &ActivityHintResponse) -> Option<i128> {
    hint.mcp_tool_catalog_consent_since
        .as_deref()
        .and_then(rfc3339_nanos)
}

/// The later of the local clock at receipt, the hint's `server_time` and its
/// `consent_since`.
fn allowed_since(hint: &ActivityHintResponse, now: SystemTime) -> Option<i128> {
    let consent_since = hint_cutoff(hint)?;
    let server_time = rfc3339_nanos(&hint.server_time).unwrap_or(0);
    Some(system_nanos(now).max(server_time).max(consent_since))
}

/// Pause or grant drop, called inside the source erasure turn: consent
/// ends, the record stays; returns once no POST is in flight.
pub(crate) fn stop_locked(support_dir: &Path, source: SnapshotSource) {
    with_owner(&owner_key(support_dir, source), Owner::stop);
    dispatch_barrier();
}

/// Logout, kill switch, account change (`forget` false: the record stays)
/// or forgetting this Mac (`forget` true: the record goes, and a failed
/// deletion is returned). Returns once no POST is in flight.
pub(crate) fn stop(support_dir: &Path, forget: bool) -> std::io::Result<()> {
    let source = SnapshotSource::ClaudeCode;
    let key = owner_key(support_dir, source);
    with_owner(&key, Owner::stop);
    dispatch_barrier();
    if !forget {
        return Ok(());
    }
    let path = record_path(support_dir, source);
    crate::snapshot_sync::with_source_erasure_turn(|| {
        let removed = remove(&path);
        with_owner(&key, |owner| {
            owner.revoked |= removed.is_err();
            owner.gate_clean = removed.is_ok();
        });
        removed
    })
}

/// Logout, forget or an account change starts replacing the credentials:
/// a stop (see [`stop`]), and no permit until [`end_credential_change`].
pub(crate) fn begin_credential_change(support_dir: &Path, forget: bool) -> std::io::Result<()> {
    with_owner(
        &owner_key(support_dir, SnapshotSource::ClaudeCode),
        |owner| owner.changing = true,
    );
    stop(support_dir, forget)
}

/// The old credentials are gone: another stop (a pass that read them while
/// they changed gets no permit; on forget a record it wrote goes again),
/// then permits may be minted under the new authority.
pub(crate) fn end_credential_change(support_dir: &Path, forget: bool) -> std::io::Result<()> {
    let stopped = stop(support_dir, forget);
    with_owner(
        &owner_key(support_dir, SnapshotSource::ClaudeCode),
        |owner| owner.changing = false,
    );
    stopped
}

/// Uninstall: no later write or send in this process.
pub(crate) fn fence_for_uninstall(support_dir: &Path) {
    with_owner(
        &owner_key(support_dir, SnapshotSource::ClaudeCode),
        |owner| {
            owner.stop();
            owner.fenced = true;
        },
    );
    dispatch_barrier();
}

/// What one tick did; counts only (logged as `mcp_tool_catalog_metrics`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) status: &'static str,
    /// The send-time answer predates an Off seen meanwhile.
    newer_off: bool,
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
    pub(crate) current: &'a dyn Fn() -> bool,
    /// The source's transcript roots (`registered_scan_roots`).
    pub(crate) roots: &'a dyn Fn() -> Result<Vec<PathBuf>>,
    /// A fresh activity hint and the instant its fetch began.
    pub(crate) fetch_hint: &'a dyn Fn() -> Result<(ActivityHintResponse, SystemTime)>,
    /// One POST; `Ok(None)` is HTTP 413.
    pub(crate) post: &'a dyn Fn(&[u8]) -> Result<Option<Value>>,
}

thread_local! {
    /// The running inventory pass's [`authority`], read before it loaded
    /// its credentials (see [`begin_pass`]).
    static PASS_AUTHORITY: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Ends the inventory pass's catalog authority with the pass.
pub(crate) struct Pass(());

impl Drop for Pass {
    fn drop(&mut self) {
        PASS_AUTHORITY.with(|held| held.set(None));
    }
}

/// An inventory pass begins: called before it loads its credentials, so a
/// stop or account change after this point leaves the pass no permit.
pub(crate) fn begin_pass(support_dir: &Path) -> Pass {
    PASS_AUTHORITY.with(|held| held.set(Some(authority(support_dir))));
    Pass(())
}

/// The kill switch was found on: the catalog's consent ends (its hashes
/// stay; a local stop cannot fail), and the inventory pass does nothing.
pub(crate) fn stop_for_kill_switch(support_dir: &Path) -> Result<()> {
    let _ = stop(support_dir, false);
    Ok(())
}

/// One source's inventory hint, as the catalog sees it: where it was
/// fetched, under which authority, and when the fetch began.
pub(crate) struct Inventory<'a> {
    support_dir: &'a Path,
    source: SnapshotSource,
    device: &'a LocalDeviceBinding,
    identity: &'a str,
    authority: u64,
    issued_at: SystemTime,
}

impl<'a> Inventory<'a> {
    /// Called just before the hint is fetched.
    pub(crate) fn new(
        support_dir: &'a Path,
        source: SnapshotSource,
        device: &'a LocalDeviceBinding,
        identity: &'a str,
    ) -> Self {
        let authority = PASS_AUTHORITY
            .with(std::cell::Cell::get)
            .unwrap_or_else(|| authority(support_dir));
        Self {
            support_dir,
            source,
            device,
            identity,
            authority,
            issued_at: SystemTime::now(),
        }
    }

    /// The catalog first, before every inventory-only return: it observes
    /// this hint (an Off revokes it) and, with a permit, reads new openings
    /// and sends their lists. Claude Code only. Says what the send-time
    /// recheck means for the containing inventory pass.
    pub(crate) fn observe(
        &self,
        client: &SnapshotApiClient,
        relay_token: &str,
        home: &Path,
        hint: &ActivityHintResponse,
    ) -> Recheck {
        if self.source != SnapshotSource::ClaudeCode {
            return Recheck::Unchanged;
        }
        let seen = Seen {
            support_dir: self.support_dir,
            source: self.source,
            device: self.device,
            identity: self.identity,
            authority: self.authority,
        };
        let (outcome, rechecked) = run_tick(client, relay_token, &seen, home, hint, self.issued_at);
        if outcome.status != "no_permit" {
            eprintln!("mcp_tool_catalog_metrics {outcome}");
        }
        if outcome.newer_off {
            return Recheck::Stale;
        }
        rechecked.map_or(Recheck::Unchanged, |hint| Recheck::Newer(Box::new(hint)))
    }
}

/// What the catalog's send-time recheck means for the inventory pass that
/// ran it. A recheck happens only under a permit, which the pass's own
/// answer granted, so it can only narrow what that answer allowed.
pub(crate) enum Recheck {
    /// No recheck answer arrived: the pass's own answer stands.
    Unchanged,
    /// A newer answer: the pass decides on it.
    Newer(Box<ActivityHintResponse>),
    /// The answer predates an Off seen meanwhile: the pass stops.
    Stale,
}

/// POST one `mcp_tool_catalog.v1` body (Claude relay token). `Ok(None)` is
/// HTTP 413: the receiver refused the body's size.
fn post_catalog(
    client: &SnapshotApiClient,
    relay_token: &str,
    body: &[u8],
) -> Result<Option<Value>> {
    use crate::snapshot_client::{relay_sent, relay_token_upload_response};
    let sent = relay_sent(
        relay_token,
        client
            .relay_token_post("/api/v1/mcp/tool-catalog", relay_token)
            .set("Content-Type", "application/json")
            .send_bytes(body),
    );
    if matches!(&sent, Err(ureq::Error::Status(413, _))) {
        return Ok(None);
    }
    relay_token_upload_response(sent, "mcp tool catalog").map(Some)
}

/// The production edges for one inventory tick, with the send-time
/// recheck's hint when one arrived.
pub(crate) fn run_tick(
    client: &SnapshotApiClient,
    relay_token: &str,
    seen: &Seen<'_>,
    home: &Path,
    hint: &ActivityHintResponse,
    issued_at: SystemTime,
) -> (Outcome, Option<ActivityHintResponse>) {
    let Ok(scope) =
        crate::snapshot_roots::confirmed::Scope::capture(seen.support_dir, home, seen.source)
    else {
        return (Outcome::status("stopped"), None);
    };
    let roots = || {
        let mut roots = crate::snapshot_roots::registered_scan_roots(seen.source, home)?;
        scope.append(&mut roots);
        Ok(roots)
    };
    let rechecked = std::cell::RefCell::new(None);
    let fetch_hint = || {
        let issued_at = SystemTime::now();
        crate::snapshot_sync::small_source_upload(seen.source, || {
            client.get_activity_hint(relay_token)
        })
        .map(|hint| {
            *rechecked.borrow_mut() = Some(hint.clone());
            (hint, issued_at)
        })
    };
    let post = |body: &[u8]| {
        crate::snapshot_sync::small_source_upload(seen.source, || {
            post_catalog(client, relay_token, body)
        })
    };
    let io = Io {
        current: &|| scope.current(),
        roots: &roots,
        fetch_hint: &fetch_hint,
        post: &post,
    };
    let outcome = tick(seen, &io, hint, issued_at, SystemTime::now());
    (outcome, rechecked.take())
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
                if !(io.current)() {
                    return Outcome::status("stopped");
                }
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
        for (_, path, object) in candidates {
            if !keep() {
                return Outcome::status("stopped");
            }
            read_one(
                &path,
                object,
                &window,
                allowed_since,
                &keep,
                &record,
                &mut fresh,
                &mut outcome,
            );
        }
    }
    if !(io.current)() {
        return Outcome::status("stopped");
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

/// The file object behind `metadata` (device and inode), where the
/// platform has one.
fn object_identity(metadata: &std::fs::Metadata) -> Option<[u64; 2]> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some([metadata.dev(), metadata.ino()])
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

/// Every Claude transcript under `roots` born in `window`, without
/// following links, each file object once (overlapping roots and hard
/// links list it once). False when a folder could not be listed (a root
/// that does not exist is empty).
fn list_window(
    roots: &[PathBuf],
    window: &Range<i128>,
    out: &mut Vec<(i128, PathBuf, Option<[u64; 2]>)>,
    outcome: &mut Outcome,
) -> bool {
    let mut complete = true;
    let mut objects = BTreeSet::new();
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
                let Ok(metadata) = entry.metadata() else {
                    continue;
                };
                let object = object_identity(&metadata);
                match crate::snapshots::file_birth_nanos(&metadata) {
                    Some(birth) if window.contains(&birth) => {
                        if object.is_none_or(|object| objects.insert(object)) {
                            out.push((birth, path, object));
                        }
                    }
                    Some(_) => {}
                    None => outcome.no_birth += 1,
                }
            }
        }
    }
    complete
}

/// Reads one opening and keeps its new lists in `fresh`.
#[expect(clippy::too_many_arguments, reason = "one opening's read inputs")]
fn read_one(
    path: &Path,
    object: Option<[u64; 2]>,
    window: &Range<i128>,
    allowed_since: i128,
    keep: &dyn Fn() -> bool,
    record: &Record,
    fresh: &mut BTreeMap<String, Pending>,
    outcome: &mut Outcome,
) {
    let (opening, bytes) = match replay_claude_opening(path, object, window, allowed_since, keep) {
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
        if record.settled(&hash) {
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

/// Sends what is pending: one fresh hint must confirm the permit for the
/// drain, then each chunk is admitted (permit and local switches) and sent
/// under the dispatch lock, and settled.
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
        outcome.newer_off = with_owner(&permit.key, |owner| {
            owner.off_at.is_some_and(|off| issued_at < off)
        });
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
        let values: Vec<Value> = chunk.iter().map(|(_, list)| list.clone()).collect();
        let Ok(payload) = body(&values) else {
            outcome.post_failed += 1;
            return;
        };
        // The last check and the POST hold the dispatch lock every stop
        // waits on: a stop either ends this permit first or waits for the
        // answer. A local switch found off here is a local stop.
        #[cfg(test)]
        BEFORE_DISPATCH.with(|hook| {
            if let Some(hook) = hook.borrow().as_ref() {
                hook();
            }
        });
        let answer = {
            let _dispatch = DISPATCH.lock().unwrap_or_else(PoisonError::into_inner);
            if !permit.valid() {
                outcome.status = "stopped";
                return;
            }
            if !local_open(seen.support_dir, seen.source, seen.device) {
                with_owner(&permit.key, Owner::stop);
                outcome.status = "stopped";
                return;
            }
            if !(io.current)() {
                outcome.status = "stopped";
                return;
            }
            outcome.posts += 1;
            (io.post)(&payload)
        };
        match answer {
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
/// Each result must name the list at its position. Stored and duplicate
/// settle the list into the sent hashes, a final refusal into the refused
/// hashes; a refusal reporting the gate closed or this Mac's source off
/// ends consent.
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
            let mut refused = Vec::new();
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
                        refused.push(hash.clone());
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
            if !settled.is_empty() || !refused.is_empty() {
                let mut record = load(path)
                    .filter(|record| {
                        record.identity_sha256 == permit.identity && record.epoch == permit.epoch
                    })
                    .unwrap_or_else(|| Record {
                        v: RECORD_VERSION,
                        identity_sha256: permit.identity.clone(),
                        epoch: permit.epoch,
                        ..Record::default()
                    });
                for hash in &settled {
                    owner.pending.remove(hash);
                    record.sent.insert(hash.clone());
                }
                for hash in &refused {
                    owner.pending.remove(hash);
                    record.refused.insert(hash.clone());
                }
                owner.gate_clean &= settled.is_empty();
                if save(path, &record).is_err() {
                    outcome.write_failed += 1;
                }
            }
            if gate_closed {
                owner.close_gate(path);
            } else if source_off {
                owner.stop();
            }
        })
    });
}

#[cfg(test)]
mod tests;
