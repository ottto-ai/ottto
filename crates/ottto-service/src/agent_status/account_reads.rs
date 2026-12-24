//! The server's "account reads" setting: whether this Mac may ask Anthropic or
//! OpenAI about the account (limits, plan, whose login a token is). One
//! remembered answer per connection and one check right before each such read.
//! While the setting is off, provider limits are also left out of every status.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use ottto_core::account_store::DEVICE_FILE_NAME;
use ottto_core::FileDeviceStore;
use ottto_protocol::{
    AgentDiagnosticSeverity, AgentStatusDiagnostic, AgentStatusSnapshot, SourceKind,
};
use serde::{Deserialize, Serialize};

use super::{unsupported_quota_window, AgentStatusCollection};
use crate::snapshots::SnapshotSource;

const ACCOUNT_READS_FILE: &str = "account-reads.json";
const SCHEMA_VERSION: u16 = 1;

/// Marks a status collected while the setting was off: its limits are only
/// those the coding app itself saved on this Mac.
pub(crate) const ACCOUNT_READS_OFF_CODE: &str = "account_reads_off";
pub(crate) const ACCOUNT_READS_OFF_MESSAGE: &str =
    "Account checks are off in the Ottto settings: Ottto asks the provider nothing about this account.";

/// Why a read wants to start. The caller says it; it is never inferred. The
/// reads that finish a Codex sign-in a person started are never held and do
/// not ask (`codex::bindings::read_registered_codex_home_for_setup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountRead {
    /// A schedule, a start, a status request or the sign-in renewal.
    Automatic,
    /// A person asked for the limits now. Allowed while the app is paused.
    ByHand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadHeld {
    /// The setting is off.
    Off,
    /// This connection has not had its first answer.
    Waiting,
    /// The app is paused on this Mac.
    Paused,
}

/// The last answer that counts, for the connection `device_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Remembered {
    schema_version: u16,
    device_id: String,
    answer: Answer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    On,
    Off,
    /// The server answered without the setting: as before the setting existed.
    NotStated,
}

/// Which answers in flight still count, and an "off" that could not be saved.
#[derive(Default)]
struct Fence {
    /// Answers requested before this belong to an earlier connection.
    connection_since: Option<Instant>,
    /// Answers requested before this cannot end an "off".
    off_since: Option<Instant>,
    unsaved_off: bool,
}

/// By support dir: one entry in the daemon.
static FENCES: Mutex<BTreeMap<PathBuf, Fence>> = Mutex::new(BTreeMap::new());

fn fences() -> MutexGuard<'static, BTreeMap<PathBuf, Fence>> {
    FENCES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The daemon's support dir. A unit test that chose none gets a scratch dir,
/// never the real one.
fn support_dir() -> PathBuf {
    #[cfg(test)]
    if std::env::var_os("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR").is_none() {
        return std::env::temp_dir().join(format!("ottto-account-reads-{}", std::process::id()));
    }
    ottto_core::default_support_dir()
}

/// What a restart of the daemon forgets.
#[cfg(test)]
pub(super) fn forget_memory_for_restart() {
    fences().clear();
}

/// `Err`: there is a file, but it cannot be used.
fn remembered(dir: &Path) -> Result<Option<Remembered>, ()> {
    match std::fs::read(dir.join(ACCOUNT_READS_FILE)) {
        Ok(bytes) => serde_json::from_slice::<Remembered>(&bytes)
            .ok()
            .filter(|saved| saved.schema_version == SCHEMA_VERSION)
            .map(Some)
            .ok_or(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// The Ottto registration of this Mac: `Ok(None)` when it is not connected.
fn connected_device(dir: &Path) -> Result<Option<String>, ()> {
    FileDeviceStore::new(dir.join(DEVICE_FILE_NAME))
        .load()
        .map(|device| device.map(|device| device.device_id))
        .map_err(|_| ())
}

fn setting_held(dir: &Path, unsaved_off: bool) -> Option<ReadHeld> {
    let remembered = remembered(dir);
    if unsaved_off || matches!(&remembered, Ok(Some(saved)) if saved.answer == Answer::Off) {
        return Some(ReadHeld::Off);
    }
    match (remembered, connected_device(dir)) {
        (Ok(Some(saved)), Ok(Some(device))) if saved.device_id == device => None,
        // Never connected, or signed out without an "off".
        (Ok(_), Ok(None)) => None,
        _ => Some(ReadHeld::Waiting),
    }
}

fn setting_held_now(dir: &Path) -> Option<ReadHeld> {
    let fences = fences();
    setting_held(dir, fences.get(dir).is_some_and(|fence| fence.unsaved_off))
}

/// The one check before each account read, right before the read starts and
/// after any wait for a lock or a token. `None`: it may start.
pub(crate) fn account_read_held(source: SnapshotSource, read: AccountRead) -> Option<ReadHeld> {
    account_read_held_in(&support_dir(), source, read)
}

pub(crate) fn account_read_held_in(
    dir: &Path,
    source: SnapshotSource,
    read: AccountRead,
) -> Option<ReadHeld> {
    if let Some(held) = setting_held_now(dir) {
        return Some(held);
    }
    (read == AccountRead::Automatic && crate::snapshot_sync::source_paused(dir, source))
        .then_some(ReadHeld::Paused)
}

/// The setting is off: no status shows or sends limits read from a provider.
pub(crate) fn account_reads_off() -> bool {
    account_reads_off_in(&support_dir())
}

pub(super) fn account_reads_off_in(dir: &Path) -> bool {
    setting_held_now(dir) == Some(ReadHeld::Off)
}

/// This connection still needs its first answer.
pub(crate) fn account_reads_waiting() -> bool {
    setting_held_now(&support_dir()) == Some(ReadHeld::Waiting)
}

/// The setting in a hint answered to `device_id`, requested at `requested_at`.
/// Only an explicit "on" requested after an "off" ends that "off".
pub(crate) fn note_account_reads_answer(
    device_id: &str,
    requested_at: Instant,
    enabled: Option<bool>,
) {
    let dir = support_dir();
    let mut fences = fences();
    let fence = fences.entry(dir.clone()).or_default();
    if fence
        .connection_since
        .is_some_and(|since| requested_at < since)
    {
        return;
    }
    if connected_device(&dir) != Ok(Some(device_id.to_string())) {
        return;
    }
    let before = setting_held(&dir, fence.unsaved_off);
    let saved = remembered(&dir).ok().flatten();
    let answer = match enabled {
        Some(false) => Answer::Off,
        Some(true) => Answer::On,
        None => Answer::NotStated,
    };
    if answer == Answer::Off {
        fence.off_since = Some(Instant::now());
    } else if before == Some(ReadHeld::Off) {
        let own_off = fence.unsaved_off
            || saved
                .as_ref()
                .is_some_and(|saved| saved.device_id == device_id);
        if (answer == Answer::NotStated && own_off)
            || fence.off_since.is_some_and(|since| requested_at < since)
        {
            return;
        }
    }
    let next = Remembered {
        schema_version: SCHEMA_VERSION,
        device_id: device_id.to_string(),
        answer,
    };
    if saved.as_ref() != Some(&next) || fence.unsaved_off {
        let path = dir.join(ACCOUNT_READS_FILE);
        let written = serde_json::to_vec(&next)
            .map_err(std::io::Error::from)
            .and_then(|body| ottto_core::write_owner_only_file_atomic(&path, &body));
        match (written, answer) {
            (Ok(()), _) => fence.unsaved_off = false,
            (Err(error), Answer::Off) => {
                // Without the older answer a restart waits instead of reading.
                fence.unsaved_off = true;
                let _ = std::fs::remove_file(&path);
                eprintln!("account reads: off, not saved ({:?})", error.kind());
            }
            (Err(error), _) => {
                eprintln!("account reads: answer not saved ({:?})", error.kind());
                return;
            }
        }
    }
    let after = setting_held(&dir, fence.unsaved_off);
    drop(fences);
    if before == after {
        return;
    }
    eprintln!(
        "account reads: {}",
        if after.is_some() {
            "off by the server's setting"
        } else {
            "on"
        }
    );
    if after.is_none() {
        super::wake_codex_quota_scheduler();
    }
    for source in [SourceKind::ClaudeCode, SourceKind::Codex] {
        crate::agent_status_refresh::request(&source);
    }
}

/// Sign-out, an account change or "Forget this Mac", before and after the
/// credentials change. An "off" outlives a sign-out; any other answer ends
/// with its connection. Only `forget` drops an "off".
pub(crate) fn account_reads_connection_changed(forget: bool) -> std::io::Result<()> {
    let dir = support_dir();
    let mut fences = fences();
    let fence = fences.entry(dir.clone()).or_default();
    fence.connection_since = Some(Instant::now());
    if !forget && setting_held(&dir, fence.unsaved_off) == Some(ReadHeld::Off) {
        return Ok(());
    }
    match std::fs::remove_file(dir.join(ACCOUNT_READS_FILE)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fence.unsaved_off = false;
    fence.off_since = None;
    Ok(())
}

pub(super) fn marked_account_reads_off(snapshot: &AgentStatusSnapshot) -> bool {
    snapshot
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == ACCOUNT_READS_OFF_CODE)
}

pub(super) fn mark_account_reads_off(snapshot: &mut AgentStatusSnapshot) {
    if snapshot.source != SourceKind::Pi && !marked_account_reads_off(snapshot) {
        snapshot.diagnostics.push(AgentStatusDiagnostic::source(
            ACCOUNT_READS_OFF_CODE,
            AgentDiagnosticSeverity::Info,
            ACCOUNT_READS_OFF_MESSAGE,
        ));
    }
}

/// Collects with `collect`, marking the statuses when the setting was off from
/// start to end.
pub(crate) fn collect_noting_account_reads(
    collect: impl FnOnce() -> AgentStatusCollection,
) -> AgentStatusCollection {
    let off = account_reads_off();
    let mut collection = collect();
    if off && account_reads_off() {
        collection
            .snapshots
            .iter_mut()
            .for_each(mark_account_reads_off);
        mark_account_reads_off(&mut collection.source_health_snapshot);
    }
    collection
}

/// While the setting is off, a status collected before it was turned off loses
/// its limits. Every status leaves the daemon through here.
pub(crate) fn without_withheld_limits(mut snapshot: AgentStatusSnapshot) -> AgentStatusSnapshot {
    if snapshot.source == SourceKind::Pi
        || marked_account_reads_off(&snapshot)
        || !account_reads_off()
    {
        return snapshot;
    }
    snapshot.quota_windows = vec![unsupported_quota_window("usage")];
    snapshot.credit_balances.clear();
    snapshot.capabilities.retain(|capability| {
        !matches!(capability.capability.as_str(), "quota_windows" | "credits")
    });
    // These two name limits in their text.
    snapshot.diagnostics.retain(|diagnostic| {
        !matches!(
            diagnostic.code.as_str(),
            "codex_rate_limit_pools_observed" | "codex_reset_credit_details_observed"
        )
    });
    mark_account_reads_off(&mut snapshot);
    snapshot
}

/// [`without_withheld_limits`] for a kept collection.
pub(crate) fn collection_without_withheld_limits(
    collection: std::sync::Arc<AgentStatusCollection>,
) -> std::sync::Arc<AgentStatusCollection> {
    let stale = |snapshot: &AgentStatusSnapshot| {
        snapshot.source != SourceKind::Pi && !marked_account_reads_off(snapshot)
    };
    if !(stale(&collection.source_health_snapshot) || collection.snapshots.iter().any(stale))
        || !account_reads_off()
    {
        return collection;
    }
    let mut collection = (*collection).clone();
    collection.snapshots = collection
        .snapshots
        .into_iter()
        .map(without_withheld_limits)
        .collect();
    collection.source_health_snapshot = without_withheld_limits(collection.source_health_snapshot);
    std::sync::Arc::new(collection)
}
