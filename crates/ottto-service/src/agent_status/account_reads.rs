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
    AgentDiagnosticSeverity, AgentQuotaWindowStatus, AgentStatusDiagnostic, AgentStatusSnapshot,
    CodexAccountsStatusV1, SourceKind,
};
use serde::{Deserialize, Serialize};

use super::{
    unsupported_quota_window, AgentStatusCollection, CLAUDE_ACCOUNT_SESSION_NOT_OFFERED_CAPABILITY,
    CLAUDE_ACCOUNT_WEEKLY_NOT_OFFERED_CAPABILITY,
};
use crate::snapshots::SnapshotSource;

const ACCOUNT_READS_FILE: &str = "account-reads.json";
const SCHEMA_VERSION: u16 = 1;

/// Marks a status collected while the setting was off: its limits are only
/// those the coding app itself saved on this Mac.
pub(crate) const ACCOUNT_READS_OFF_CODE: &str = "account_reads_off";
pub(crate) const ACCOUNT_READS_OFF_MESSAGE: &str =
    "Account checks are off in the Ottto settings: Ottto asks the provider nothing about this account.";

/// Why a read wants to start. The caller says it; it is never inferred. The
/// checks that finish a Codex sign-in you started are never held and do not
/// ask (`codex::bindings::read_registered_codex_home_for_setup`).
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
    /// When the newest answer was requested, and the server address and
    /// connection it accepts [`account_reads_report`] for.
    report: Option<(Instant, Option<(String, String)>)>,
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

/// `Err`: there is a file, but it cannot be used. It may hold an "off", so it
/// counts as one until the server says "on".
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
    let remembered = match remembered(dir) {
        _ if unsaved_off => return Some(ReadHeld::Off),
        Err(()) => return Some(ReadHeld::Off),
        Ok(Some(saved)) if saved.answer == Answer::Off => return Some(ReadHeld::Off),
        Ok(remembered) => remembered,
    };
    match (remembered, connected_device(dir)) {
        (Some(saved), Ok(Some(device))) if saved.device_id == device => None,
        // Never connected, or signed out without an "off".
        (_, Ok(None)) => None,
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

/// This Mac is connected and this connection has no answer of its own yet,
/// also while an earlier connection's "off" still holds.
pub(crate) fn account_reads_unanswered() -> bool {
    let dir = support_dir();
    let _fences = fences();
    match connected_device(&dir) {
        Ok(None) => false,
        Ok(Some(device)) => {
            !matches!(remembered(&dir), Ok(Some(saved)) if saved.device_id == device)
        }
        Err(()) => true,
    }
}

/// What a health report of `device_id` to `server` says: whether account reads
/// run here. `None`, and then the field is left out, unless the newest answer
/// of that server to this connection accepts it, and while there is no answer
/// to report. Ask right before each request.
pub(crate) fn account_reads_report(server: &str, device_id: &str) -> Option<bool> {
    let dir = support_dir();
    let fences = fences();
    let fence = fences.get(&dir)?;
    let (_, Some((accepted_server, accepted_device))) = fence.report.as_ref()? else {
        return None;
    };
    if accepted_server != server || accepted_device != device_id {
        return None;
    }
    match setting_held(&dir, fence.unsaved_off) {
        Some(ReadHeld::Off) => Some(false),
        Some(_) => None,
        None => matches!(
            remembered(&dir),
            Ok(Some(saved)) if saved.device_id == device_id && saved.answer == Answer::On
        )
        .then_some(true),
    }
}

/// The setting in a hint answered to `device_id`, requested at `requested_at`,
/// and that server's address if it accepts [`account_reads_report`]. Only an explicit "on" requested after an "off" ends that "off".
pub(crate) fn note_account_reads_answer(
    device_id: &str,
    requested_at: Instant,
    enabled: Option<bool>,
    report_to: Option<&str>,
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
    match connected_device(&dir) {
        Ok(Some(device)) if device == device_id => {}
        // An "off" counts even while the registration cannot be read.
        Err(()) if enabled == Some(false) => {}
        _ => return,
    }
    // A late older answer may hold reads below, but never decides the report.
    if !matches!(&fence.report, Some((newest, _)) if requested_at < *newest) {
        let accepted = report_to.map(|server| (server.to_string(), device_id.to_string()));
        fence.report = Some((requested_at, accepted));
    }
    let before = setting_held(&dir, fence.unsaved_off);
    let saved = remembered(&dir);
    let answer = match enabled {
        Some(false) => Answer::Off,
        Some(true) => Answer::On,
        None => Answer::NotStated,
    };
    if answer == Answer::Off {
        fence.off_since = Some(Instant::now());
    } else if before == Some(ReadHeld::Off) {
        let own_off = fence.unsaved_off
            || match &saved {
                Ok(saved) => saved
                    .as_ref()
                    .is_some_and(|saved| saved.device_id == device_id),
                Err(()) => true,
            };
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
    if saved != Ok(Some(next.clone())) || fence.unsaved_off {
        let path = dir.join(ACCOUNT_READS_FILE);
        let body = serde_json::to_vec(&next).unwrap_or_default();
        match (
            ottto_core::write_owner_only_file_atomic(&path, &body),
            answer,
        ) {
            (Ok(()), _) => fence.unsaved_off = false,
            (Err(error), Answer::Off) => {
                // An older "on" must not outlive a restart: overwrite the file
                // in place, or else remove it. Every later "off" tries again.
                fence.unsaved_off = !(path.is_file() && std::fs::write(&path, &body).is_ok());
                let older_left = fence.unsaved_off
                    && std::fs::remove_file(&path)
                        .is_err_and(|error| error.kind() != std::io::ErrorKind::NotFound);
                if fence.unsaved_off {
                    eprintln!(
                        "account reads: off, not saved ({:?}); older answer left: {older_left}",
                        error.kind()
                    );
                }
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
    fence.report = None;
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

/// Says that the setting withheld provider limits from this status. On a
/// Claude status it also says that any limits it has are the status line's:
/// only the collection that knows where they came from may set it then.
pub(super) fn mark_account_reads_off(snapshot: &mut AgentStatusSnapshot) {
    if !marked_account_reads_off(snapshot) {
        snapshot.diagnostics.push(AgentStatusDiagnostic::source(
            ACCOUNT_READS_OFF_CODE,
            AgentDiagnosticSeverity::Info,
            ACCOUNT_READS_OFF_MESSAGE,
        ));
    }
}

/// These two name limits in their text.
fn names_limits(diagnostic: &AgentStatusDiagnostic) -> bool {
    matches!(
        diagnostic.code.as_str(),
        "codex_rate_limit_pools_observed" | "codex_reset_credit_details_observed"
    )
}

fn has_limits(snapshot: &AgentStatusSnapshot) -> bool {
    !snapshot.credit_balances.is_empty()
        || snapshot
            .quota_windows
            .iter()
            .any(|window| window.status != AgentQuotaWindowStatus::Unsupported)
}

/// Two answers of Claude's limits read that carry no number.
fn names_missing_limit(capability: &str) -> bool {
    matches!(
        capability,
        CLAUDE_ACCOUNT_SESSION_NOT_OFFERED_CAPABILITY
            | CLAUDE_ACCOUNT_WEEKLY_NOT_OFFERED_CAPABILITY
    )
}

/// Whether Ottto asks a provider for the limits in this app's status.
pub(crate) fn asks_provider_for_limits(source: &SourceKind) -> bool {
    match source {
        SourceKind::Codex | SourceKind::ClaudeCode => true,
        SourceKind::Pi => false,
    }
}

/// Whether this app's status can also have limits the app itself saved.
fn has_limits_of_its_own(source: &SourceKind) -> bool {
    match source {
        SourceKind::ClaudeCode => true,
        SourceKind::Codex | SourceKind::Pi => false,
    }
}

/// Whether a status has limits that are not known to come from the coding app
/// itself. Codex saves none of its own; only a marked Claude status does.
fn has_provider_limits(snapshot: &AgentStatusSnapshot) -> bool {
    if !asks_provider_for_limits(&snapshot.source)
        || (has_limits_of_its_own(&snapshot.source) && marked_account_reads_off(snapshot))
    {
        return false;
    }
    has_limits(snapshot)
        || snapshot.diagnostics.iter().any(names_limits)
        || snapshot
            .capabilities
            .iter()
            .any(|capability| names_missing_limit(&capability.capability))
}

/// An account's status without limits says why, also when it had none to lose.
fn lacks_reason(snapshot: &AgentStatusSnapshot) -> bool {
    asks_provider_for_limits(&snapshot.source)
        && snapshot.account.is_some()
        && !has_limits(snapshot)
        && !marked_account_reads_off(snapshot)
}

fn off_changes(snapshot: &AgentStatusSnapshot) -> bool {
    has_provider_limits(snapshot) || lacks_reason(snapshot)
}

/// While the setting is off, a status loses the limits a provider gave,
/// whenever they were read. Every status leaves the daemon through here. The
/// setting is read once, so the statuses of one body never mix two answers.
pub(crate) fn withheld_limits_filter() -> impl Fn(AgentStatusSnapshot) -> AgentStatusSnapshot {
    let off = account_reads_off();
    move |snapshot| {
        if off && off_changes(&snapshot) {
            without_provider_limits(snapshot)
        } else {
            snapshot
        }
    }
}

fn without_provider_limits(mut snapshot: AgentStatusSnapshot) -> AgentStatusSnapshot {
    if has_provider_limits(&snapshot) {
        snapshot.quota_windows = vec![unsupported_quota_window("usage")];
        snapshot.credit_balances.clear();
        snapshot.capabilities.retain(|capability| {
            !matches!(capability.capability.as_str(), "quota_windows" | "credits")
                && !names_missing_limit(&capability.capability)
        });
        snapshot
            .diagnostics
            .retain(|diagnostic| !names_limits(diagnostic));
    }
    mark_account_reads_off(&mut snapshot);
    snapshot
}

/// [`withheld_limits_filter`] for every status of a collection.
pub(super) fn withhold_collection_limits(collection: &mut AgentStatusCollection) {
    if !account_reads_off() {
        return;
    }
    for snapshot in collection
        .snapshots
        .iter_mut()
        .chain(std::iter::once(&mut collection.source_health_snapshot))
    {
        if off_changes(snapshot) {
            *snapshot = without_provider_limits(snapshot.clone());
        }
    }
}

/// The Codex account list as it leaves the daemon: read when it is complete,
/// because the setting can change while its homes are read.
pub(crate) fn without_withheld_codex_limits(
    mut status: CodexAccountsStatusV1,
) -> CodexAccountsStatusV1 {
    if account_reads_off() {
        for slot in std::iter::once(&mut status.default_slot).chain(&mut status.managed_slots) {
            slot.collection.quota_snapshot = None;
        }
    }
    status
}

/// [`withhold_collection_limits`] for a kept collection.
pub(crate) fn collection_without_withheld_limits(
    collection: std::sync::Arc<AgentStatusCollection>,
) -> std::sync::Arc<AgentStatusCollection> {
    let changes = off_changes(&collection.source_health_snapshot)
        || collection.snapshots.iter().any(off_changes);
    if !changes || !account_reads_off() {
        return collection;
    }
    let mut collection = (*collection).clone();
    withhold_collection_limits(&mut collection);
    std::sync::Arc::new(collection)
}
