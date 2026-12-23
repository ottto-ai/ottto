//! Retroactive snapshot backfill.
//!
//! Historical snapshot bootstrap and explicitly-declared replay.
//!
//! Parser build versions are provenance, not replay policy. A parser upgrade
//! must not walk every historical JSONL unless the source's replay directive
//! explicitly requests it. A machine with no prior successful bootstrap still
//! receives the initial historical walk.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use crate::snapshots::{scan_source_roots_with_attribution_and_claude_effort_and_hints, ScanIndex};
use crate::snapshots::{
    SnapshotItem, SnapshotSource, CLAUDE_CODE_SNAPSHOT_PARSER_VERSION,
    CODEX_SNAPSHOT_PARSER_VERSION, PI_SNAPSHOT_PARSER_VERSION,
};

const BACKFILL_STATE_FILENAME: &str = "snapshot_backfill_state.json";

/// Explicit protected-list intent, kept outside the rebuildable scan index.
/// Malformed values and an unreadable backfill file are never positive absence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ClaudeHistoryListIntent {
    #[default]
    Absent,
    Set,
    Unreadable,
}

impl ClaudeHistoryListIntent {
    fn is_absent(&self) -> bool {
        *self == Self::Absent
    }
}

impl Serialize for ClaudeHistoryListIntent {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Absent => serializer.serialize_bool(false),
            Self::Set => serializer.serialize_bool(true),
            // Preserve unknown intent through load-modify-save and census clearing.
            Self::Unreadable => serializer.serialize_str("unreadable"),
        }
    }
}

impl<'de> Deserialize<'de> for ClaudeHistoryListIntent {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::Bool(true) => Self::Set,
            serde_json::Value::Bool(false) => Self::Absent,
            _ => Self::Unreadable,
        })
    }
}

crate::heap_layout_bound::no_heap!(true; ClaudeHistoryListIntent);

/// Persisted bookkeeping: which parser versions have been retroactively
/// reconciled. The daemon stores one entry per source slug.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackfillState {
    /// Legacy bootstrap marker. Kept for backward compatibility with installed
    /// daemons, but parser-version mismatches no longer trigger replay.
    #[serde(default)]
    pub completed_parser_versions: BTreeMap<String, String>,
    /// Explicit historical replay revisions completed per source. A revision
    /// is advanced only when a deliberately-declared full replay succeeds.
    #[serde(default)]
    pub completed_replay_revisions: BTreeMap<String, String>,
    /// Relay-device destination namespace that received each source's completed
    /// historical bootstrap. Legacy state has no entry and therefore re-arms
    /// one bootstrap before it can become destination-complete.
    #[serde(default)]
    pub completed_destination_namespaces: BTreeMap<String, String>,
    /// Exact destination's settled replay, never inferred from another owner.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub completed_destination_replays: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub last_completed_at: Option<String>,
    /// Immutable first census ends, keyed by destination namespace + ":" + source.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) first_census_ends: BTreeMap<String, String>,
    /// First-read recency tier per destination, created with its first anchor.
    /// Absent is the final tier: an import upgraded mid-way stays untiered.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) first_read_tiers: BTreeMap<String, FirstReadTier>,
    #[serde(default)]
    pub last_report: Option<BackfillReport>,
    /// Server-issued account-switch backfill cutoff (RFC3339, UTC). Set when a
    /// claim completion returned `backfill_policy: "from"` — this machine was
    /// previously bound to a DIFFERENT still-existing user in the SAME
    /// organization, whose ingested history must not be re-attributed to the
    /// new user. Sessions whose activity ended strictly BEFORE this moment are
    /// skipped from upload; a session with any activity at/after it is
    /// included whole. Absent for `full` policy and for old backends.
    /// Additive field: older daemons ignore it when reading this state file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backfill_cutoff_at: Option<String>,
    /// The backend user id the cutoff was issued for. A later claim by a
    /// DIFFERENT user with a `full` policy clears the cutoff; a re-claim by the
    /// SAME user keeps it (the backend intentionally returns `full` on
    /// re-claims without meaning "resurrect pre-cutoff history").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backfill_cutoff_user_id: Option<String>,
    /// The destination of the claim that set the cutoff, recorded before
    /// installing its credentials. Legacy unbound cutoffs fail closed.
    /// Claude history recorded for another destination is left to the cutoff (not the
    /// history gate) only on this destination, so a later same-user re-claim
    /// that keeps the cutoff on a new destination is gated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backfill_cutoff_destination_namespace: Option<String>,
    /// Set when this state stands in for a present but unreadable state file.
    /// Its history is unknown, so it counts as
    /// prior history and arms no bootstrap or replay. Any writer that loads,
    /// changes and saves keeps it, so the signal is never replaced by a plain
    /// default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prior_history_unverified: bool,
    /// The last claim completion returned an explicit `full` policy. Claude
    /// history recorded only for another destination (a re-pair or account
    /// move) is paced through the history gate only then; any other or
    /// unknown policy holds it (cross-org `full` move).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claim_backfill_policy_full: bool,
    /// The account that took this Mac over from another one, and when. Written
    /// only then: a first account, or the same one signing in again, has none
    /// or keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) taken_over: Option<(String, String)>,
    /// Set only by a well-formed protected-list read, including an empty list.
    /// Never automatically cleared by a claim, index rebuild or census.
    #[serde(default, skip_serializing_if = "ClaudeHistoryListIntent::is_absent")]
    pub(crate) claude_history_list_intent: ClaudeHistoryListIntent,
}

/// First-read recency tiers in days. The last is the whole first-read window.
pub(crate) const FIRST_READ_TIER_DAYS: [u64; 6] =
    [1, 3, 7, 14, 30, crate::snapshots::FIRST_READ_WINDOW_DAYS];

/// One destination's current first-read tier and the sources that finished it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FirstReadTier {
    pub(crate) days: u64,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) done: BTreeSet<String>,
    /// Sources out of the tiers: a policy stop, a failed prepare, or a pass
    /// with no first census to anchor. A pass that anchors rejoins.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) stopped: BTreeSet<String>,
    /// The highest tier each source finished on its own pass; a stop forgets
    /// it. A source claims no tier above it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) finished: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackfillReport {
    pub claude_code_session_count: u64,
    pub codex_session_count: u64,
    pub pi_session_count: u64,
    pub claude_code_snapshot_count: u64,
    pub codex_snapshot_count: u64,
    pub pi_snapshot_count: u64,
    pub completed_at: String,
}

/// Returns the canonical state-file path inside the daemon state directory.
pub fn backfill_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(BACKFILL_STATE_FILENAME)
}

/// A missing file is a positively empty state. A file that exists but cannot
/// be opened or decoded fails closed: the default state marked
/// `prior_history_unverified`.
pub fn load_backfill_state(state_dir: &Path) -> BackfillState {
    let path = backfill_state_path(state_dir);
    let unverified = || BackfillState {
        prior_history_unverified: true,
        claude_history_list_intent: ClaudeHistoryListIntent::Unreadable,
        ..BackfillState::default()
    };
    match File::open(&path) {
        Ok(file) => serde_json::from_reader(BufReader::new(file)).unwrap_or_else(|_| unverified()),
        // A link to nothing opens as "no file", but something was saved here.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if path.symlink_metadata().is_ok() {
                unverified()
            } else {
                BackfillState::default()
            }
        }
        Err(_) => unverified(),
    }
}

// Serializes the monotone intent merge with publication. A writer holding a
// pre-list-read state cannot erase intent recorded by another local writer.
static BACKFILL_SAVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub fn save_backfill_state(state_dir: &Path, state: &BackfillState) -> Result<()> {
    let _save = BACKFILL_SAVE_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("backfill save lock poisoned"))?;
    save_backfill_state_locked(state_dir, state)
}

/// Caller holds BACKFILL_SAVE_LOCK across its entire read-modify-write.
fn save_backfill_state_locked(state_dir: &Path, state: &BackfillState) -> Result<()> {
    let mut state = state.clone();
    let previous_intent = load_backfill_state(state_dir).claude_history_list_intent;
    state.claude_history_list_intent = match (previous_intent, state.claude_history_list_intent) {
        (ClaudeHistoryListIntent::Set, _) | (_, ClaudeHistoryListIntent::Set) => {
            ClaudeHistoryListIntent::Set
        }
        (ClaudeHistoryListIntent::Unreadable, _) | (_, ClaudeHistoryListIntent::Unreadable) => {
            ClaudeHistoryListIntent::Unreadable
        }
        _ => ClaudeHistoryListIntent::Absent,
    };
    std::fs::create_dir_all(state_dir)
        .with_context(|| format!("create backfill state dir {}", state_dir.display()))?;
    let path = backfill_state_path(state_dir);
    let payload = serde_json::to_vec_pretty(&state).context("serialize backfill state to JSON")?;
    let temp_path = path.with_extension("json.tmp");
    let mut temp = File::create(&temp_path)
        .with_context(|| format!("create backfill temp {}", temp_path.display()))?;
    temp.write_all(&payload)
        .with_context(|| format!("write backfill temp {}", temp_path.display()))?;
    temp.sync_all().context("sync backfill state")?;
    std::fs::rename(&temp_path, &path)
        .with_context(|| format!("rename backfill state into place {}", path.display()))?;
    // The new file is visible but not yet durable until its directory syncs.
    remember_synced_state_directory(None);
    sync_state_directory(state_dir)
}

// The state directory this process last synced after renaming a state file.
// Only code holding `BACKFILL_SAVE_LOCK` may access it.
// The daemon has one state directory.
#[cfg(not(test))]
static SYNCED_STATE_DIRECTORY: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

#[cfg(test)]
thread_local! {
    static SYNCED_STATE_DIRECTORY: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
    static STATE_DIRECTORY_SYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(not(test))]
fn with_synced_state_directory<T>(access: impl FnOnce(&mut Option<PathBuf>) -> T) -> T {
    access(
        &mut SYNCED_STATE_DIRECTORY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

#[cfg(test)]
fn with_synced_state_directory<T>(access: impl FnOnce(&mut Option<PathBuf>) -> T) -> T {
    SYNCED_STATE_DIRECTORY.with(|synced| access(&mut synced.borrow_mut()))
}

fn remember_synced_state_directory(state_dir: Option<&Path>) {
    with_synced_state_directory(|synced| *synced = state_dir.map(Path::to_path_buf));
}

fn sync_state_directory(state_dir: &Path) -> Result<()> {
    File::open(state_dir)
        .and_then(|directory| directory.sync_all())
        .context("sync backfill state directory")?;
    #[cfg(test)]
    STATE_DIRECTORY_SYNCS.with(|syncs| syncs.set(syncs.get() + 1));
    remember_synced_state_directory(Some(state_dir));
    Ok(())
}

#[cfg(test)]
fn state_directory_syncs() -> u64 {
    STATE_DIRECTORY_SYNCS.with(std::cell::Cell::get)
}

/// Update the latest durable state while excluding saves, other updates and
/// installation reset. An unchanged on-disk state needs no write. Before it
/// reports success it syncs the state directory once per process, so a value
/// an earlier save renamed into place but failed to sync (an already-Set
/// list intent, say) is durable before anyone relies on it.
pub(crate) fn update_backfill_state(
    state_dir: &Path,
    update: impl FnOnce(&mut BackfillState),
) -> Result<()> {
    let _save = BACKFILL_SAVE_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("backfill save lock poisoned"))?;
    let mut state = load_backfill_state(state_dir);
    let before = state.clone();
    update(&mut state);
    if state == before {
        let synced = with_synced_state_directory(|synced| synced.as_deref() == Some(state_dir));
        if !synced && backfill_state_path(state_dir).exists() {
            sync_state_directory(state_dir)?;
        }
        return Ok(());
    }
    save_backfill_state_locked(state_dir, &state)
}

/// Persist before collection. Only a positively missing index may create an anchor.
pub(crate) fn record_first_census(
    state_dir: &Path,
    source: SnapshotSource,
    destination: &str,
    census_end: &str,
    missing_index: bool,
) -> Result<Option<String>> {
    let mut anchor = None;
    update_backfill_state(state_dir, |state| {
        let slug = source.api_slug();
        let key = format!("{destination}:{slug}");
        let completed = state.has_completed_destination(slug, destination, true);
        if missing_index && !completed && !state.prior_history_unverified {
            // The destination's first anchor starts its tiers.
            if !state
                .first_census_ends
                .keys()
                .any(|anchored| anchored.rsplit_once(':').map(|(d, _)| d) == Some(destination))
            {
                state
                    .first_read_tiers
                    .entry(destination.to_owned())
                    .or_insert(FirstReadTier {
                        days: FIRST_READ_TIER_DAYS[0],
                        ..FirstReadTier::default()
                    });
            }
            state
                .first_census_ends
                .entry(key.clone())
                .or_insert_with(|| census_end.to_owned());
        }
        anchor = state.first_census_ends.get(&key).cloned();
        let anchored = state.anchor(destination, slug).is_some();
        if let Some(tier) = state.first_read_tiers.get_mut(destination) {
            if anchored {
                tier.stopped.remove(slug);
            } else {
                tier.stopped.insert(slug.to_owned());
            }
        }
    })?;
    Ok(anchor.filter(|value| parse_rfc3339(value).is_some()))
}

impl BackfillState {
    /// The claim cutoff `apply_backfill_cutoff` applies, as UTC nanoseconds.
    pub(crate) fn backfill_cutoff_nanos(&self) -> Option<i128> {
        self.backfill_cutoff_at
            .as_deref()
            .and_then(parse_rfc3339)
            .map(time::OffsetDateTime::unix_timestamp_nanos)
    }

    /// Terminal cutoffs: first census end minus the first-read window, and
    /// (only with it) minus the highest completed tier this source finished
    /// itself while taking part.
    pub(crate) fn first_read_cutoffs(
        &self,
        destination: &str,
        source: &str,
    ) -> (Option<String>, Option<String>) {
        let (Some(anchor), Ok(format)) = (
            self.anchor(destination, source),
            time::format_description::parse_borrowed::<2>(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z",
            ),
        ) else {
            return (None, None);
        };
        let minus = |days: u64| {
            let cutoff = anchor.checked_sub(time::Duration::days(days as i64))?;
            cutoff.to_offset(time::UtcOffset::UTC).format(&format).ok()
        };
        let first_read = minus(crate::snapshots::FIRST_READ_WINDOW_DAYS);
        let completed = self
            .first_read_tiers
            .get(destination)
            .filter(|_| self.first_read_tier_participant(destination, source))
            .and_then(|tier| {
                let own = *tier.finished.get(source)?;
                FIRST_READ_TIER_DAYS
                    .into_iter()
                    .take_while(|&days| days < tier.days && days <= own)
                    .last()
            });
        let ready = first_read.as_ref().and(completed).and_then(minus);
        (first_read, ready)
    }

    fn anchor(&self, destination: &str, source: &str) -> Option<time::OffsetDateTime> {
        parse_rfc3339(
            self.first_census_ends
                .get(&format!("{destination}:{source}"))?,
        )
    }

    /// In the destination's tiers: import not complete and not out of them.
    /// Anchored or not: a source holds the tier until its first pass anchors.
    fn first_read_tier_participant(&self, destination: &str, source: &str) -> bool {
        !self.destination_completed(source, destination)
            && self
                .first_read_tiers
                .get(destination)
                .is_none_or(|tier| !tier.stopped.contains(source))
    }

    /// The destination's import reached the final tier (absent: upgraded).
    pub(crate) fn first_read_tier_final(&self, destination: &str) -> bool {
        self.first_read_tiers
            .get(destination)
            .is_some_and(|tier| tier.days >= crate::snapshots::FIRST_READ_WINDOW_DAYS)
    }

    /// The tier gating this source's first reads: days, bound (UTC seconds).
    pub(crate) fn first_read_tier(
        &self,
        destination: &str,
        source: SnapshotSource,
    ) -> Option<(u64, u64)> {
        let days = self.first_read_tiers.get(destination)?.days;
        if days >= crate::snapshots::FIRST_READ_WINDOW_DAYS
            || !self.first_read_tier_participant(destination, source.api_slug())
        {
            return None;
        }
        let cutoff = self
            .anchor(destination, source.api_slug())?
            .checked_sub(time::Duration::days(days as i64))?;
        Some((days, u64::try_from(cutoff.unix_timestamp()).ok()?))
    }
}

/// A participant finished the tier; it advances once every enabled one has.
/// A saved advance returns whom to wake and whether it is not the final tier.
pub(crate) fn record_first_read_tier_pass(
    state_dir: &Path,
    source: SnapshotSource,
    destination: &str,
    enabled: &[SnapshotSource],
) -> Result<Option<(Vec<SnapshotSource>, bool)>> {
    let mut wake = None;
    update_backfill_state(state_dir, |state| {
        if state.first_read_tier(destination, source).is_none() {
            return;
        }
        let participants = enabled
            .iter()
            .copied()
            .filter(|other| state.first_read_tier_participant(destination, other.api_slug()))
            .collect::<Vec<_>>();
        let tier = state
            .first_read_tiers
            .get_mut(destination)
            .expect("tier checked above");
        tier.done.insert(source.api_slug().to_owned());
        tier.finished
            .insert(source.api_slug().to_owned(), tier.days);
        if participants
            .iter()
            .all(|other| tier.done.contains(other.api_slug()))
        {
            tier.days = FIRST_READ_TIER_DAYS
                .into_iter()
                .find(|&days| days > tier.days)
                .unwrap_or(crate::snapshots::FIRST_READ_WINDOW_DAYS);
            tier.done.clear();
            wake = Some((
                participants,
                tier.days < crate::snapshots::FIRST_READ_WINDOW_DAYS,
            ));
        }
    })?;
    Ok(wake)
}

/// A policy stop or a failed prepare takes the source out of the
/// destination's tiers at once, and forgets the tier it finished.
pub(crate) fn record_first_read_tier_stop(
    state_dir: &Path,
    source: SnapshotSource,
    destination: &str,
) -> Result<()> {
    update_backfill_state(state_dir, |state| {
        if let Some(tier) = state.first_read_tiers.get_mut(destination) {
            tier.stopped.insert(source.api_slug().to_owned());
            tier.finished.remove(source.api_slug());
        }
    })
}

/// A good list read is the only automatic transition to Set. A Set value
/// loaded from disk under the lock succeeds without rewriting the file, after
/// syncing its directory once per process.
pub(crate) fn record_claude_history_list_intent(state_dir: &Path) -> Result<()> {
    update_backfill_state(state_dir, |state| {
        state.claude_history_list_intent = ClaudeHistoryListIntent::Set;
    })
}

/// Apply the server-issued backfill policy from a claim/switch completion.
///
/// - `policy == Some("from")` with a parseable RFC3339 `cutoff_at` persists the
///   cutoff for `user_id`.
/// - Any other policy (`"full"`, absent field from an old backend, an unknown
///   future value, or `"from"` without a usable cutoff) means full-backfill
///   behavior: an existing cutoff issued for a DIFFERENT user is cleared, but a
///   cutoff already issued for the SAME user is kept — the backend returns
///   `full` on same-user re-claims precisely because the daemon must not
///   resurrect pre-cutoff history it skipped earlier.
///
/// Every claim also records whether its policy was an explicit `full`
/// (`claim_backfill_policy_full`).
///
/// Idempotent: re-applying the same completion (daemon restart, retried
/// confirm) converges on the same persisted state.
#[cfg(test)]
pub fn apply_claim_backfill_policy(
    state_dir: &Path,
    policy: Option<&str>,
    cutoff_at: Option<&str>,
    user_id: &str,
) -> Result<()> {
    apply_claim_backfill_policy_for_destination(state_dir, policy, cutoff_at, user_id, None)
}

/// Persist the cutoff's claim destination before its credentials become active.
/// Missing legacy destination evidence never grants an ungated exception.
pub fn apply_claim_backfill_policy_for_destination(
    state_dir: &Path,
    policy: Option<&str>,
    cutoff_at: Option<&str>,
    user_id: &str,
    destination_namespace: Option<&str>,
) -> Result<()> {
    apply_claim(
        state_dir,
        policy,
        cutoff_at,
        user_id,
        destination_namespace,
        None,
    )
}

/// The claim's policy and, when another account counted here before, its
/// takeover `(account, time, fresh)`, in one save: a sign-in that cannot write
/// the state leaves neither.
pub(crate) fn apply_claim(
    state_dir: &Path,
    policy: Option<&str>,
    cutoff_at: Option<&str>,
    user_id: &str,
    destination_namespace: Option<&str>,
    takeover: Option<(&str, &str, bool)>,
) -> Result<()> {
    update_backfill_state(state_dir, |state| {
        if let Some((account, at, fresh)) = takeover {
            set_takeover(state, account, at, fresh);
        }
        state.claim_backfill_policy_full = policy == Some("full");
        let parsed_cutoff = cutoff_at.and_then(parse_rfc3339);
        let new_cutoff = match (policy, parsed_cutoff) {
            (Some("from"), Some(_)) => cutoff_at.map(str::to_string),
            (Some("from"), None) => {
                eprintln!(
                "ottto-service: claim completion returned backfill_policy=from without a usable cutoff timestamp; falling back to full backfill"
            );
                None
            }
            _ => None,
        };
        if let Some(cutoff) = new_cutoff {
            // A new cutoff belongs to this claim's destination. Re-applying
            // that completion converges; a later same-user full claim cannot
            // bind an old cutoff to its new destination.
            if state.backfill_cutoff_at.as_deref() != Some(cutoff.as_str())
                || state.backfill_cutoff_user_id.as_deref() != Some(user_id)
                || state.backfill_cutoff_destination_namespace.is_none()
            {
                state.backfill_cutoff_destination_namespace =
                    destination_namespace.map(str::to_string);
            }
            state.backfill_cutoff_at = Some(cutoff);
            state.backfill_cutoff_user_id = Some(user_id.to_string());
        } else if state.backfill_cutoff_user_id.as_deref() != Some(user_id) {
            // Full-backfill policy: keep a same-user cutoff, clear a
            // different-user one.
            state.backfill_cutoff_at = None;
            state.backfill_cutoff_user_id = None;
            state.backfill_cutoff_destination_namespace = None;
        }
    })
}

/// `account` takes this Mac over from another account at `at`. The account
/// that already did keeps its time, unless this is a `fresh` sign-in: it is
/// not the one signed in right now, so others may have counted here since.
fn set_takeover(state: &mut BackfillState, account: &str, at: &str, fresh: bool) {
    let taken = state.taken_over.as_ref();
    if fresh || taken.is_none_or(|(by, _)| by != account) {
        // Never earlier than a time already saved: the clock may have been
        // set back since.
        let later = taken
            .map(|(_, saved)| saved.as_str())
            .filter(|saved| parse_rfc3339(saved) > parse_rfc3339(at));
        state.taken_over = Some((account.to_owned(), later.unwrap_or(at).to_owned()));
    }
}

impl BackfillState {
    /// Unix seconds. A saved time that cannot be read is the last one there
    /// is: no day counts as this account's own.
    pub(crate) fn taken_over_at(&self) -> Option<i64> {
        let (_, at) = self.taken_over.as_ref()?;
        Some(parse_rfc3339(at).map_or(i64::MAX, time::OffsetDateTime::unix_timestamp))
    }

    /// The time names may go after. While the saved sign-in state is
    /// unverified, who counted here is not known: no day's names go.
    pub(crate) fn names_since(&self) -> Option<i64> {
        if self.prior_history_unverified {
            Some(i64::MAX)
        } else {
            self.taken_over_at()
        }
    }
}

/// StateMissing N2: a Claude census completed under the history gate clears
/// the unverified marker. The gate's cutoff then keeps the rebuilt history
/// gated, so the marker no longer has to suppress Claude's bootstrap and
/// replay. Reloads first, as the completion writer does, so a concurrent
/// claim is not clobbered.
pub fn clear_prior_history_unverified(state_dir: &Path) -> Result<()> {
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    update_backfill_state(state_dir, |state| {
        if state.prior_history_unverified {
            // The saved state was lost and rebuilt. Which accounts counted
            // here before is no longer known, so names go from the day after
            // the rebuild (a time that cannot be read is the last one).
            // A sign-in since then keeps its account, not its earlier time.
            eprintln!("ottto-service: sign_in_state_rebuilt=1");
            // Nor a later one, when the clock was set back since.
            let (by, saved) = state.taken_over.take().unzip();
            let later = saved.filter(|saved| parse_rfc3339(saved) > parse_rfc3339(&now));
            state.taken_over = Some((by.unwrap_or_default(), later.unwrap_or(now)));
        }
        state.prior_history_unverified = false;
    })
}

fn parse_rfc3339(value: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
}

/// The moment a snapshot's session activity ended, as far as the parser could
/// tell: last activity, else explicit end, else start. `None` when the session
/// carries no parseable timestamps at all.
fn snapshot_activity_ended_at(item: &SnapshotItem) -> Option<time::OffsetDateTime> {
    [
        item.source_last_activity_at.as_deref(),
        item.source_ended_at.as_deref(),
        item.source_started_at.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(parse_rfc3339)
    .max()
}

/// `apply_backfill_cutoff` drops `item` under a cutoff of `cutoff_nanos`
/// (UTC): its session activity ended before it.
pub(crate) fn ended_before_backfill_cutoff(item: &SnapshotItem, cutoff_nanos: i128) -> bool {
    snapshot_activity_ended_at(item)
        .is_some_and(|ended| ended.unix_timestamp_nanos() < cutoff_nanos)
}

/// Drop snapshots whose session activity ended strictly BEFORE the persisted
/// account-switch cutoff. Sessions spanning the cutoff (any activity at/after
/// it) are kept whole, live sessions always pass, and snapshots without any
/// parseable timestamp are kept (never silently drop live data). Returns the
/// number of snapshots skipped. No-op when no cutoff is persisted.
pub fn apply_backfill_cutoff(snapshots: &mut Vec<SnapshotItem>, state: &BackfillState) -> usize {
    let Some(cutoff) = state.backfill_cutoff_at.as_deref().and_then(parse_rfc3339) else {
        return 0;
    };
    let before = snapshots.len();
    snapshots.retain(|item| match snapshot_activity_ended_at(item) {
        Some(ended_at) => ended_at >= cutoff,
        None => true,
    });
    before - snapshots.len()
}

pub fn current_parser_version(source: SnapshotSource) -> &'static str {
    match source {
        SnapshotSource::Codex => CODEX_SNAPSHOT_PARSER_VERSION,
        SnapshotSource::ClaudeCode => CLAUDE_CODE_SNAPSHOT_PARSER_VERSION,
        SnapshotSource::Pi => PI_SNAPSHOT_PARSER_VERSION,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoricalReplayPolicy {
    None,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoricalReplayDirective {
    pub revision: &'static str,
    pub policy: HistoricalReplayPolicy,
}

/// Compiled replay intent. Changing a parser version does nothing here. A
/// deliberate full replay requires both `Full` and a new revision, making the
/// expensive operation visible in code review and one-shot in production.
pub fn current_historical_replay(source: SnapshotSource) -> HistoricalReplayDirective {
    match source {
        SnapshotSource::ClaudeCode => HistoricalReplayDirective {
            revision: "claude_reported_usage_union:v4",
            policy: HistoricalReplayPolicy::Full,
        },
        SnapshotSource::Codex => HistoricalReplayDirective {
            revision: "codex_session_exclusive_usage:v7",
            policy: HistoricalReplayPolicy::Full,
        },
        SnapshotSource::Pi => HistoricalReplayDirective {
            revision: "pi_founder_backfill_leg_a:v1",
            policy: HistoricalReplayPolicy::Full,
        },
    }
}

fn source_needs_backfill(
    state: &BackfillState,
    source: SnapshotSource,
    directive: HistoricalReplayDirective,
) -> bool {
    let slug = source.api_slug();
    if !has_bootstrapped(state, slug) {
        return true;
    }
    directive.policy == HistoricalReplayPolicy::Full
        && state
            .completed_replay_revisions
            .get(slug)
            .map(|recorded| recorded.as_str() != directive.revision)
            .unwrap_or(true)
}

fn has_bootstrapped(state: &BackfillState, slug: &str) -> bool {
    state.completed_parser_versions.contains_key(slug)
        || state.completed_replay_revisions.contains_key(slug)
}

/// The source's first backfill for this destination: none completed, or one
/// completed for another destination. A replay revision bump alone is not.
pub fn bootstrap_pending_for_destination(
    state: &BackfillState,
    source: SnapshotSource,
    destination_namespace_hash: &str,
) -> bool {
    let slug = source.api_slug();
    !state.destination_completed(slug, destination_namespace_hash)
        || (!state.completed_destination_replays.contains_key(slug)
            && !has_bootstrapped(state, slug))
}

/// Returns sources that need their first historical bootstrap or an explicit
/// full replay. Parser-version drift alone is intentionally ignored.
#[cfg(test)]
pub fn pending_backfill_sources(state: &BackfillState) -> Vec<SnapshotSource> {
    SnapshotSource::CLAUDE_FIRST
        .into_iter()
        .filter(|source| source_needs_backfill(state, *source, current_historical_replay(*source)))
        .collect()
}

/// Destination-aware bootstrap gate used by snapshot delivery. A completed
/// source is reusable only for the same irreversible relay-device namespace;
/// switching accounts/devices must walk historical transcripts for the new
/// destination according to its server-issued cutoff policy.
pub fn pending_backfill_sources_for_destination(
    state: &BackfillState,
    destination_namespace_hash: &str,
) -> Vec<SnapshotSource> {
    // An unreadable state arms no Claude bootstrap or replay (StateMissing
    // H1): its Claude history is unknown, and a replay would drop the index's
    // entries before the history gate's cutoff exists. Codex and Pi are not
    // gated by it (N2).
    SnapshotSource::CLAUDE_FIRST
        .into_iter()
        .filter(|source| !(state.prior_history_unverified && *source == SnapshotSource::ClaudeCode))
        .filter(|source| {
            destination_needs_backfill(
                state,
                *source,
                destination_namespace_hash,
                current_historical_replay(*source),
            )
        })
        .collect()
}

fn destination_needs_backfill(
    state: &BackfillState,
    source: SnapshotSource,
    destination: &str,
    directive: HistoricalReplayDirective,
) -> bool {
    if let Some(destinations) = state.completed_destination_replays.get(source.api_slug()) {
        return destinations.get(destination).is_none_or(|revision| {
            directive.policy == HistoricalReplayPolicy::Full && revision != directive.revision
        });
    }
    source_needs_backfill(state, source, directive)
        || bootstrap_pending_for_destination(state, source, destination)
}

impl BackfillState {
    fn has_completed_destination(
        &self,
        source: &str,
        destination: &str,
        legacy_unknown: bool,
    ) -> bool {
        self.completed_destination_replays.get(source).map_or_else(
            || {
                self.completed_destination_namespaces.get(source).map_or(
                    legacy_unknown && has_bootstrapped(self, source),
                    |recorded| recorded == destination,
                )
            },
            |destinations| destinations.contains_key(destination),
        )
    }

    pub(crate) fn destination_completed(&self, source: &str, destination: &str) -> bool {
        self.has_completed_destination(source, destination, false)
    }
}

pub fn mark_backfill_complete(state: &mut BackfillState, source: SnapshotSource) {
    state.completed_parser_versions.insert(
        source.api_slug().to_string(),
        current_parser_version(source).to_string(),
    );
    let directive = current_historical_replay(source);
    if directive.policy == HistoricalReplayPolicy::Full {
        state.completed_replay_revisions.insert(
            source.api_slug().to_string(),
            directive.revision.to_string(),
        );
    }
}

pub fn mark_backfill_complete_for_destination(
    state: &mut BackfillState,
    source: SnapshotSource,
    destination_namespace_hash: &str,
) {
    let slug = source.api_slug();
    let destinations = state
        .completed_destination_replays
        .entry(slug.to_string())
        .or_default();
    destinations.insert(
        destination_namespace_hash.to_string(),
        current_historical_replay(source).revision.to_string(),
    );
    mark_backfill_complete(state, source);
    state.completed_destination_namespaces.insert(
        source.api_slug().to_string(),
        destination_namespace_hash.to_string(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A state that was lost and rebuilt takes the rebuild as a takeover by
    /// nobody known; a healthy one takes none. A sign-in saves its takeover
    /// and its policy together or not at all, and may be tried again.
    #[test]
    fn a_rebuilt_state_and_a_blocked_sign_in_leave_no_earlier_names() {
        let dir = temp_dir("backfill-rebuilt-takeover");
        fs::create_dir_all(&dir).unwrap();
        fs::write(backfill_state_path(&dir), b"{ not json").unwrap();
        assert!(load_backfill_state(&dir).prior_history_unverified);
        let now = || time::OffsetDateTime::now_utc().unix_timestamp();
        let before = now();
        clear_prior_history_unverified(&dir).unwrap();
        let state = load_backfill_state(&dir);
        assert!(!state.prior_history_unverified);
        let at = state.taken_over_at().expect("the rebuild counts");
        assert!((before..=now()).contains(&at), "{at}");

        let healthy = temp_dir("backfill-rebuilt-takeover-healthy");
        apply_claim_backfill_policy(&healthy, Some("full"), None, "u").unwrap();
        clear_prior_history_unverified(&healthy).unwrap();
        assert_eq!(load_backfill_state(&healthy).taken_over, None);

        let blocked = temp_dir("backfill-blocked-takeover");
        let temp = backfill_state_path(&blocked).with_extension("json.tmp");
        fs::create_dir_all(&temp).unwrap();
        let takeover = Some(("b|org", "2026-01-01T00:00:00Z", true));
        let claim = || apply_claim(&blocked, Some("full"), None, "u", None, takeover);
        assert!(claim().is_err());
        assert_eq!(load_backfill_state(&blocked), BackfillState::default());
        fs::remove_dir_all(&temp).unwrap();
        claim().unwrap();
        let saved = load_backfill_state(&blocked);
        assert_eq!(saved.taken_over_at(), Some(1_767_225_600));
        assert!(saved.claim_backfill_policy_full);
        // One save holds both.
        let saves = state_directory_syncs();
        let again = Some(("c|org", "2026-01-03T00:00:00Z", true));
        let from = Some("2026-01-03T00:00:00Z");
        apply_claim(&blocked, Some("from"), from, "u", None, again).unwrap();
        assert_eq!(state_directory_syncs(), saves + 1);
        let both = load_backfill_state(&blocked);
        assert_eq!(both.taken_over_at(), Some(1_767_398_400));
        assert_eq!(both.backfill_cutoff_at.as_deref(), from);
        // A clock set back since then does not move the time back.
        let back = Some(("b|org", "2026-01-02T00:00:00Z", true));
        apply_claim(&blocked, Some("full"), None, "u", None, back).unwrap();
        let saved = load_backfill_state(&blocked);
        let by = saved.taken_over.as_ref().map(|(by, _)| by.as_str());
        assert_eq!(by, Some("b|org"));
        assert_eq!(saved.taken_over_at(), Some(1_767_398_400));

        // A sign-in while the rebuilt state is still unverified keeps its
        // account; its time moves to the moment the state counts again.
        let claimed = temp_dir("backfill-rebuilt-takeover-claimed");
        fs::create_dir_all(&claimed).unwrap();
        fs::write(backfill_state_path(&claimed), b"{ not json").unwrap();
        apply_claim(&claimed, Some("full"), None, "u", None, takeover).unwrap();
        let marked = load_backfill_state(&claimed);
        assert!(marked.prior_history_unverified);
        // Until then no day's names go.
        assert_eq!(marked.names_since(), Some(i64::MAX));
        let before = now();
        clear_prior_history_unverified(&claimed).unwrap();
        let state = load_backfill_state(&claimed);
        let by = state.taken_over.as_ref().map(|(by, _)| by.as_str());
        assert_eq!(by, Some("b|org"));
        assert!(state.taken_over_at() >= Some(before), "{state:?}");
        assert_eq!(state.names_since(), state.taken_over_at());
        // A sign-in dated later than the check, as after the clock was set
        // back, keeps its time.
        fs::write(backfill_state_path(&claimed), b"{ not json").unwrap();
        let ahead = Some(("b|org", "2999-01-01T00:00:00Z", true));
        apply_claim(&claimed, Some("full"), None, "u", None, ahead).unwrap();
        clear_prior_history_unverified(&claimed).unwrap();
        let state = load_backfill_state(&claimed);
        assert_eq!(state.taken_over_at(), Some(32_472_144_000));

        // A link to a state that is gone is a damaged state, not a first install.
        let linked = temp_dir("backfill-rebuilt-takeover-linked");
        fs::create_dir_all(&linked).unwrap();
        std::os::unix::fs::symlink(linked.join("gone.json"), backfill_state_path(&linked)).unwrap();
        assert!(load_backfill_state(&linked).prior_history_unverified);
        for dir in [dir, healthy, blocked, claimed, linked] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn destination_completion_survives_returns_and_replay_is_owed_per_destination() {
        for source in [
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        ] {
            let mut state = BackfillState::default();
            for destination in ["a", "b", "c"] {
                assert!(bootstrap_pending_for_destination(
                    &state,
                    source,
                    destination
                ));
                mark_backfill_complete_for_destination(&mut state, source, destination);
            }
            state = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
            for destination in ["a", "b", "c"] {
                assert!(
                    !pending_backfill_sources_for_destination(&state, destination)
                        .contains(&source)
                );
            }
            assert!(pending_backfill_sources_for_destination(&state, "new").contains(&source));
            // A completed an old revision, B completed today's revision. B's global revision cannot
            // pay A's replay; only settled replay of today's revision for A does so, exactly once.
            let revision = current_historical_replay(source).revision;
            state
                .completed_destination_replays
                .get_mut(source.api_slug())
                .unwrap()
                .insert("a".into(), "old-revision".into());
            assert!(pending_backfill_sources_for_destination(&state, "a").contains(&source));
            assert!(!bootstrap_pending_for_destination(&state, source, "a"));
            let interrupted = serde_json::to_vec(&state).unwrap();
            assert!(pending_backfill_sources_for_destination(
                &serde_json::from_slice(&interrupted).unwrap(),
                "a"
            )
            .contains(&source));
            mark_backfill_complete_for_destination(&mut state, source, "a");
            assert_eq!(
                state.completed_destination_replays[source.api_slug()]["a"],
                revision
            );
            assert!(!pending_backfill_sources_for_destination(&state, "a").contains(&source));
            // An older writer drops the additive map. Re-upgrade fails toward
            // one bounded re-walk for the destination absent from its last slot.
            let mut old = serde_json::to_value(&state).unwrap();
            old.as_object_mut()
                .unwrap()
                .remove("completed_destination_replays");
            let mut restored: BackfillState = serde_json::from_value(old).unwrap();
            assert!(pending_backfill_sources_for_destination(&restored, "b").contains(&source));
            mark_backfill_complete_for_destination(&mut restored, source, "b");
            assert!(!pending_backfill_sources_for_destination(&restored, "b").contains(&source));
            assert!(pending_backfill_sources_for_destination(&restored, "a").contains(&source));
            assert!(pending_backfill_sources_for_destination(&restored, "c").contains(&source));
        }
    }

    #[test]
    fn destination_completion_writes_only_the_settled_forward_destination() {
        for source in [
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        ] {
            let mut state = BackfillState::default();
            mark_backfill_complete(&mut state, source);
            state
                .completed_destination_namespaces
                .insert(source.api_slug().into(), "a".into());
            mark_backfill_complete_for_destination(&mut state, source, "b");
            assert_eq!(
                state.completed_destination_replays[source.api_slug()].len(),
                1
            );
            assert!(!state.destination_completed(source.api_slug(), "a"));
            assert!(state.destination_completed(source.api_slug(), "b"));
            assert!(!state.destination_completed(source.api_slug(), "c"));
        }
    }

    #[test]
    fn empty_first_census_map_preserves_legacy_bytes() {
        let old = r#"{"completed_parser_versions":{},"completed_replay_revisions":{},"completed_destination_namespaces":{},"last_completed_at":null,"last_report":null}"#;
        let state: BackfillState = serde_json::from_str(old).unwrap();
        assert_eq!(serde_json::to_string(&state).unwrap(), old);
        assert_eq!(state.first_read_cutoffs("destination", "codex").0, None);
    }

    #[test]
    fn first_census_anchor_is_durable_per_destination_and_source() {
        let dir = crate::test_scratch::ScratchDir::canonical("first-census-anchor");
        let anchor = "2026-11-12T12:00:00.123Z";
        for source in [
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        ] {
            assert_eq!(
                record_first_census(&dir, source, "destination", anchor, true)
                    .unwrap()
                    .as_deref(),
                Some(anchor)
            );
            let loaded = load_backfill_state(&dir);
            assert_eq!(
                loaded
                    .first_read_cutoffs("destination", source.api_slug())
                    .0
                    .as_deref(),
                Some("2026-09-13T12:00:00.123Z")
            );
            assert_eq!(
                loaded.first_read_cutoffs("other", source.api_slug()).0,
                None
            );
            // Completion and explicit replay bookkeeping preserve the anchor.
            update_backfill_state(&dir, |state| {
                mark_backfill_complete_for_destination(state, source, "destination");
                state
                    .completed_replay_revisions
                    .insert(source.api_slug().to_owned(), "later-replay".to_owned());
            })
            .unwrap();
            for missing in [false, true] {
                assert_eq!(
                    record_first_census(
                        &dir,
                        source,
                        "destination",
                        "2026-12-12T12:00:00Z",
                        missing
                    )
                    .unwrap()
                    .as_deref(),
                    Some(anchor)
                );
            }
            // A genuinely new destination can establish its own first census.
            assert_eq!(
                record_first_census(&dir, source, "other", "2026-12-12T12:00:00Z", true)
                    .unwrap()
                    .as_deref(),
                Some("2026-12-12T12:00:00Z")
            );
            assert_eq!(
                load_backfill_state(&dir)
                    .first_read_cutoffs("destination", source.api_slug())
                    .0,
                loaded
                    .first_read_cutoffs("destination", source.api_slug())
                    .0
            );
        }
    }

    /// Recency tiers: a new destination starts at 1 day ("1 day" is 24 hours
    /// before the first census end) and walks 1, 3, 7, 14, 30, then the final
    /// tier (absent from the list). A tier advances only once every enabled
    /// participant has finished it, survives a reload, and returns the
    /// participants to wake (first import until the final tier). Bootstrap
    /// completion ends participation and the ready cutoff.
    #[test]
    fn first_read_tiers_advance_when_every_participant_finishes() {
        let dir = crate::test_scratch::ScratchDir::canonical("first-read-tiers");
        let anchor = "2026-11-12T12:00:00.000Z";
        let (claude, codex, pi) = (
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        );
        let all = [claude, codex, pi];
        for source in all {
            record_first_census(&dir, source, "d", anchor, true).unwrap();
        }
        let days = |source| {
            load_backfill_state(&dir)
                .first_read_tier("d", source)
                .map(|(days, _)| days)
        };
        let done = |source| record_first_read_tier_pass(&dir, source, "d", &all).unwrap();
        let ready = |source: SnapshotSource| {
            load_backfill_state(&dir)
                .first_read_cutoffs("d", source.api_slug())
                .1
        };
        assert_eq!(
            FIRST_READ_TIER_DAYS,
            [1, 3, 7, 14, 30, crate::snapshots::FIRST_READ_WINDOW_DAYS]
        );
        let state = load_backfill_state(&dir);
        assert_eq!(state.first_read_tiers["d"].days, 1);
        assert!(!state.first_read_tier_final("d"));
        let anchor_seconds = parse_rfc3339(anchor).unwrap().unix_timestamp() as u64;
        assert_eq!(
            state.first_read_tier("d", codex),
            Some((1, anchor_seconds - 86_400))
        );
        assert_eq!(ready(codex), None, "no tier completed yet");
        assert_eq!(state.first_read_tier("other", codex), None);

        // Codex finishes the 1-day tier first and waits.
        assert_eq!(done(codex), None);
        assert_eq!(done(codex), None, "idempotent");
        assert_eq!(days(codex), Some(1));
        assert_eq!(done(claude), None);
        assert_eq!(done(pi), Some((all.to_vec(), true)));
        // Durable: a restart keeps the tier.
        let state = load_backfill_state(&dir);
        assert_eq!(days(pi), Some(3));
        assert!(state.first_read_tiers["d"].done.is_empty());
        assert_eq!(ready(codex).as_deref(), Some("2026-11-11T12:00:00.000Z"));
        assert_eq!(done(codex), None);
        assert_eq!(done(claude), None);
        assert_eq!(done(pi), Some((all.to_vec(), true)));

        // Pi's import completes; Claude and Codex walk the empty tiers.
        update_backfill_state(&dir, |state| {
            mark_backfill_complete_for_destination(state, pi, "d")
        })
        .unwrap();
        assert_eq!(days(pi), None);
        for to in [14, 30, crate::snapshots::FIRST_READ_WINDOW_DAYS] {
            assert_eq!(done(claude), None);
            assert_eq!(
                done(codex),
                Some((
                    vec![claude, codex],
                    to < crate::snapshots::FIRST_READ_WINDOW_DAYS
                ))
            );
        }
        let state = load_backfill_state(&dir);
        assert!(state.first_read_tier_final("d"));
        assert_eq!(state.first_read_tier("d", codex), None, "final tier");
        assert_eq!(ready(codex).as_deref(), Some("2026-10-13T12:00:00.000Z"));
        assert_eq!(done(codex), None, "the final tier never advances");
        assert!(
            !state.destination_completed("codex", "d"),
            "completion is the census's"
        );
        update_backfill_state(&dir, |state| {
            mark_backfill_complete_for_destination(state, codex, "d")
        })
        .unwrap();
        assert_eq!(ready(codex), None, "absent after the import");
        assert_eq!(
            load_backfill_state(&dir)
                .first_read_cutoffs("d", "codex")
                .0
                .as_deref(),
            Some("2026-09-13T12:00:00.000Z"),
            "the first-read cutoff keeps meaning 60 days"
        );
    }

    /// Liveness: a policy stop takes a source out of the tiers at once, so the
    /// others advance without it; a pass that anchors rejoins. A source that
    /// has not anchored yet holds the tier until its first pass: it anchors
    /// and joins, or, unable to anchor, leaves the tiers.
    #[test]
    fn a_stopped_source_never_holds_a_tier() {
        let dir = crate::test_scratch::ScratchDir::canonical("first-read-tiers-stop");
        let (claude, codex, pi) = (
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        );
        let at = "2026-11-12T12:00:00Z";
        let all = [claude, codex, pi];
        let done = |source| {
            record_first_read_tier_pass(&dir, source, "d", &all)
                .unwrap()
                .map(|(wake, _)| wake)
        };
        let days = |source| {
            load_backfill_state(&dir)
                .first_read_tier("d", source)
                .map(|(days, _)| days)
        };
        for source in [claude, codex] {
            record_first_census(&dir, source, "d", at, true).unwrap();
        }
        assert_eq!(done(codex), None, "Claude and the unanchored Pi hold");
        assert_eq!(done(claude), None, "Pi has not anchored yet");
        // Pi's first pass finds an index it may not anchor: it leaves.
        record_first_census(&dir, pi, "d", at, false).unwrap();
        assert_eq!(days(pi), None);
        assert_eq!(done(codex), Some(vec![claude, codex]));
        record_first_read_tier_stop(&dir, claude, "d").unwrap();
        let state = load_backfill_state(&dir);
        assert_eq!(days(claude), None);
        assert_eq!(state.first_read_cutoffs("d", "claude_code").1, None);
        assert_eq!(done(codex), Some(vec![codex]));
        assert_eq!(done(claude), None, "a stopped source never moves it");
        record_first_census(&dir, claude, "d", at, true).unwrap();
        assert_eq!(days(claude), Some(7), "an anchored pass rejoins");
        let claim = |source: SnapshotSource| {
            load_backfill_state(&dir)
                .first_read_cutoffs("d", source.api_slug())
                .1
        };
        assert_eq!(
            claim(claude),
            None,
            "the stop forgot its tier: no claim until it finishes one itself"
        );
        assert_eq!(claim(codex).as_deref(), Some("2026-11-09T12:00:00.000Z"));
        assert_eq!(done(codex), None, "rejoined: Claude holds again");
        assert_eq!(done(claude), Some(vec![claude, codex]));
        assert_eq!(claim(claude).as_deref(), Some("2026-11-05T12:00:00.000Z"));
        assert_eq!(claim(claude), claim(codex));
    }

    /// The terminal report reads both cutoffs from one state: none without
    /// the import, the first-read cutoff alone in the first tier, both once a
    /// tier completed; a tier cutoff never comes without the first-read one
    /// (both need the first census end).
    #[test]
    fn first_read_and_tier_cutoffs_travel_together() {
        let dir = crate::test_scratch::ScratchDir::canonical("first-read-tiers-wire");
        let codex = SnapshotSource::Codex;
        let pair = || load_backfill_state(&dir).first_read_cutoffs("d", "codex");
        assert_eq!(pair(), (None, None));
        record_first_census(&dir, codex, "d", "2026-11-12T12:00:00Z", true).unwrap();
        assert!(matches!(pair(), (Some(_), None)));
        record_first_read_tier_pass(&dir, codex, "d", &[codex]).unwrap();
        let (first, tier) = pair();
        assert_eq!(first.as_deref(), Some("2026-09-13T12:00:00.000Z"));
        assert_eq!(tier.as_deref(), Some("2026-11-11T12:00:00.000Z"));
    }

    /// A daemon upgraded mid-import (anchors, no tier) gains no tier, even
    /// when a later source records its first anchor: its order is unchanged.
    #[test]
    fn an_upgrade_mid_import_stays_untiered() {
        let dir = crate::test_scratch::ScratchDir::canonical("first-read-tiers-upgrade");
        let old = r#"{"completed_parser_versions":{},"completed_replay_revisions":{},"completed_destination_namespaces":{},"first_census_ends":{"d:codex":"2026-11-12T12:00:00Z"},"last_completed_at":null,"last_report":null}"#;
        let state: BackfillState = serde_json::from_str(old).unwrap();
        assert!(state.first_read_tiers.is_empty());
        save_backfill_state(&dir, &state).unwrap();
        record_first_census(&dir, SnapshotSource::Pi, "d", "2026-11-12T13:00:00Z", true).unwrap();
        let state = load_backfill_state(&dir);
        assert!(
            state.first_read_tiers.is_empty(),
            "absent means the final tier"
        );
        let all = [
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        ];
        for source in all {
            assert_eq!(state.first_read_tier("d", source), None);
            assert_eq!(state.first_read_cutoffs("d", source.api_slug()).1, None);
            assert_eq!(
                record_first_read_tier_pass(&dir, source, "d", &all).unwrap(),
                None
            );
        }
        assert!(load_backfill_state(&dir).first_read_tiers.is_empty());
    }

    #[test]
    fn legacy_started_and_downgraded_sources_never_gain_an_anchor() {
        for source in [
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        ] {
            let dir = crate::test_scratch::ScratchDir::canonical("first-census-legacy");
            let anchor = "2026-11-12T12:00:00Z";
            // An already-started index cannot be dated, even without completion.
            assert_eq!(
                record_first_census(&dir, source, "destination", anchor, false).unwrap(),
                None
            );
            update_backfill_state(&dir, |state| {
                mark_backfill_complete_for_destination(state, source, "destination");
            })
            .unwrap();
            assert_eq!(
                record_first_census(&dir, source, "destination", anchor, true).unwrap(),
                None
            );
            // A legacy completion with no destination binding is conservative too.
            update_backfill_state(&dir, |state| {
                state.completed_destination_namespaces.clear();
                state.completed_destination_replays.clear();
            })
            .unwrap();
            assert_eq!(
                record_first_census(&dir, source, "destination", anchor, true).unwrap(),
                None
            );
            // Old serde writers discard unknown fields; a re-upgrade with an
            // existing index never reconstructs the missing map from a new clock.
            let mut old: serde_json::Value =
                serde_json::from_slice(&fs::read(backfill_state_path(&dir)).unwrap()).unwrap();
            old.as_object_mut().unwrap().remove("first_census_ends");
            fs::write(backfill_state_path(&dir), serde_json::to_vec(&old).unwrap()).unwrap();
            assert_eq!(
                record_first_census(&dir, source, "destination", anchor, false).unwrap(),
                None
            );
        }
    }

    #[test]
    fn saved_first_census_end_drives_admission_after_pre_read_restart() {
        for source in [
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            SnapshotSource::Pi,
        ] {
            let dir = crate::test_scratch::ScratchDir::canonical("first-census-crash");
            let support = dir.join("support");
            fs::create_dir_all(support.join("snapshots").join("a".repeat(64))).unwrap();
            let path = support
                .join("snapshots")
                .join("a".repeat(64))
                .join(format!("{}-scan-index-v3.json", source.api_slug()));
            let (_, origin) =
                ScanIndex::load_for_snapshot_source_with_origin(&path, source).unwrap();
            assert_eq!(origin, crate::snapshots::ScanIndexLoadOrigin::Missing);
            let original = "2026-11-12T12:00:00Z";
            record_first_census(&support, source, "destination", original, true).unwrap();
            // Crash after BackfillState's durable save, before any transcript read.
            let (mut index, origin) =
                ScanIndex::load_for_snapshot_source_with_origin(&path, source).unwrap();
            assert_eq!(origin, crate::snapshots::ScanIndexLoadOrigin::Loaded);
            assert_eq!(index.generation, 0);
            let restored = record_first_census(
                &support,
                source,
                "destination",
                "2026-11-13T12:00:00Z",
                false,
            )
            .unwrap()
            .unwrap();
            assert_eq!(restored, original);
            let roots = [dir.join("empty-root")];
            fs::create_dir_all(&roots[0]).unwrap();
            for width in [183, 730] {
                let scan = scan_source_roots_with_attribution_and_claude_effort_and_hints(
                    source,
                    &roots,
                    &mut index,
                    &restored,
                    width,
                    None,
                    None,
                    &[],
                    false,
                )
                .unwrap();
                assert_eq!(scan.census_window_end, original);
                assert_eq!(
                    load_backfill_state(&support)
                        .first_read_cutoffs("destination", source.api_slug())
                        .0
                        .as_deref(),
                    Some("2026-09-13T12:00:00.000Z")
                );
            }
            index.prepare_historical_replay("later-generation".to_owned());
            assert_eq!(
                load_backfill_state(&support)
                    .first_read_cutoffs("destination", source.api_slug())
                    .0
                    .as_deref(),
                Some("2026-09-13T12:00:00.000Z")
            );
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ottto-backfill-{name}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn cutoff_test_item(
        session_id: &str,
        last_activity_at: Option<&str>,
        ended_at: Option<&str>,
    ) -> SnapshotItem {
        SnapshotItem {
            evidence_basis: None,
            request_evidence: Vec::new(),
            request_identity_refusals: 0,
            claude_org_markers: None,
            claude_account_withheld_reason: None,
            claude_account_display: None,
            source_session_id: session_id.to_string(),
            snapshot_fingerprint: format!("fp-{session_id}"),
            status: "final".to_string(),
            input_tokens: 10,
            output_tokens: 5,
            cache_read_tokens: 0,
            cache_creation_5m_tokens: 0,
            cache_creation_1h_tokens: 0,
            reasoning_output_tokens: 0,
            unattributed_total_tokens: 0,
            request_count: 1,
            usage_accounting_contract: None,
            removed_request_count: None,
            removed_usage: None,
            telemetry_owned_complete: None,
            resolver_conflict_count: None,
            claude_money: None,
            session_account_evidence: None,
            claude_usage_request_ids: std::collections::BTreeSet::new(),
            claude_usage_occurrences: std::collections::BTreeMap::new(),
            request_contributions: Box::new([]),
            cache_observations: None,
            cache_pause_counts: None,
            context_size_counts: None,
            claude_subagent_builtin: None,
            cache_observations_state: None,
            cache_base_head_etag: None,
            cache_conflict_answer: None,
            cache_requests: Vec::new(),
            cache_requests_complete: true,
            avg_duration_ms: None,
            avg_time_to_first_token_ms: None,
            max_duration_ms: None,
            max_time_to_first_token_ms: None,
            peak_context_fill_tokens: None,
            last_turn_context_tokens: None,
            context_request_count: None,
            claude_counted_request_candidates: None,
            first_turn_context_window_tokens: None,
            peak_context_fill_window_tokens: None,
            last_turn_context_window_tokens: None,
            first_turn_context_tokens: None,
            compaction_count: None,
            compaction_timestamps: Vec::new(),
            compaction_events: Vec::new(),
            first_own_request_at: None,
            local_context_points: Vec::new(),
            compaction_total_pre_tokens: None,
            compaction_total_post_tokens: None,
            compaction_total_cumulative_dropped_tokens: None,
            compaction_total_duration_ms: None,
            context_curve: None,
            claude_context_curve_boundaries: Vec::new(),
            claude_context_curve_identity_complete: false,
            claude_context_curve_request_index_complete: false,
            claude_context_curve_owned_start_proven: false,
            claude_file_birth: Default::default(),
            claude_file_birth_verdict: None,
            activity_summary: None,
            tool_usage: None,
            tool_usage_truncated: false,
            session_start: None,
            model_usage: Vec::new(),
            usage_buckets: Vec::new(),
            cost: None,
            session_display_name: None,
            session_display_name_source: None,
            source_started_at: None,
            source_ended_at: ended_at.map(str::to_string),
            source_last_activity_at: last_activity_at.map(str::to_string),
            collected_at: "2026-07-06T12:00:00Z".to_string(),
            workspace_hash: None,
            workspace_display_label: None,
            workspace_label_source: None,
            repository_hash: None,
            repository_label: None,
            repository_label_source: None,
            repository_identity_source: None,
            workspace_kind: None,
            source_file_fingerprint: None,
            session_artifacts: Vec::new(),
            provenance: crate::snapshots::SnapshotProvenance {
                collector: "test".to_string(),
                source_file_count: 1,
                input_token_scope: None,
                state_total_tokens: None,
                state_archived: None,
            },
            origin: None,
            originator: None,
            host_dispatch: None,
            attribution_facts: Vec::new(),
        }
    }

    #[test]
    fn from_policy_persists_cutoff_for_user() {
        let dir = temp_dir("policy-from");
        apply_claim_backfill_policy(&dir, Some("from"), Some("2026-07-06T10:00:00Z"), "user_b")
            .expect("apply from policy");
        let state = load_backfill_state(&dir);
        assert_eq!(
            state.backfill_cutoff_at.as_deref(),
            Some("2026-07-06T10:00:00Z")
        );
        assert_eq!(state.backfill_cutoff_user_id.as_deref(), Some("user_b"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn from_policy_is_idempotent_across_restarts() {
        let dir = temp_dir("policy-idem");
        apply_claim_backfill_policy(&dir, Some("from"), Some("2026-07-06T10:00:00Z"), "user_b")
            .expect("first apply");
        let first = load_backfill_state(&dir);
        apply_claim_backfill_policy(&dir, Some("from"), Some("2026-07-06T10:00:00Z"), "user_b")
            .expect("re-apply after restart");
        assert_eq!(load_backfill_state(&dir), first);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn full_policy_for_same_user_keeps_cutoff() {
        for policy in [Some("full"), None] {
            let dir = temp_dir("policy-full-or-absent");
            apply_claim_backfill_policy(&dir, Some("from"), Some("2026-07-06T10:00:00Z"), "user_b")
                .unwrap();
            apply_claim_backfill_policy(&dir, policy, None, "user_b").unwrap();
            assert_eq!(
                load_backfill_state(&dir).backfill_cutoff_at.as_deref(),
                Some("2026-07-06T10:00:00Z")
            );
            apply_claim_backfill_policy(&dir, policy, None, "user_c").unwrap();
            let state = load_backfill_state(&dir);
            assert_eq!(state.backfill_cutoff_at, None);
            assert_eq!(state.backfill_cutoff_user_id, None);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn from_policy_without_parseable_cutoff_falls_back_to_full() {
        let dir = temp_dir("policy-bad-cutoff");
        apply_claim_backfill_policy(&dir, Some("from"), Some("not-a-timestamp"), "user_b")
            .expect("apply unparseable cutoff");
        let state = load_backfill_state(&dir);
        assert_eq!(state.backfill_cutoff_at, None);
        apply_claim_backfill_policy(&dir, Some("from"), None, "user_b")
            .expect("apply missing cutoff");
        assert_eq!(load_backfill_state(&dir).backfill_cutoff_at, None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn policy_state_file_without_cutoff_fields_loads_with_defaults() {
        // Forward/backward compatibility: a pre-cutoff state file (and one
        // with unknown future fields) still loads.
        let dir = temp_dir("policy-compat");
        fs::write(
            backfill_state_path(&dir),
            r#"{"completed_parser_versions":{"codex":"codex_jsonl:v1"},"last_completed_at":"2026-07-01T00:00:00Z","some_future_field":true}"#,
        )
        .expect("write legacy state");
        let state = load_backfill_state(&dir);
        assert_eq!(state.backfill_cutoff_at, None);
        assert_eq!(
            state
                .completed_parser_versions
                .get("codex")
                .map(String::as_str),
            Some("codex_jsonl:v1")
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cutoff_filter_skips_sessions_that_ended_before_cutoff() {
        let state = BackfillState {
            backfill_cutoff_at: Some("2026-07-06T10:00:00Z".to_string()),
            backfill_cutoff_user_id: Some("user_b".to_string()),
            ..Default::default()
        };
        let mut snapshots = vec![
            // Ended strictly before the cutoff: skipped.
            cutoff_test_item("historical", Some("2026-07-06T09:59:59Z"), None),
            // Straddles the cutoff (started before, activity after): kept whole.
            cutoff_test_item("straddling", Some("2026-07-06T10:00:01Z"), None),
            // Exactly AT the cutoff: kept ("strictly before" rule).
            cutoff_test_item("boundary", Some("2026-07-06T10:00:00Z"), None),
            // Live session well after the cutoff: kept.
            cutoff_test_item("live", Some("2026-07-06T12:34:56Z"), None),
            // No timestamps at all: kept (never silently drop data).
            cutoff_test_item("timeless", None, None),
            // Unparseable timestamp: kept.
            cutoff_test_item("garbled", Some("yesterday-ish"), None),
            // Falls back to source_ended_at when last_activity is missing.
            cutoff_test_item("ended-old", None, Some("2026-07-05T23:00:00Z")),
        ];
        let skipped = apply_backfill_cutoff(&mut snapshots, &state);
        assert_eq!(skipped, 2);
        let kept: Vec<&str> = snapshots
            .iter()
            .map(|item| item.source_session_id.as_str())
            .collect();
        assert_eq!(
            kept,
            vec!["straddling", "boundary", "live", "timeless", "garbled"]
        );
    }

    /// Only a missing file is a fresh state. An
    /// unreadable one arms nothing and keeps its marker through a writer
    /// that loads, changes and saves.
    #[test]
    fn unreadable_state_fails_closed_and_keeps_its_marker() {
        let dir = temp_dir("unreadable-state");
        let missing = load_backfill_state(&dir);
        assert_eq!(missing, BackfillState::default());
        assert_eq!(
            pending_backfill_sources_for_destination(&missing, "destination-a").len(),
            3
        );

        fs::write(
            backfill_state_path(&dir),
            b"{\"completed_destination_namespaces\":",
        )
        .expect("write a truncated state");
        let unreadable = load_backfill_state(&dir);
        assert!(unreadable.prior_history_unverified);
        let codex_and_pi = vec![SnapshotSource::Codex, SnapshotSource::Pi];
        assert_eq!(
            pending_backfill_sources_for_destination(&unreadable, "destination-a"),
            codex_and_pi,
            "only Claude is suppressed (N2)"
        );

        apply_claim_backfill_policy(&dir, Some("from"), Some("2026-07-06T10:00:00Z"), "user_a")
            .expect("a claim rewrites the state");
        let rewritten = load_backfill_state(&dir);
        assert!(rewritten.prior_history_unverified, "the marker survives");
        assert_eq!(
            rewritten.backfill_cutoff_at.as_deref(),
            Some("2026-07-06T10:00:00Z")
        );
        assert_eq!(
            pending_backfill_sources_for_destination(&rewritten, "destination-a"),
            codex_and_pi
        );

        // N2: the marker clears, and keeps the rest of the state.
        clear_prior_history_unverified(&dir).expect("clear the marker");
        let cleared = load_backfill_state(&dir);
        assert!(!cleared.prior_history_unverified);
        assert_eq!(
            cleared.backfill_cutoff_at.as_deref(),
            Some("2026-07-06T10:00:00Z")
        );
        assert!(
            pending_backfill_sources_for_destination(&cleared, "destination-a")
                .contains(&SnapshotSource::ClaudeCode)
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Deterministic stale-writer order: writer A observed the old state,
    /// then claim B commits before A's update transaction. A must reload B's
    /// cutoff under the lock, rather than saving its earlier whole-state copy.
    #[test]
    fn locked_update_preserves_claim_written_after_an_earlier_load() {
        let dir = temp_dir("backfill-claim-interleaving");
        let stale = load_backfill_state(&dir);
        let cutoff = "2026-07-06T10:00:00Z";
        apply_claim_backfill_policy_for_destination(
            &dir,
            Some("from"),
            Some(cutoff),
            "user-b",
            Some("destination-b"),
        )
        .unwrap();
        assert_eq!(stale.backfill_cutoff_at, None);
        update_backfill_state(&dir, |state| {
            assert!(
                BACKFILL_SAVE_LOCK.try_lock().is_err(),
                "load and closure share the save lock"
            );
            assert_eq!(state.backfill_cutoff_at.as_deref(), Some(cutoff));
            state.last_completed_at = Some("2026-07-06T11:00:00Z".into());
        })
        .unwrap();
        record_claude_history_list_intent(&dir).unwrap();
        clear_prior_history_unverified(&dir).unwrap();
        let state = load_backfill_state(&dir);
        assert_eq!(state.backfill_cutoff_at.as_deref(), Some(cutoff));
        assert_eq!(state.backfill_cutoff_user_id.as_deref(), Some("user-b"));
        assert_eq!(
            state.backfill_cutoff_destination_namespace.as_deref(),
            Some("destination-b")
        );
        assert!(!state.claim_backfill_policy_full);
        assert_eq!(
            state.claude_history_list_intent,
            ClaudeHistoryListIntent::Set
        );
        assert_eq!(
            state.last_completed_at.as_deref(),
            Some("2026-07-06T11:00:00Z")
        );
        apply_claim_backfill_policy_for_destination(
            &dir,
            Some("full"),
            None,
            "user-b",
            Some("destination-c"),
        )
        .unwrap();
        record_claude_history_list_intent(&dir).unwrap();
        let full = load_backfill_state(&dir);
        assert!(full.claim_backfill_policy_full);
        assert_eq!(full.backfill_cutoff_at, state.backfill_cutoff_at);
        assert_eq!(
            full.backfill_cutoff_destination_namespace,
            state.backfill_cutoff_destination_namespace
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn already_set_list_intent_keeps_file_content_and_mtime_without_writing() {
        let dir = temp_dir("backfill-intent-no-write");
        record_claude_history_list_intent(&dir).unwrap();
        let path = backfill_state_path(&dir);
        let before = fs::metadata(&path).unwrap();
        let content = fs::read(&path).unwrap();
        // A no-op must not even open/truncate/rename the save temp file.
        let temp = path.with_extension("json.tmp");
        fs::write(&temp, b"untouched temp sentinel").unwrap();
        record_claude_history_list_intent(&dir).unwrap();
        let after = fs::metadata(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), content);
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(after.ino(), before.ino(), "no atomic replacement");
        }
        assert_eq!(fs::read(&temp).unwrap(), b"untouched temp sentinel");
        let _ = fs::remove_dir_all(dir);
    }

    /// A save can rename the state into place and then fail to sync the directory.
    /// A later unchanged update, such as an already-Set intent read, syncs the directory
    /// once per process before reporting success without rewriting the state.
    #[test]
    fn an_unchanged_state_syncs_its_directory_once_before_success() {
        let dir = temp_dir("backfill-noop-directory-sync");
        record_claude_history_list_intent(&dir).unwrap();
        let saved = state_directory_syncs();
        record_claude_history_list_intent(&dir).unwrap();
        assert_eq!(state_directory_syncs(), saved, "the save synced it");

        // As after a rename whose directory fsync failed, or a new process.
        remember_synced_state_directory(None);
        let content = fs::read(backfill_state_path(&dir)).unwrap();
        record_claude_history_list_intent(&dir).unwrap();
        assert_eq!(state_directory_syncs(), saved + 1, "synced before success");
        assert_eq!(fs::read(backfill_state_path(&dir)).unwrap(), content);
        record_claude_history_list_intent(&dir).unwrap();
        clear_prior_history_unverified(&dir).unwrap();
        assert_eq!(state_directory_syncs(), saved + 1, "once per process");

        // A positively missing state has nothing to make durable.
        let empty = temp_dir("backfill-noop-directory-sync-empty");
        clear_prior_history_unverified(&empty).unwrap();
        assert_eq!(state_directory_syncs(), saved + 1);
        assert!(!backfill_state_path(&empty).exists());
        let _ = fs::remove_dir_all(empty);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn durable_list_intent_is_tristate_and_survives_stale_writers_and_claims() {
        let dir = temp_dir("list-intent-tristate");
        assert_eq!(
            load_backfill_state(&dir).claude_history_list_intent,
            ClaudeHistoryListIntent::Absent
        );
        let stale = load_backfill_state(&dir);
        record_claude_history_list_intent(&dir).unwrap();
        save_backfill_state(&dir, &stale).unwrap();
        apply_claim_backfill_policy(&dir, Some("full"), None, "new-user").unwrap();
        clear_prior_history_unverified(&dir).unwrap();
        assert_eq!(
            load_backfill_state(&dir).claude_history_list_intent,
            ClaudeHistoryListIntent::Set
        );
        for malformed in [
            serde_json::json!(null),
            serde_json::json!(1),
            serde_json::json!("yes"),
            serde_json::json!({"x":true}),
        ] {
            let state: BackfillState = serde_json::from_value(
                serde_json::json!({"claude_history_list_intent": malformed}),
            )
            .unwrap();
            assert_eq!(
                state.claude_history_list_intent,
                ClaudeHistoryListIntent::Unreadable
            );
            let roundtrip: BackfillState =
                serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
            assert_eq!(
                roundtrip.claude_history_list_intent,
                ClaudeHistoryListIntent::Unreadable
            );
        }
        std::fs::write(backfill_state_path(&dir), b"{").unwrap();
        assert_eq!(
            load_backfill_state(&dir).claude_history_list_intent,
            ClaudeHistoryListIntent::Unreadable
        );
        clear_prior_history_unverified(&dir).unwrap();
        assert_eq!(
            load_backfill_state(&dir).claude_history_list_intent,
            ClaudeHistoryListIntent::Unreadable,
            "N2 clearing cannot turn unreadable intent into Absent"
        );
        record_claude_history_list_intent(&dir).unwrap();
        assert_eq!(
            load_backfill_state(&dir).claude_history_list_intent,
            ClaudeHistoryListIntent::Set
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Cross-org move: each claim records whether its policy
    /// was an explicit `full`; any other or unknown policy clears it.
    #[test]
    fn each_claim_records_whether_its_policy_was_full() {
        let dir = temp_dir("claim-policy-full");
        assert!(!load_backfill_state(&dir).claim_backfill_policy_full);
        apply_claim_backfill_policy(&dir, Some("full"), None, "user_b").expect("full claim");
        assert!(load_backfill_state(&dir).claim_backfill_policy_full);
        apply_claim_backfill_policy(&dir, None, None, "user_b").expect("old backend");
        assert!(!load_backfill_state(&dir).claim_backfill_policy_full);
        apply_claim_backfill_policy(&dir, Some("full"), None, "user_c").expect("full again");
        apply_claim_backfill_policy(&dir, Some("from"), None, "user_c")
            .expect("from without a cutoff");
        assert!(!load_backfill_state(&dir).claim_backfill_policy_full);
        apply_claim_backfill_policy(&dir, Some("future"), None, "user_c").expect("unknown");
        assert!(!load_backfill_state(&dir).claim_backfill_policy_full);
        let _ = fs::remove_dir_all(dir);
    }

    /// Bind at claim persistence, before any bootstrap.
    /// A same-user full re-claim keeps that binding even if it interrupts
    /// the first claim's bootstrap. Legacy unbound cutoffs stay unbound.
    #[test]
    fn the_cutoff_binds_its_claim_destination_before_bootstrap() {
        let dir = temp_dir("cutoff-destination");
        let cutoff = "2026-07-06T10:00:00Z";
        let claim = |policy, cutoff, user, destination| {
            apply_claim_backfill_policy_for_destination(&dir, policy, cutoff, user, destination)
                .expect("persist claim")
        };
        claim(Some("from"), Some(cutoff), "user_b", Some("dest-b"));
        let first = load_backfill_state(&dir);
        assert_eq!(
            first.backfill_cutoff_destination_namespace.as_deref(),
            Some("dest-b")
        );
        claim(Some("from"), Some(cutoff), "user_b", Some("dest-b"));
        assert_eq!(load_backfill_state(&dir), first, "idempotent completion");
        claim(Some("full"), None, "user_b", Some("dest-c"));
        let mut state = load_backfill_state(&dir);
        assert_eq!(state.backfill_cutoff_at.as_deref(), Some(cutoff));
        assert_eq!(
            state.backfill_cutoff_destination_namespace.as_deref(),
            Some("dest-b")
        );
        mark_backfill_complete_for_destination(&mut state, SnapshotSource::ClaudeCode, "dest-c");
        assert_eq!(
            state.backfill_cutoff_destination_namespace.as_deref(),
            Some("dest-b")
        );
        claim(
            Some("from"),
            Some("2026-07-07T10:00:00Z"),
            "user_c",
            Some("dest-d"),
        );
        assert_eq!(
            load_backfill_state(&dir)
                .backfill_cutoff_destination_namespace
                .as_deref(),
            Some("dest-d")
        );
        claim(Some("full"), None, "user_d", Some("dest-e"));
        let state = load_backfill_state(&dir);
        assert_eq!(state.backfill_cutoff_at, None);
        assert_eq!(state.backfill_cutoff_destination_namespace, None);
        claim(Some("from"), Some(cutoff), "user_b", None);
        claim(Some("full"), None, "user_b", Some("dest-f"));
        assert_eq!(
            load_backfill_state(&dir).backfill_cutoff_destination_namespace,
            None
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn different_destination_full_policy_rearms_completed_backfill() {
        let dir = temp_dir("destination-full-policy");
        let mut state = BackfillState {
            backfill_cutoff_at: Some("2026-07-06T10:00:00Z".to_string()),
            backfill_cutoff_user_id: Some("user_a".to_string()),
            ..Default::default()
        };
        mark_backfill_complete_for_destination(&mut state, SnapshotSource::Codex, "destination-a");
        save_backfill_state(&dir, &state).expect("save destination A completion");

        apply_claim_backfill_policy(&dir, Some("full"), None, "user_b")
            .expect("apply destination B full policy");
        let state = load_backfill_state(&dir);
        assert!(state.backfill_cutoff_at.is_none());
        assert!(
            !pending_backfill_sources_for_destination(&state, "destination-a")
                .contains(&SnapshotSource::Codex)
        );
        assert!(
            pending_backfill_sources_for_destination(&state, "destination-b")
                .contains(&SnapshotSource::Codex)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn pending_backfill_skips_sources_after_current_replays_complete() {
        let mut state = BackfillState::default();
        mark_backfill_complete(&mut state, SnapshotSource::ClaudeCode);
        mark_backfill_complete(&mut state, SnapshotSource::Codex);
        mark_backfill_complete(&mut state, SnapshotSource::Pi);
        assert!(pending_backfill_sources(&state).is_empty());
    }

    #[test]
    fn parser_version_change_does_not_trigger_historical_replay() {
        let mut state = BackfillState::default();
        mark_backfill_complete(&mut state, SnapshotSource::Codex);
        state.completed_parser_versions.insert(
            SnapshotSource::Codex.api_slug().to_string(),
            "codex_jsonl:vOLD".to_string(),
        );
        let pending = pending_backfill_sources(&state);
        assert!(!pending.contains(&SnapshotSource::Codex));
    }

    #[test]
    fn explicit_full_replay_revision_is_one_shot() {
        let source = SnapshotSource::Codex;
        let directive = HistoricalReplayDirective {
            revision: "codex_semantics:v2",
            policy: HistoricalReplayPolicy::Full,
        };
        let mut state = BackfillState::default();
        state.completed_parser_versions.insert(
            source.api_slug().to_string(),
            CODEX_SNAPSHOT_PARSER_VERSION.to_string(),
        );
        assert!(source_needs_backfill(&state, source, directive));
        state.completed_replay_revisions.insert(
            source.api_slug().to_string(),
            directive.revision.to_string(),
        );
        assert!(!source_needs_backfill(&state, source, directive));
    }

    #[test]
    fn accepted_log_recovery_replays_are_one_shot_and_source_scoped() {
        let expected = [
            (SnapshotSource::ClaudeCode, "claude_reported_usage_union:v4"),
            (SnapshotSource::Codex, "codex_session_exclusive_usage:v7"),
            (SnapshotSource::Pi, "pi_founder_backfill_leg_a:v1"),
        ];
        let mut state = BackfillState::default();
        for (source, _) in expected {
            state.completed_parser_versions.insert(
                source.api_slug().to_string(),
                current_parser_version(source).to_string(),
            );
        }
        for (source, revision) in [
            (SnapshotSource::ClaudeCode, "claude_reported_usage_union:v3"),
            (SnapshotSource::Codex, "codex_session_exclusive_usage:v2"),
            (SnapshotSource::Pi, "pi_founder_backfill_leg_a:v1"),
        ] {
            state
                .completed_replay_revisions
                .insert(source.api_slug().to_string(), revision.to_string());
        }

        assert_eq!(
            pending_backfill_sources(&state),
            vec![SnapshotSource::ClaudeCode, SnapshotSource::Codex],
            "the recovery revision must rearm Codex and Claude without replaying Pi"
        );
        for (source, revision) in expected {
            let directive = current_historical_replay(source);
            assert_eq!(directive.policy, HistoricalReplayPolicy::Full);
            assert_eq!(directive.revision, revision);
        }

        for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
            mark_backfill_complete(&mut state, source);
            assert!(!pending_backfill_sources(&state).contains(&source));
        }
        assert!(pending_backfill_sources(&state).is_empty());

        let dir = temp_dir("accepted-log-recovery-replay-state");
        save_backfill_state(&dir, &state).expect("save completed replay revisions");
        let loaded = load_backfill_state(&dir);
        assert!(pending_backfill_sources(&loaded).is_empty());
        for (source, revision) in expected {
            assert_eq!(
                loaded
                    .completed_replay_revisions
                    .get(source.api_slug())
                    .map(String::as_str),
                Some(revision)
            );
        }
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn codex_v2_through_v6_replays_persist_v7_completion_for_the_same_destination() {
        let source = SnapshotSource::Codex;
        let destination = "destination-v7-replay-test";
        for prior_revision in [
            "codex_session_exclusive_usage:v2",
            "codex_session_exclusive_usage:v3",
            "codex_session_exclusive_usage:v4",
            "codex_session_exclusive_usage:v5",
            "codex_session_exclusive_usage:v6",
        ] {
            let dir = temp_dir(&format!(
                "codex-v7-completion-{}",
                prior_revision.rsplit(':').next().unwrap_or("prior")
            ));
            let mut state = BackfillState::default();
            state.completed_parser_versions.insert(
                source.api_slug().to_string(),
                CODEX_SNAPSHOT_PARSER_VERSION.to_string(),
            );
            state
                .completed_replay_revisions
                .insert(source.api_slug().to_string(), prior_revision.to_string());
            state
                .completed_destination_namespaces
                .insert(source.api_slug().to_string(), destination.to_string());
            save_backfill_state(&dir, &state).expect("persist prior replay state");

            let mut loaded = load_backfill_state(&dir);
            assert!(
                pending_backfill_sources_for_destination(&loaded, destination).contains(&source),
                "{prior_revision} must re-arm v7"
            );

            // This is the production completion mutation used only after the
            // sync path has a complete census and fully settled upload.
            mark_backfill_complete_for_destination(&mut loaded, source, destination);
            save_backfill_state(&dir, &loaded).expect("persist v7 completion");
            let completed = load_backfill_state(&dir);
            assert!(
                !pending_backfill_sources_for_destination(&completed, destination)
                    .contains(&source),
                "{prior_revision} must settle after durable v6 completion"
            );
            assert_eq!(
                completed
                    .completed_replay_revisions
                    .get(source.api_slug())
                    .map(String::as_str),
                Some("codex_session_exclusive_usage:v7")
            );
            assert_eq!(
                completed
                    .completed_destination_namespaces
                    .get(source.api_slug())
                    .map(String::as_str),
                Some(destination)
            );
            fs::remove_dir_all(dir).ok();
        }
    }

    #[test]
    fn save_then_load_backfill_state_roundtrips() {
        let dir = temp_dir("state");
        let mut state = BackfillState::default();
        state.completed_parser_versions.insert(
            SnapshotSource::ClaudeCode.api_slug().to_string(),
            CLAUDE_CODE_SNAPSHOT_PARSER_VERSION.to_string(),
        );
        state.last_completed_at = Some("2026-05-28T10:00:00Z".to_string());
        save_backfill_state(&dir, &state).expect("save state");
        let loaded = load_backfill_state(&dir);
        assert_eq!(loaded, state);
        fs::remove_dir_all(&dir).ok();
    }
}

crate::heap_layout_bound::fields!(BackfillState; completed_destination_replays, first_census_ends, first_read_tiers, completed_parser_versions, completed_replay_revisions, completed_destination_namespaces, last_completed_at, last_report, backfill_cutoff_at, backfill_cutoff_user_id, backfill_cutoff_destination_namespace, prior_history_unverified, claim_backfill_policy_full, taken_over, claude_history_list_intent);

crate::heap_layout_bound::fields!(FirstReadTier; days, done, stopped, finished);

crate::heap_layout_bound::fields!(BackfillReport; claude_code_session_count, codex_session_count, pi_session_count, claude_code_snapshot_count, codex_snapshot_count, pi_snapshot_count, completed_at);
