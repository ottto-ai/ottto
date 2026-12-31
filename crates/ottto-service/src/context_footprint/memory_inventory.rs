//! Claude Code auto memory inventory (`agent_memory_inventory.v1`): the Claude
//! arm of the context-footprint thread. At most every 6 hours it scans the
//! memory folders of every registered Claude config folder and posts the
//! filtered body when it differs from the last accepted one (or weekly). The
//! same pass posts legacy Claude desktop lists. Epoch-aware lists and
//! matched launchd timers wake this thread separately ([`task_worker`]).
//!
//! It adds no thread, timer, uploader or state store: the thread, its cadence,
//! the kill switches, the org opt-out, the Claude relay token and the names
//! policy are the footprint harvest's. Its one file, [`RECORD_FILE`] in the
//! footprint state folder, holds when the last pass ran and for which
//! destination and names setting, the last accepted body's digest and time,
//! and each store's last repository binding and config folder ids, keyed by
//! a device-salted store id. Nothing stays resident between passes but the
//! lifecycle generation ([`LIFECYCLE`]).

mod load_rule;
mod scan;
pub(crate) use scan::{checked_home_label, open_regular, plain_text, volume_is_local};
mod scheduled_tasks;
pub(crate) mod task_worker;
#[cfg(test)]
mod tests;
mod wire;

use self::scan::{RootSpec, Scan, LIMITS};
use self::scheduled_tasks::TasksOutcome;
use self::wire::{
    Coverage, IndexRow, Inventory, RepositoryRow, RootKind, RootRow, Skipped, StoreRow,
    BODY_BUDGET_BYTES, SCHEMA,
};
use super::{repository_main_checkout, sha256_hex, CwdProjection, STATE_DIR};
use crate::locked_state_dir::{write_json_atomic, JsonCacheKind};
use crate::snapshot_client::{
    ActivityHintResponse, RelayTokenAuthorizationRejected, SnapshotApiClient, UploadRefused,
};
use crate::snapshot_roots::folders;
use crate::snapshots::{SnapshotSource, SnapshotUploadPolicy};
use crate::upload_policy::owner_names::{in_path, saved_name};
use anyhow::{anyhow, Result};
use ottto_core::claude_account::{billing_identity_hash, CLAUDE_CLI_CONFIG_FILE_NAME};
use ottto_core::{compiled_release_version, FileClaudeConfigSlotSettingsStore};
use ottto_protocol::ClaudeConfigSlotCollectionStateV1;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// The upload record, in the footprint state folder.
const RECORD_FILE: &str = "memory_inventory.json";
/// At most one scan per 6 hours, whatever its outcome; a new destination or
/// turning names off gets one pass at once.
const SCAN_CEILING: Duration = Duration::from_secs(6 * 60 * 60);
/// An unchanged body is re-posted weekly, as the footprint witnesses are.
const REPOST_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Recent working folders resolved to a repository per pass.
const MAX_BINDING_CWDS: usize = 32;
/// Wall time after which no new cwd is resolved in a pass; later cwds wait
/// for the next pass. The cwd in flight finishes: at most five git children
/// with the footprint's 2 s timeout each, so a pass binds in at most ~20 s.
const BINDING_BUDGET: Duration = Duration::from_secs(10);
const RECORD_MAX_BYTES: u64 = 256 * 1024;
/// Claude Code's own config, which also holds its project history.
const OWNER_CONFIG_MAX_BYTES: u64 = 32 * 1024 * 1024;
const MANAGED_SETTINGS: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";
const STORE_SALT_DOMAIN: &[u8] = b"ottto-agent-memory-store-salt-v1\0";
/// The receiver's bound on config folders per body.
const MAX_CONFIG_ROOTS: usize = 64;

/// An account hash and an organization hash, both [`billing_identity_hash`].
type OwnerPair = (String, String);

/// Per support folder: a generation bumped when a Claude account is
/// forgotten, at logout and whenever the record is erased (Claude turned
/// off, dropped from the grant, or still paused at the periodic source
/// turn), and whether uninstall began (only process exit clears that). A pass started under an older generation, or once uninstall
/// began, mints, sends and writes nothing; it checks in the source erasure
/// turn before every write and right before the mint and the send.
static LIFECYCLE: Mutex<BTreeMap<PathBuf, (u64, bool)>> = Mutex::new(BTreeMap::new());

fn lifecycle(support_dir: &Path) -> (u64, bool) {
    LIFECYCLE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(support_dir)
        .copied()
        .unwrap_or_default()
}

/// Called in the source erasure turn, so a pass's check-then-write sees the
/// old or the new generation, never a write after the change.
fn advance_lifecycle(support_dir: &Path, uninstalling: bool, source: Option<SnapshotSource>) {
    task_worker::stop(support_dir, source);
    let mut lifecycle = LIFECYCLE.lock().unwrap_or_else(PoisonError::into_inner);
    let entry = lifecycle.entry(support_dir.to_path_buf()).or_default();
    entry.0 = entry.0.wrapping_add(1);
    entry.1 |= uninstalling;
}

/// Logout: a pass started before it sends and writes nothing.
pub(crate) fn end_passes(support_dir: &Path) {
    crate::snapshot_sync::with_source_erasure_turn(|| advance_lifecycle(support_dir, false, None));
}

/// Uninstall: from now on no pass in this process sends or writes, so none
/// recreates the support folder the uninstall removes.
pub(crate) fn fence_for_uninstall(support_dir: &Path) {
    crate::snapshot_sync::with_source_erasure_turn(|| advance_lifecycle(support_dir, true, None));
}

/// Forgetting a Claude account: a pass started with the old roster sends and
/// writes nothing, and the record drops that config folder now (its stores'
/// bindings when no other folder holds them, and the last body's digest);
/// the next harvest scans and sends the smaller body despite the ceiling. A
/// record that cannot be rewritten is deleted; if that fails too, the next
/// pass drops every folder the registry no longer lists. Missing, or once
/// uninstall began, nothing is written.
pub(crate) fn forget_root(support_dir: &Path, root_id: &str) {
    crate::snapshot_sync::with_source_erasure_turn(|| {
        advance_lifecycle(support_dir, false, Some(SnapshotSource::ClaudeCode));
        let path = record_path(support_dir);
        let absent = matches!(
            std::fs::symlink_metadata(&path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        );
        if absent || lifecycle(support_dir).1 {
            return;
        }
        let mut record = Record::load(&path);
        prune_roots(&mut record, |root| root != root_id);
        record.body_sha256.clear();
        record.posted_at = None;
        record.checked_at = None;
        if !record.save(&path) && erase_record(support_dir).is_err() {
            eprintln!("memory inventory record prune deferred to the next pass");
        }
    });
}

/// Keeps only the config folder ids `keep` accepts in each binding, and only
/// bindings some kept folder still holds. True when anything was dropped.
fn prune_roots(record: &mut Record, keep: impl Fn(&str) -> bool) -> bool {
    let before = record.bindings.clone();
    record.bindings.retain(|_, binding| {
        binding.roots.retain(|root| keep(root));
        !binding.roots.is_empty()
    });
    record.bindings != before
}

/// One footprint pass's inputs the arm reuses.
pub(super) struct Pass<'a> {
    pub(super) client: &'a SnapshotApiClient,
    pub(super) mint_relay_token: &'a dyn Fn() -> Result<String>,
    /// The local switches (kill switch, Claude source on) and the device the
    /// pass started with, read again before each write, right before the
    /// mint and right before the send.
    pub(super) eligible: &'a dyn Fn() -> bool,
    pub(super) support_dir: &'a Path,
    pub(super) identity: &'a str,
    pub(super) home: &'a Path,
    pub(super) machine_id: &'a str,
    pub(super) hint: &'a ActivityHintResponse,
    pub(super) policy: SnapshotUploadPolicy,
    /// The account takes this Mac's whole history, the record's repositories
    /// included.
    pub(super) whole_history: bool,
}

/// What one pass did; counts only (logged as `memory_inventory_metrics`).
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Outcome {
    pub(super) status: &'static str,
    roots: usize,
    stores: usize,
    notes: usize,
    body_bytes: usize,
    scan_ms: u128,
    bind_ms: u128,
    git_lookups: usize,
    tasks: TasksOutcome,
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
            "status={} roots={} stores={} notes={} body_bytes={} scan_ms={} bind_ms={} git_lookups={} tasks_status={} tasks={} tasks_body_bytes={}",
            self.status,
            self.roots,
            self.stores,
            self.notes,
            self.body_bytes,
            self.scan_ms,
            self.bind_ms,
            self.git_lookups,
            self.tasks.status,
            self.tasks.tasks,
            self.tasks.body_bytes
        )
    }
}

/// The arm, called once per footprint harvest with a fresh hint. Only the
/// working folders `account` takes link a store to a repository.
pub(super) fn harvest(
    pass: &Pass<'_>,
    projection: &CwdProjection,
    account: &super::PassAccount,
) -> Outcome {
    let now = SystemTime::now();
    run(
        pass,
        || registered_roots(pass.home),
        || projection.recent_cwds(now, |day| account.takes(day)),
        &verified_owners,
        now,
        Path::new(MANAGED_SETTINGS),
    )
}

/// `verified` gives each config folder's last verified owner (the daemon's
/// own proof of who is signed in there), read when the pair is set and again
/// right before the digest and the send.
fn run(
    pass: &Pass<'_>,
    roots: impl FnOnce() -> Result<Vec<RootSpec>>,
    cwds: impl FnOnce() -> BTreeMap<String, SystemTime>,
    verified: &dyn Fn() -> BTreeMap<String, OwnerPair>,
    now: SystemTime,
    managed_settings: &Path,
) -> Outcome {
    let mut tasks = None;
    let mut outcome = pass_steps(
        pass,
        roots,
        cwds,
        verified,
        now,
        managed_settings,
        &mut tasks,
    );
    // A pass that ended before the task part ran ends that part too.
    outcome.tasks = tasks.unwrap_or_else(|| TasksOutcome::status(outcome.status));
    outcome
}

fn task_consent(hint: &ActivityHintResponse) -> bool {
    hint.local_usage_reconciliation_enabled && hint.mcp_inventory_harvest_enabled
}

/// The shared steps (contract gate, ceiling, record), the task part, then
/// the memory part; `tasks` is set once the task part ran.
fn pass_steps(
    pass: &Pass<'_>,
    roots: impl FnOnce() -> Result<Vec<RootSpec>>,
    cwds: impl FnOnce() -> BTreeMap<String, SystemTime>,
    verified: &dyn Fn() -> BTreeMap<String, OwnerPair>,
    now: SystemTime,
    managed_settings: &Path,
    tasks: &mut Option<TasksOutcome>,
) -> Outcome {
    let memory_on = pass.hint.agent_memory_inventory_contract.as_deref() == Some(SCHEMA);
    let tasks_on = pass.hint.scheduled_task_inventory_contract.as_deref()
        == Some(scheduled_tasks::SCHEMA)
        && task_consent(pass.hint)
        && pass.hint.task_epoch.is_none();
    if !memory_on && !tasks_on {
        return Outcome::status("contract_off");
    }
    let generation = lifecycle(pass.support_dir).0;
    // The local switches, the device and any identity change in progress;
    // then logout, uninstall, a forgotten account or an erased record since
    // the pass began, read after those file reads so a change landing during
    // them still stops the pass.
    let stopped = || {
        let eligible = (pass.eligible)();
        if lifecycle(pass.support_dir) != (generation, false) {
            return Some("stopped");
        }
        (!eligible).then_some("paused")
    };
    let names_on = pass.hint.workspace_labels_explicit == Some(true) && pass.policy.names();
    let record_path = record_path(pass.support_dir);
    let mut record = Record::load(&record_path);
    let destination = sha256_hex(&[pass.identity]);
    let moved = record.checked_destination != destination;
    let tightened = record.checked_names_on && !names_on;
    if !moved && !tightened && within_ceiling(record.checked_at.as_deref(), now) {
        return Outcome::status("ceiling");
    }
    // The pass counts against the ceiling before it reads anything, whatever
    // follows (a restart, an unavailable registry, an unchanged body, a
    // refusal). With names off, no folder name is kept from here on. No
    // record, no pass: an unwritable state folder must not turn every
    // harvest into a scan and upload. Checked and saved in the source
    // erasure turn, so removing the Claude source never leaves a record and
    // a pass stopped by uninstall never recreates the folder. The salt
    // (created once, never sent; memory only) is read in a turn for that
    // reason: this one, or after the task part when both contracts are on.
    let load_salt = || {
        crate::context_file_counts::load_or_create_salt(pass.support_dir)
            .map(|local| store_salt(&local))
    };
    let mut salt = None;
    let refused = crate::snapshot_sync::with_source_erasure_turn(|| {
        if let Some(status) = stopped() {
            return Some(status);
        }
        record.checked_at = Some(rfc3339(now));
        record.checked_destination = destination.clone();
        record.checked_names_on = names_on;
        if !names_on {
            for binding in record.bindings.values_mut() {
                binding.display_name = None;
            }
        }
        if !record.save(&record_path) {
            return Some("record_unwritable");
        }
        if memory_on && !tasks_on {
            salt = load_salt();
        }
        None
    });
    if let Some(status) = refused {
        return Outcome::status(status);
    }
    let roster = memory_on.then(|| {
        crate::snapshot_roots::confirmed::Scope::capture(
            pass.support_dir,
            pass.home,
            SnapshotSource::ClaudeCode,
        )
        .map(crate::snapshot_roots::confirmed::Scope::sending)
    });
    *tasks = Some(if tasks_on {
        scheduled_tasks::run(
            pass,
            &mut record,
            &record_path,
            &destination,
            names_on,
            &stopped,
            now,
        )
    } else {
        TasksOutcome::status("contract_off")
    });
    if !memory_on {
        return Outcome::status("contract_off");
    }
    let Some(Ok(roster)) = roster else {
        return Outcome::status("registry_unavailable");
    };
    let registrations: Vec<_> = roster.registrations().collect();
    let has_folders = !registrations.is_empty();
    if has_folders && !pass.hint.agent_memory_inventory_folders {
        return Outcome::status("registry_unavailable");
    }
    if tasks_on {
        let refused = crate::snapshot_sync::with_source_erasure_turn(|| {
            if let Some(status) = stopped() {
                return Some(status);
            }
            salt = load_salt();
            None
        });
        if let Some(status) = refused {
            return Outcome::status(status);
        }
    }
    let Some(salt) = salt else {
        return Outcome::status("salt_unavailable");
    };
    let Ok(mut specs) = roots() else {
        return Outcome::status("registry_unavailable");
    };
    // Nothing from a stopped folder, also through a home linked into one.
    specs.retain(|spec| !roster.stops_root(&spec.dir));
    specs.extend(registrations.into_iter().map(|(row, readable)| RootSpec {
        root_id: row.id.clone(),
        kind: RootKind::CustomEnv,
        dir: row.path.clone(),
        config_in_home: false,
        unavailable: (!readable).then(|| {
            if row.require_missing().is_ok() {
                wire::SkipReason::Missing
            } else {
                wire::SkipReason::Unreadable
            }
        }),
    }));
    let count = specs.len();
    let specs = within_receiver_bounds(specs);
    if count != specs.len() && has_folders {
        return Outcome::status("registry_unavailable");
    }
    // A folder the registry no longer lists (forgotten while its prune could
    // not be written, or before a stop) leaves the record now, whatever the
    // upload's outcome.
    let registered: BTreeSet<&str> = specs.iter().map(|spec| spec.root_id.as_str()).collect();
    if prune_roots(&mut record, |root| registered.contains(root)) {
        let refused = crate::snapshot_sync::with_source_erasure_turn(|| {
            if let Some(status) = stopped() {
                return Some(status);
            }
            record.body_sha256.clear();
            (!record.save(&record_path)).then_some("record_unwritable")
        });
        if let Some(status) = refused {
            return Outcome::status(status);
        }
    }

    let started = Instant::now();
    let scan = scan::scan(
        &specs,
        pass.home,
        &LIMITS,
        managed_settings,
        names_on,
        pass.hint.agent_memory_inventory_auto_compact,
        pass.hint.agent_memory_inventory_folders,
    );
    let scan_ms = started.elapsed().as_millis();
    // Each admitted folder's own config file; none for a skipped folder.
    let home = pass
        .home
        .canonicalize()
        .unwrap_or_else(|_| pass.home.to_path_buf());
    let owner_configs: Vec<Option<PathBuf>> = specs
        .iter()
        .zip(&scan.roots)
        .map(|(spec, root)| owner_config(spec, root, &home))
        .collect();
    let pairs = proven_pairs(&specs, &owner_configs, &verified());
    let started = Instant::now();
    let keys: Vec<String> = scan
        .stores
        .iter()
        .map(|store| salted_store_id(&salt, &store.canonical_dir))
        .collect();
    let (evidence, git_lookups) = bind_from_cwds(cwds(), &specs, &scan);
    // The record's repositories are those of the last accepted upload: used for
    // the account it was accepted for, or one that takes the whole history.
    if record.destination != destination && !pass.whole_history {
        record.bindings.clear();
    }
    let bindings = merge_bindings(&keys, &evidence, &record.bindings, names_on);
    let bind_ms = started.elapsed().as_millis();

    let mut outcome = Outcome {
        status: "unchanged",
        roots: specs.len(),
        stores: scan.stores.len(),
        notes: scan
            .stores
            .iter()
            .map(|store| store.note_count as usize)
            .sum(),
        scan_ms,
        bind_ms,
        git_lookups,
        ..Outcome::default()
    };
    let scanned_at = rfc3339(now);
    let store_roots: Vec<Vec<String>> = scan
        .stores
        .iter()
        .map(|store| store.root_ids.clone())
        .collect();
    let ledger = ledger(&keys, &bindings, &store_roots, names_on);
    let mut body = match build_body(
        &specs,
        scan,
        &keys,
        &bindings,
        &pairs,
        names_on,
        pass.machine_id,
        &scanned_at,
    ) {
        Ok(body) => body,
        Err(_) => return Outcome::status("budget_exceeded"),
    };
    // A pair whose proof changed during the scan is left out, never
    // replaced: the next pass sends the new owner once it is proven.
    let pairs: Vec<Option<OwnerPair>> = pairs
        .into_iter()
        .zip(proven_pairs(&specs, &owner_configs, &verified()))
        .map(|(sent, current)| sent.filter(|sent| current.as_ref() == Some(sent)))
        .collect();
    for (row, pair) in body.config_roots.iter_mut().zip(&pairs) {
        if pair.is_none() {
            row.account_identifier_hash = None;
            row.organization_identifier_hash = None;
        }
    }
    let owners_unchanged = || {
        proven_pairs(&specs, &owner_configs, &verified())
            .iter()
            .zip(&pairs)
            .all(|(current, sent)| sent.is_none() || current == sent)
    };
    let Ok(digest) = wire::digest(&mut body) else {
        return Outcome::status("encode_failed");
    };
    if record.destination == destination
        && record.body_sha256 == digest
        && recent(record.posted_at.as_deref(), REPOST_AFTER, now)
    {
        return outcome;
    }
    let Ok(payload) = wire::encode(&body) else {
        return Outcome::status("encode_failed");
    };
    drop(body);
    outcome.body_bytes = payload.len();
    if let Some(status) = stopped() {
        outcome.status = status;
        return outcome;
    }
    let sending = || stopped().or_else(|| (!roster.current()).then_some("stopped"));
    outcome.status = match post(pass, &payload, &sending, &owners_unchanged) {
        // Only an accepted body settles the digest: after `older_scan` the
        // next pass (6 hours on) offers the current body again.
        Ok("uploaded") => {
            record.destination = destination;
            record.body_sha256 = digest;
            record.posted_at = Some(scanned_at);
            record.bindings = ledger;
            // A source removed, an account forgotten, a logout or an
            // uninstall during the upload: do not write the record back.
            crate::snapshot_sync::with_source_erasure_turn(|| {
                if stopped().is_none() {
                    record.save(&record_path);
                }
            });
            "uploaded"
        }
        Ok(status) => status,
        Err(error) if error.is::<UploadRefused>() => "source_disabled",
        Err(error)
            if error
                .downcast_ref::<RelayTokenAuthorizationRejected>()
                .is_some() =>
        {
            "unauthorized"
        }
        Err(error) => {
            eprintln!(
                "memory inventory upload skipped: {}",
                crate::snapshot_sync::safe_error(&error)
            );
            "failed"
        }
    };
    outcome
}

fn post(
    pass: &Pass<'_>,
    payload: &[u8],
    stopped: &dyn Fn() -> Option<&'static str>,
    owners_unchanged: &dyn Fn() -> bool,
) -> Result<&'static str> {
    let relay_token = (pass.mint_relay_token)()?;
    // The mint is a network call: an owner, the lifecycle, the local
    // switches or the device may have changed. The lifecycle is checked
    // last, right before the request starts.
    if !owners_unchanged() {
        return Ok("owner_changed");
    }
    if let Some(status) = stopped() {
        return Ok(status);
    }
    let response = crate::snapshot_sync::small_source_upload(SnapshotSource::ClaudeCode, || {
        pass.client
            .upload_agent_memory_inventory(&relay_token, payload)
    })?;
    let accepted = response.get("accepted").and_then(|value| value.as_bool());
    let reason = response.get("reason").and_then(|value| value.as_str());
    Ok(match (accepted, reason) {
        (Some(true), _) => "uploaded",
        (Some(false), Some("older_scan")) => "older_scan",
        _ => "not_accepted",
    })
}

/// The default config folder and every registered Claude slot, from the slot
/// registry (bounded read).
fn registered_roots(home: &Path) -> Result<Vec<RootSpec>> {
    roots_at(home, &Default::default())
}

fn roots_at(home: &Path, store: &FileClaudeConfigSlotSettingsStore) -> Result<Vec<RootSpec>> {
    let mut registered =
        folders::claude(home, store).map_err(|_| anyhow!("Claude slot registry unavailable"))?;
    // Only inventory groups managed folders ahead of external ones.
    registered.sort_by_key(|folder| folder.kind);
    Ok(registered
        .into_iter()
        .filter(|folder| root_id_shape(&folder.id))
        .map(|folder| RootSpec {
            root_id: folder.id,
            kind: folder.kind,
            dir: folder.dir,
            config_in_home: folder.kind == RootKind::Default,
            unavailable: None,
        })
        .collect())
}

/// Each registered folder's last verified owner, as the account collector
/// proved it (the slot's token owner; for the default folder, its proven
/// token owner): both hashes or none, and none for a folder whose current
/// login is proven to be another account.
fn verified_owners() -> BTreeMap<String, OwnerPair> {
    let Ok(status) = FileClaudeConfigSlotSettingsStore::default().load_bounded() else {
        return BTreeMap::new();
    };
    let status = crate::agent_status::annotate_claude_accounts_status(status);
    let hash = |value: &Option<String>| value.clone().filter(|hash| sha256_hex_shape(hash));
    std::iter::once(&status.default_slot)
        .chain(&status.managed_slots)
        .chain(&status.external_slots)
        .filter_map(|slot| {
            let collection = &slot.collection;
            if collection.state == ClaudeConfigSlotCollectionStateV1::IdentityMismatch {
                return None;
            }
            let pair = (
                hash(&collection.account_identifier_hash)?,
                hash(&collection.organization_identifier_hash)?,
            );
            Some((slot.slot_id.clone(), pair))
        })
        .collect()
}

/// At most the receiver's 64 config folders, each id once (the first kept).
/// The rest are left out of the body and counted in the log; the registry
/// holds far fewer.
fn within_receiver_bounds(specs: Vec<RootSpec>) -> Vec<RootSpec> {
    let found = specs.len();
    let mut seen = BTreeSet::new();
    let kept: Vec<RootSpec> = specs
        .into_iter()
        .filter(|spec| seen.insert(spec.root_id.clone()))
        .take(MAX_CONFIG_ROOTS)
        .collect();
    if kept.len() < found {
        eprintln!(
            "memory inventory config folders left out: {} (a repeated id, or past the receiver's {MAX_CONFIG_ROOTS})",
            found - kept.len()
        );
    }
    kept
}

/// An admitted folder's own config file, never followed through a link:
/// `<real folder>/.claude.json` for a custom folder, `~/.claude.json` for
/// the default one. None for a skipped folder.
fn owner_config(spec: &RootSpec, root: &scan::ScannedRoot, home: &Path) -> Option<PathBuf> {
    if spec.root_id.starts_with("folder_") || root.skipped.is_some() {
        return None;
    }
    let base = if spec.config_in_home {
        home
    } else {
        root.canonical.as_deref()?
    };
    Some(base.join(CLAUDE_CLI_CONFIG_FILE_NAME))
}

/// Per folder, the pair sent: its verified owner when its own config file
/// names that same owner now; otherwise none.
fn proven_pairs(
    specs: &[RootSpec],
    configs: &[Option<PathBuf>],
    verified: &BTreeMap<String, OwnerPair>,
) -> Vec<Option<OwnerPair>> {
    specs
        .iter()
        .zip(configs)
        .map(|(spec, config)| {
            let verified = verified.get(&spec.root_id)?;
            let current = owner_pair(config.as_deref()?)?;
            (current == *verified).then_some(current)
        })
        .collect()
}

/// The config file's owner: `oauthAccount.accountUuid` and
/// `organizationUuid`, hashed with [`billing_identity_hash`]. Both or
/// neither: a config naming only one, or only an email, gives no pair. The
/// file is read as a stream (only `oauthAccount` is kept), not through a
/// link, local, regular and at most [`OWNER_CONFIG_MAX_BYTES`].
fn owner_pair(config: &Path) -> Option<OwnerPair> {
    #[derive(Deserialize)]
    struct Config {
        #[serde(rename = "oauthAccount")]
        oauth_account: Option<OauthAccount>,
    }
    #[derive(Deserialize)]
    struct OauthAccount {
        #[serde(rename = "accountUuid")]
        account_uuid: Option<String>,
        #[serde(rename = "organizationUuid")]
        organization_uuid: Option<String>,
    }
    let file = scan::open_regular(config, false).ok().flatten()?;
    if file.metadata().ok()?.len() > OWNER_CONFIG_MAX_BYTES {
        return None;
    }
    let reader = std::io::BufReader::new(file.take(OWNER_CONFIG_MAX_BYTES));
    let account = serde_json::from_reader::<_, Config>(reader)
        .ok()?
        .oauth_account?;
    let hash = |kind, value: Option<String>| {
        billing_identity_hash("anthropic", kind, value.as_deref()?)
            .filter(|hash| sha256_hex_shape(hash))
    };
    Some((
        hash("account", account.account_uuid)?,
        hash("organization", account.organization_uuid)?,
    ))
}

pub(crate) fn sha256_hex_shape(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn root_id_shape(id: &str) -> bool {
    folders::valid_id(SnapshotSource::ClaudeCode, id)
}

#[derive(Clone, PartialEq, Eq)]
struct Binding {
    repository_hash: String,
    display_name: Option<String>,
}

/// Current cwd evidence: store position → its repository, or None when two
/// repositories resolve to one store. Resolves at most [`MAX_BINDING_CWDS`]
/// recent cwds, newest first, within [`BINDING_BUDGET`], through the snapshot
/// path's repository identity cache, and finds each repository's main
/// checkout once (two `git rev-parse` children with the footprint's timeout).
fn bind_from_cwds(
    cwds: BTreeMap<String, SystemTime>,
    specs: &[RootSpec],
    scan: &Scan,
) -> (BTreeMap<usize, Option<Binding>>, usize) {
    let positions = scan::store_positions(scan);
    let mut ordered: Vec<(String, SystemTime)> = cwds.into_iter().collect();
    ordered.sort_by_key(|(_, seen)| std::cmp::Reverse(*seen));
    ordered.truncate(MAX_BINDING_CWDS);
    let mut repositories = BTreeSet::new();
    let mut lookups = 0;
    let mut evidence: BTreeMap<usize, Option<Binding>> = BTreeMap::new();
    let started = Instant::now();
    for (cwd, _) in ordered {
        if started.elapsed() > BINDING_BUDGET {
            break;
        }
        let workspace = Path::new(&cwd);
        let identity = crate::snapshots::repository_identity_cached(workspace);
        let Some(repository_hash) = identity
            .repository_hash
            .filter(|hash| sha256_hex_shape(hash))
        else {
            continue;
        };
        if !repositories.insert(repository_hash.clone()) {
            continue;
        }
        lookups += 1;
        let Some(folder) = repository_main_checkout(workspace)
            .as_deref()
            .and_then(scan::claude_project_folder)
        else {
            continue;
        };
        for (spec, root) in specs.iter().zip(&scan.roots) {
            // Only roots whose stores were admitted; a skipped root's links
            // are not followed again.
            if root.skipped.is_some() {
                continue;
            }
            let candidate = spec.dir.join("projects").join(&folder).join("memory");
            let Some(&position) = candidate
                .canonicalize()
                .ok()
                .and_then(|dir| positions.get(dir.as_path()))
                .filter(|&&position| scan.stores[position].root_ids.contains(&spec.root_id))
            else {
                continue;
            };
            let binding = Binding {
                repository_hash: repository_hash.clone(),
                display_name: identity.repository_label.clone(),
            };
            match evidence.get(&position) {
                None => {
                    evidence.insert(position, Some(binding));
                }
                Some(Some(existing)) if existing.repository_hash != binding.repository_hash => {
                    evidence.insert(position, None);
                }
                Some(_) => {}
            }
        }
    }
    (evidence, lookups)
}

/// Each store's binding: current evidence first, else the record's last one.
fn merge_bindings(
    keys: &[String],
    evidence: &BTreeMap<usize, Option<Binding>>,
    ledger: &BTreeMap<String, LedgerBinding>,
    names_on: bool,
) -> Vec<Option<Binding>> {
    keys.iter()
        .enumerate()
        .map(|(position, key)| {
            let binding = match evidence.get(&position) {
                Some(current) => current.clone(),
                None => ledger.get(key).map(|kept| Binding {
                    repository_hash: kept.repository_hash.clone(),
                    display_name: kept.display_name.clone(),
                }),
            }?;
            let hash = Some(binding.repository_hash.as_str());
            Some(Binding {
                display_name: saved_name(binding.display_name, hash)
                    .filter(|_| names_on)
                    .and_then(|name| scan::checked(&name, 200)),
                ..binding
            })
        })
        .collect()
}

fn ledger(
    keys: &[String],
    bindings: &[Option<Binding>],
    store_roots: &[Vec<String>],
    names_on: bool,
) -> BTreeMap<String, LedgerBinding> {
    keys.iter()
        .zip(bindings)
        .zip(store_roots)
        .filter_map(|((key, binding), roots)| {
            let binding = binding.as_ref()?;
            Some((
                key.clone(),
                LedgerBinding {
                    repository_hash: binding.repository_hash.clone(),
                    display_name: binding.display_name.clone().filter(|_| names_on),
                    roots: roots.clone(),
                },
            ))
        })
        .collect()
}

/// A store's admitted folder and when its count began, for the note listing.
type StoreDir = (PathBuf, scan::DirId, SystemTime);

#[expect(clippy::too_many_arguments, reason = "8 args, one call site and tests")]
fn build_body(
    specs: &[RootSpec],
    mut scan: Scan,
    keys: &[String],
    bindings: &[Option<Binding>],
    pairs: &[Option<OwnerPair>],
    names_on: bool,
    machine_id: &str,
    scanned_at: &str,
) -> Result<Inventory> {
    // A folder with a name of the owner in its path is listed without it.
    let shown = |path: &Option<String>| path.clone().filter(|path| names_on && !in_path(path));
    let config_roots = specs
        .iter()
        .zip(&mut scan.roots)
        .zip(pairs)
        .map(|((spec, root), pair)| RootRow {
            root_id: spec.root_id.clone(),
            kind: spec.kind,
            path: shown(&root.home_relative),
            outside_home: root.outside_home,
            // Never for a skipped folder, whatever the caller passed.
            account_identifier_hash: pair
                .as_ref()
                .filter(|_| root.skipped.is_none())
                .map(|(account, _)| account.clone()),
            organization_identifier_hash: pair
                .as_ref()
                .filter(|_| root.skipped.is_none())
                .map(|(_, organization)| organization.clone()),
            auto_memory: root.auto_memory,
            auto_compact: root.auto_compact.take(),
            runtime_defaults: root.runtime_defaults.take(),
            last_session_day: root.last_session_day.take(),
            facts: Default::default(),
        })
        .collect();
    let skipped: Vec<Skipped> = specs
        .iter()
        .zip(&scan.roots)
        .filter_map(|(spec, root)| {
            Some(Skipped {
                root_id: spec.root_id.clone(),
                path: shown(&root.home_relative),
                reason: root.skipped?,
            })
        })
        .collect();
    let coverage = Coverage {
        config_roots_found: specs.len(),
        config_roots_scanned: scan
            .roots
            .iter()
            .filter(|root| root.skipped.is_none())
            .count(),
        skipped,
    };
    let mut stores: Vec<(StoreRow, StoreDir)> = scan
        .stores
        .into_iter()
        .zip(keys)
        .zip(bindings)
        .map(|((store, key), binding)| {
            let row = StoreRow {
                store_id: key.clone(),
                root_ids: store.root_ids,
                repository: binding.as_ref().map(|binding| RepositoryRow {
                    workspace_hash: binding.repository_hash.clone(),
                    display_name: binding.display_name.clone(),
                }),
                note_count: store.note_count,
                total_bytes: store.total_bytes,
                index: IndexRow {
                    modified_day: store.index_day.filter(|_| names_on),
                    ..store.index
                },
                notes: Vec::new(),
                notes_truncated: false,
                notes_withheld: (!names_on).then_some(store.note_count),
            };
            (row, (store.canonical_dir, store.dir_id, store.counted_at))
        })
        .collect();
    stores.sort_by(|left, right| left.0.store_id.cmp(&right.0.store_id));
    let (stores, dirs): (Vec<StoreRow>, Vec<StoreDir>) = stores.into_iter().unzip();
    let mut body = Inventory {
        schema: SCHEMA,
        scanned_at: scanned_at.to_string(),
        collector_version: compiled_release_version(),
        machine_id: machine_id.to_string(),
        names_withheld: !names_on,
        t3_idle_compaction: scan.t3_idle_compaction,
        coverage,
        config_roots,
        stores,
    };
    // Names off opens no note file; names on reads note heads only while
    // their rows still fit the budget.
    wire::fill_notes(
        &mut body,
        BODY_BUDGET_BYTES,
        |position: usize, take: &mut dyn FnMut(wire::NoteRow) -> bool| {
            names_on.then(|| {
                let (dir, dir_id, counted_at) = &dirs[position];
                scan::for_each_note(dir, *dir_id, &LIMITS, *counted_at, &scan.home, take)
            })
        },
    )?;
    // Optional facts never displace a note or prevent the ordinary body.
    if scan
        .roots
        .iter()
        .any(|root| root.facts != wire::FolderFacts::default())
    {
        for (row, root) in body.config_roots.iter_mut().zip(scan.roots) {
            row.facts = root.facts;
        }
        if !wire::encoded_len(&body).is_ok_and(|size| size <= BODY_BUDGET_BYTES) {
            for row in &mut body.config_roots {
                row.facts = Default::default();
            }
        }
    }
    Ok(body)
}

/// Derived, under its own domain, from the Mac's random local salt
/// ([`crate::context_file_counts::load_or_create_salt`]: created once,
/// owner-only, in the support folder, never sent or stored anywhere else).
fn store_salt(local_salt: &[u8; 32]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(STORE_SALT_DOMAIN);
    digest.update(local_salt);
    digest.finalize().into()
}

/// The store id (names on and off) and the record's key: 16 hex, stable per
/// Mac. Salted with a key that never leaves the Mac, so the id of a folder
/// path, which names the user, cannot be recomputed elsewhere.
fn salted_store_id(salt: &[u8; 32], dir: &Path) -> String {
    let mut digest = Sha256::new();
    digest.update(salt);
    digest.update(dir.as_os_str().as_encoded_bytes());
    format!("{:x}", digest.finalize())[..16].to_string()
}

fn rfc3339(time: SystemTime) -> String {
    OffsetDateTime::from(time)
        .replace_nanosecond(0)
        .unwrap_or_else(|_| OffsetDateTime::from(time))
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Removing the Claude source erases the record at once (user-triggered
/// erasures are immediate). Uninstall deletes it with the support folder.
/// Called in the source erasure turn: a pass started before the erasure
/// never writes the record back, even after the source is turned on again.
pub(crate) fn erase_record(support_dir: &Path) -> Result<()> {
    advance_lifecycle(support_dir, false, Some(SnapshotSource::ClaudeCode));
    match std::fs::remove_file(record_path(support_dir)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(anyhow!("erase memory inventory record: {}", error.kind())),
    }
}

fn record_path(support_dir: &Path) -> PathBuf {
    support_dir.join(STATE_DIR).join(RECORD_FILE)
}

/// The upload record. Hashes and ids only, except a repository's folder name
/// kept while names are on (it is what the upload shows). At most one entry
/// per uploaded store (≤ 200), with the config folder ids that held it, so
/// forgetting an account prunes it at once. A missing, oversized or
/// malformed record reads as empty: the next pass scans and uploads once.
#[derive(Default, PartialEq, Serialize, Deserialize)]
struct Record {
    /// The last pass that scanned: when, for which destination and names
    /// setting.
    #[serde(default)]
    checked_at: Option<String>,
    #[serde(default)]
    checked_destination: String,
    #[serde(default)]
    checked_names_on: bool,
    /// The last accepted upload.
    #[serde(default)]
    destination: String,
    #[serde(default)]
    body_sha256: String,
    #[serde(default)]
    posted_at: Option<String>,
    #[serde(default)]
    bindings: BTreeMap<String, LedgerBinding>,
    /// The last accepted scheduled task list.
    #[serde(default)]
    tasks_destination: String,
    #[serde(default)]
    tasks_body_sha256: String,
    #[serde(default)]
    tasks_posted_at: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct LedgerBinding {
    repository_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    /// The config folder ids (slot ids or `default`) that held the store.
    #[serde(default)]
    roots: Vec<String>,
}

impl Record {
    /// Missing, unreadable, oversized or invalid reads as empty.
    fn load(path: &Path) -> Self {
        Self::read(path).unwrap_or_default()
    }

    /// The record on disk, or None when it cannot be read or is invalid.
    fn read(path: &Path) -> Option<Self> {
        let read = || -> Option<Self> {
            let mut bytes = Vec::new();
            scan::open_regular(path, false)
                .ok()
                .flatten()?
                .take(RECORD_MAX_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > RECORD_MAX_BYTES {
                return None;
            }
            let record: Self = serde_json::from_slice(&bytes).ok()?;
            let digest = |value: &str| value.is_empty() || sha256_hex_shape(value);
            let valid = digest(&record.checked_destination)
                && digest(&record.destination)
                && digest(&record.body_sha256)
                && digest(&record.tasks_destination)
                && digest(&record.tasks_body_sha256)
                && record.bindings.len() <= LIMITS.stores
                && record.bindings.iter().all(|(key, binding)| {
                    key.len() == 16
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        && sha256_hex_shape(&binding.repository_hash)
                        && binding.roots.len() <= MAX_CONFIG_ROOTS
                        && binding.roots.iter().all(|root| root_id_shape(root))
                });
            valid.then_some(record)
        };
        read()
    }

    /// Writes the record and reads it back: true only when that read
    /// succeeds and returns this record, so a write that failed over a
    /// record that cannot be read never counts as landed.
    fn save(&self, path: &Path) -> bool {
        write_json_atomic(path, self, JsonCacheKind::ContextFootprint);
        Self::read(path).as_ref() == Some(self)
    }
}

/// The last pass is within the ceiling, either way: a clock set back by less
/// than the ceiling does not allow an early pass (a larger jump does, once).
fn within_ceiling(at: Option<&str>, now: SystemTime) -> bool {
    let Some(at) = at.and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()) else {
        return false;
    };
    (OffsetDateTime::from(now) - at).unsigned_abs() < SCAN_CEILING
}

fn recent(at: Option<&str>, window: Duration, now: SystemTime) -> bool {
    let Some(at) = at.and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()) else {
        return false;
    };
    let age = OffsetDateTime::from(now) - at;
    age >= time::Duration::ZERO && age < window
}
