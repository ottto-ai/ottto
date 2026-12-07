//! Claude Code auto memory inventory (`agent_memory_inventory.v1`): the Claude
//! arm of the context-footprint thread. At most every 6 hours it scans the
//! memory folders of every registered Claude config folder and posts the
//! filtered body when it differs from the last accepted one (or weekly).
//!
//! It adds no thread, timer, uploader or state store: the thread, its cadence,
//! the kill switches, the org opt-out, the Claude relay token and the names
//! policy are the footprint harvest's. Its one file, [`RECORD_FILE`] in the
//! footprint state folder, holds when the last pass ran and for which
//! destination and names setting, the last accepted body's digest and time,
//! and each store's last repository binding, keyed by a device-salted store
//! id. Nothing stays resident between passes.

mod scan;
#[cfg(test)]
mod tests;
mod wire;

use self::scan::{RootSpec, Scan, LIMITS};
use self::wire::{
    Coverage, IndexRow, Inventory, RepositoryRow, RootKind, RootRow, Skipped, StoreRow,
    BODY_BUDGET_BYTES, SCHEMA,
};
use super::{repository_main_checkout, sha256_hex, CwdProjection, STATE_DIR};
use crate::locked_state_dir::{write_json_atomic, JsonCacheKind};
use crate::snapshot_client::{
    ActivityHintResponse, RelayTokenAuthorizationRejected, SnapshotApiClient, UploadRefused,
};
use crate::snapshots::{SnapshotSource, SnapshotUploadPolicy};
use anyhow::{anyhow, Result};
use ottto_core::{compiled_release_version, FileClaudeConfigSlotSettingsStore};
use ottto_protocol::{ClaudeConfigSlotCollectionStateV1, ClaudeConfigSlotOwnership};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// The upload record, in the footprint state folder.
pub(crate) const RECORD_FILE: &str = "memory_inventory.json";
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
/// A slot's account hashes are sent only while its owner proof is this recent.
const OWNER_PROOF_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const RECORD_MAX_BYTES: u64 = 256 * 1024;
const OWNER_PROOFS_MAX_BYTES: u64 = 4 * 1024 * 1024;
const MANAGED_SETTINGS: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";
const STORE_ID_DOMAIN: &str = "agent-memory-store-v1";
const STORE_SALT_DOMAIN: &[u8] = b"ottto-agent-memory-store-salt-v1\0";

/// One footprint pass's inputs the arm reuses.
pub(super) struct Pass<'a> {
    pub(super) client: &'a SnapshotApiClient,
    pub(super) mint_relay_token: &'a dyn Fn() -> Result<String>,
    /// The local switches (kill switch, Claude source on), read again right
    /// before the scan and before the upload.
    pub(super) eligible: &'a dyn Fn() -> bool,
    pub(super) support_dir: &'a Path,
    pub(super) identity: &'a str,
    pub(super) home: &'a Path,
    pub(super) machine_id: &'a str,
    pub(super) device_secret: &'a str,
    pub(super) hint: &'a ActivityHintResponse,
    pub(super) policy: SnapshotUploadPolicy,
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
            "status={} roots={} stores={} notes={} body_bytes={} scan_ms={} bind_ms={} git_lookups={}",
            self.status,
            self.roots,
            self.stores,
            self.notes,
            self.body_bytes,
            self.scan_ms,
            self.bind_ms,
            self.git_lookups
        )
    }
}

/// The arm, called once per footprint harvest with a fresh hint.
pub(super) fn harvest(pass: &Pass<'_>, projection: &CwdProjection) -> Outcome {
    let now = SystemTime::now();
    run(
        pass,
        || registered_roots(pass.home),
        || projection.recent_cwds(now),
        now,
        Path::new(MANAGED_SETTINGS),
    )
}

fn run(
    pass: &Pass<'_>,
    roots: impl FnOnce() -> Result<Vec<RootSpec>>,
    cwds: impl FnOnce() -> BTreeMap<String, SystemTime>,
    now: SystemTime,
    managed_settings: &Path,
) -> Outcome {
    if pass.hint.agent_memory_inventory_contract.as_deref() != Some(SCHEMA) {
        return Outcome::status("contract_off");
    }
    let names_on = pass.hint.workspace_labels_explicit == Some(true) && pass.policy.names();
    let record_path = record_path(pass.support_dir);
    let mut record = Record::load(&record_path);
    let destination = sha256_hex(&[pass.identity]);
    let moved = record.checked_destination != destination;
    let tightened = record.checked_names_on && !names_on;
    if !moved && !tightened && within_ceiling(record.checked_at.as_deref(), now) {
        return Outcome::status("ceiling");
    }
    if !(pass.eligible)() {
        return Outcome::status("paused");
    }
    // The pass counts against the ceiling before it reads anything, whatever
    // follows (a restart, an unavailable registry, an unchanged body, a
    // refusal). With names off, no folder name is kept from here on. No
    // record, no pass: an unwritable state folder must not turn every
    // harvest into a scan and upload.
    record.checked_at = Some(rfc3339(now));
    record.checked_destination = destination.clone();
    record.checked_names_on = names_on;
    if !names_on {
        for binding in record.bindings.values_mut() {
            binding.display_name = None;
        }
    }
    if !record.save(&record_path) {
        return Outcome::status("record_unwritable");
    }
    let Ok(specs) = roots() else {
        return Outcome::status("registry_unavailable");
    };

    let started = Instant::now();
    let scan = scan::scan(&specs, pass.home, &LIMITS, managed_settings);
    let scan_ms = started.elapsed().as_millis();
    let started = Instant::now();
    let salt = store_salt(pass.device_secret);
    let keys: Vec<String> = scan
        .stores
        .iter()
        .map(|store| salted_store_id(&salt, &store.canonical_dir))
        .collect();
    let (evidence, git_lookups) = bind_from_cwds(cwds(), &specs, &scan);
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
    let ledger = ledger(&keys, &bindings, names_on);
    let mut body = match build_body(
        &specs,
        scan,
        &keys,
        &bindings,
        names_on,
        pass.machine_id,
        &scanned_at,
    ) {
        Ok(body) => body,
        Err(_) => return Outcome::status("budget_exceeded"),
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
    if !(pass.eligible)() {
        outcome.status = "paused";
        return outcome;
    }
    outcome.status = match post(pass, &payload) {
        // Only an accepted body settles the digest: after `older_scan` the
        // next pass (6 hours on) offers the current body again.
        Ok("uploaded") => {
            record.destination = destination;
            record.body_sha256 = digest;
            record.posted_at = Some(scanned_at);
            record.bindings = ledger;
            record.save(&record_path);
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

fn post(pass: &Pass<'_>, payload: &[u8]) -> Result<&'static str> {
    let relay_token = (pass.mint_relay_token)()?;
    // The mint is a network call: the local switches may have changed.
    if !(pass.eligible)() {
        return Ok("paused");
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
/// registry (bounded read); a slot's account hashes only while its owner
/// proof is fresh and recent, each a SHA-256 hex.
fn registered_roots(home: &Path) -> Result<Vec<RootSpec>> {
    let status = FileClaudeConfigSlotSettingsStore::default()
        .load_bounded()
        .map_err(|_| anyhow!("Claude slot registry unavailable"))?;
    // Owner proofs come from agent status's file; one that is not a small
    // regular file is not read (no account hashes are sent).
    let status = if crate::agent_status::claude_slot_collection_state_within(OWNER_PROOFS_MAX_BYTES)
    {
        crate::agent_status::annotate_claude_accounts_status(status)
    } else {
        status
    };
    let now = SystemTime::now();
    let default = std::iter::once((&status.default_slot, RootKind::Default));
    let registered = status
        .managed_slots
        .iter()
        .chain(&status.external_slots)
        .map(|slot| {
            let kind = match slot.ownership {
                ClaudeConfigSlotOwnership::Managed => RootKind::OtttoSlot,
                ClaudeConfigSlotOwnership::External => RootKind::CustomEnv,
            };
            (slot, kind)
        });
    Ok(default
        .chain(registered)
        .filter(|(slot, _)| root_id_shape(&slot.slot_id))
        .map(|(slot, kind)| {
            let collection = &slot.collection;
            let proven = collection.state == ClaudeConfigSlotCollectionStateV1::Fresh
                && recent(collection.observed_at.as_deref(), OWNER_PROOF_MAX_AGE, now);
            let hash = |value: &Option<String>| {
                value
                    .clone()
                    .filter(|value| proven && sha256_hex_shape(value))
            };
            RootSpec {
                root_id: slot.slot_id.clone(),
                kind,
                dir: slot
                    .config_dir
                    .as_ref()
                    .map_or_else(|| home.join(".claude"), PathBuf::from),
                account_identifier_hash: hash(&collection.account_identifier_hash),
                organization_identifier_hash: hash(&collection.organization_identifier_hash),
            }
        })
        .collect())
}

fn sha256_hex_shape(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn root_id_shape(id: &str) -> bool {
    id == "default"
        || id.strip_prefix("claude_slot_").is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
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
            Some(Binding {
                display_name: binding
                    .display_name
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
    names_on: bool,
) -> BTreeMap<String, LedgerBinding> {
    keys.iter()
        .zip(bindings)
        .filter_map(|(key, binding)| {
            let binding = binding.as_ref()?;
            Some((
                key.clone(),
                LedgerBinding {
                    repository_hash: binding.repository_hash.clone(),
                    display_name: binding.display_name.clone().filter(|_| names_on),
                },
            ))
        })
        .collect()
}

fn build_body(
    specs: &[RootSpec],
    scan: Scan,
    keys: &[String],
    bindings: &[Option<Binding>],
    names_on: bool,
    machine_id: &str,
    scanned_at: &str,
) -> Result<Inventory> {
    let shown = |path: &Option<String>| path.clone().filter(|_| names_on);
    let config_roots = specs
        .iter()
        .zip(&scan.roots)
        .map(|(spec, root)| RootRow {
            root_id: spec.root_id.clone(),
            kind: spec.kind,
            path: shown(&root.home_relative),
            outside_home: root.outside_home,
            account_identifier_hash: spec.account_identifier_hash.clone(),
            organization_identifier_hash: spec.organization_identifier_hash.clone(),
            auto_memory: root.auto_memory,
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
    let mut stores: Vec<(StoreRow, PathBuf)> = scan
        .stores
        .into_iter()
        .zip(keys)
        .zip(bindings)
        .map(|((store, key), binding)| {
            let store_id = if names_on {
                public_store_id(&store.canonical_dir)
            } else {
                key.clone()
            };
            let row = StoreRow {
                store_id,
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
            (row, store.canonical_dir)
        })
        .collect();
    stores.sort_by(|left, right| left.0.store_id.cmp(&right.0.store_id));
    let (stores, dirs): (Vec<StoreRow>, Vec<PathBuf>) = stores.into_iter().unzip();
    let mut body = Inventory {
        schema: SCHEMA,
        scanned_at: scanned_at.to_string(),
        collector_version: compiled_release_version(),
        machine_id: machine_id.to_string(),
        names_withheld: !names_on,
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
            names_on.then(|| scan::for_each_note(&dirs[position], &LIMITS, take))
        },
    )?;
    Ok(body)
}

/// Names-on store id: 16 hex of the unsalted folder hash.
fn public_store_id(dir: &Path) -> String {
    sha256_hex(&[STORE_ID_DOMAIN, dir.to_string_lossy().as_ref()])[..16].to_string()
}

/// Derived from the device secret, which never leaves the Mac; nothing new
/// is stored.
fn store_salt(device_secret: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(STORE_SALT_DOMAIN);
    digest.update(device_secret.as_bytes());
    digest.finalize().into()
}

/// Names-off store id and the record's key: 16 hex, stable per Mac.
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

fn record_path(support_dir: &Path) -> PathBuf {
    support_dir.join(STATE_DIR).join(RECORD_FILE)
}

/// The upload record. Hashes and ids only, except a repository's folder name
/// kept while names are on (it is what the upload shows). At most one entry
/// per uploaded store (≤ 200). A missing, oversized or malformed record reads
/// as empty: the next pass scans and uploads once.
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
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct LedgerBinding {
    repository_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
}

impl Record {
    fn load(path: &Path) -> Self {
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
                && record.bindings.len() <= LIMITS.stores
                && record.bindings.iter().all(|(key, binding)| {
                    key.len() == 16
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        && sha256_hex_shape(&binding.repository_hash)
                });
            valid.then_some(record)
        };
        read().unwrap_or_default()
    }

    /// Writes the record and reads it back: false when it did not land.
    fn save(&self, path: &Path) -> bool {
        write_json_atomic(path, self, JsonCacheKind::ContextFootprint);
        Self::load(path) == *self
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
