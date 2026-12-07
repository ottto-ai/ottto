//! Claude Code auto memory inventory (`agent_memory_inventory.v1`): the Claude
//! arm of the context-footprint thread. At most every 6 hours it scans the
//! memory folders of every registered Claude config folder and posts the
//! filtered body when it differs from the last accepted one (or weekly).
//!
//! It adds no thread, timer, uploader or state store: the thread, its cadence,
//! the kill switches, the org opt-out, the Claude relay token, the source
//! backoff and the names policy are the footprint harvest's. Its one file,
//! [`RECORD_FILE`] in the footprint state folder, holds the last accepted
//! body's digest and times and each store's last repository binding, keyed by
//! a device-salted store id. Nothing stays resident between passes.

mod scan;
#[cfg(test)]
mod tests;
mod wire;

use self::scan::{RootSpec, Scan, LIMITS};
use self::wire::{
    Coverage, IndexRow, Inventory, RepositoryRow, RootKind, RootRow, Skipped, StoreRow,
    BODY_BUDGET_BYTES, SCHEMA,
};
use super::{repository_main_checkout, safe_text, sha256_hex, CwdProjection, STATE_DIR};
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
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// The upload record, in the footprint state folder.
pub(crate) const RECORD_FILE: &str = "memory_inventory.json";
/// At most one upload attempt per 6 hours (Ron, 2026-12-05).
const UPLOAD_CEILING: Duration = Duration::from_secs(6 * 60 * 60);
/// An unchanged body is re-posted weekly, as the footprint witnesses are.
const REPOST_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Recent working folders resolved to a repository per pass.
const MAX_BINDING_CWDS: usize = 32;
const RECORD_MAX_BYTES: u64 = 256 * 1024;
const MANAGED_SETTINGS: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";
const STORE_ID_DOMAIN: &str = "agent-memory-store-v1";
const STORE_SALT_DOMAIN: &[u8] = b"ottto-agent-memory-store-salt-v1\0";

/// One footprint pass's inputs the arm reuses.
pub(super) struct Pass<'a> {
    pub(super) client: &'a SnapshotApiClient,
    pub(super) mint_relay_token: &'a dyn Fn() -> Result<String>,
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
    let same_destination = record.destination == destination;
    let tightened = record.names_on && !names_on;
    if same_destination && !tightened && record.within(UPLOAD_CEILING, now) {
        return Outcome::status("ceiling");
    }
    let Ok(specs) = roots() else {
        return Outcome::status("registry_unavailable");
    };

    let started = Instant::now();
    let scan = scan::scan(&specs, pass.home, names_on, &LIMITS, managed_settings);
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
    let body = match build_body(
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
    let (Ok(digest), Ok(payload)) = (wire::digest(&body), serde_json::to_value(&body)) else {
        return Outcome::status("encode_failed");
    };
    outcome.body_bytes = wire::encoded_len(&body).unwrap_or(0);
    if same_destination && record.body_sha256 == digest && record.posted_within(REPOST_AFTER, now) {
        return outcome;
    }

    record.attempted_at = Some(rfc3339(now));
    record.save(&record_path);
    outcome.status = match post(pass, &payload) {
        Ok(status) => {
            if matches!(status, "uploaded" | "older_scan") {
                record = Record {
                    destination,
                    body_sha256: digest,
                    posted_at: Some(scanned_at.clone()),
                    attempted_at: Some(scanned_at),
                    names_on,
                    bindings: ledger(&keys, &bindings, names_on),
                };
                record.save(&record_path);
            }
            status
        }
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

fn post(pass: &Pass<'_>, payload: &serde_json::Value) -> Result<&'static str> {
    let relay_token = (pass.mint_relay_token)()?;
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
/// registry; account hashes only while the slot's owner proof is fresh.
fn registered_roots(home: &Path) -> Result<Vec<RootSpec>> {
    let status = FileClaudeConfigSlotSettingsStore::default()
        .load()
        .map_err(|_| anyhow!("Claude slot registry unavailable"))?;
    let status = crate::agent_status::annotate_claude_accounts_status(status);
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
            let proven = slot.collection.state == ClaudeConfigSlotCollectionStateV1::Fresh;
            let hashes = proven
                .then(|| {
                    Some((
                        slot.collection.account_identifier_hash.clone()?,
                        slot.collection.organization_identifier_hash.clone()?,
                    ))
                })
                .flatten();
            RootSpec {
                root_id: slot.slot_id.clone(),
                kind,
                dir: slot
                    .config_dir
                    .as_ref()
                    .map_or_else(|| home.join(".claude"), PathBuf::from),
                account_identifier_hash: hashes.as_ref().map(|(account, _)| account.clone()),
                organization_identifier_hash: hashes.map(|(_, organization)| organization),
            }
        })
        .collect())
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
/// recent cwds, newest first, through the snapshot path's repository identity
/// cache, and finds each repository's main checkout once (two `git rev-parse`
/// children with the footprint's timeout).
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
    for (cwd, _) in ordered {
        let workspace = Path::new(&cwd);
        let identity = crate::snapshots::repository_identity_cached(workspace);
        let Some(repository_hash) = identity.repository_hash else {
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
        for spec in specs {
            let candidate = spec.dir.join("projects").join(&folder).join("memory");
            let Some(&position) = candidate
                .canonicalize()
                .ok()
                .and_then(|dir| positions.get(dir.as_path()))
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
                    .and_then(|name| safe_text(&name, 200)),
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
            outside_home: root.home_relative.is_none(),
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
    let mut stores: Vec<(StoreRow, Vec<wire::NoteRow>)> = scan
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
                notes_truncated: store.rows_dropped,
                notes_withheld: (!names_on).then_some(store.note_count),
            };
            (row, store.notes)
        })
        .collect();
    stores.sort_by(|left, right| left.0.store_id.cmp(&right.0.store_id));
    let (stores, rows): (Vec<StoreRow>, Vec<Vec<wire::NoteRow>>) = stores.into_iter().unzip();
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
    wire::fill_notes(&mut body, rows, BODY_BUDGET_BYTES)?;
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
/// per uploaded store (≤ 200). A missing or unreadable record reads as empty:
/// the next pass scans and uploads once.
#[derive(Default, Serialize, Deserialize)]
struct Record {
    #[serde(default)]
    destination: String,
    #[serde(default)]
    body_sha256: String,
    #[serde(default)]
    posted_at: Option<String>,
    #[serde(default)]
    attempted_at: Option<String>,
    #[serde(default)]
    names_on: bool,
    #[serde(default)]
    bindings: BTreeMap<String, LedgerBinding>,
}

#[derive(Clone, Serialize, Deserialize)]
struct LedgerBinding {
    repository_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
}

impl Record {
    fn load(path: &Path) -> Self {
        let read = || -> Option<Self> {
            let mut bytes = Vec::new();
            fs::File::open(path)
                .ok()?
                .take(RECORD_MAX_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > RECORD_MAX_BYTES {
                return None;
            }
            let record: Self = serde_json::from_slice(&bytes).ok()?;
            let valid = record.bindings.len() <= LIMITS.stores
                && record.bindings.iter().all(|(key, binding)| {
                    key.len() == 16
                        && key.bytes().all(|b| b.is_ascii_hexdigit())
                        && !binding.repository_hash.is_empty()
                        && binding.repository_hash.len() <= 128
                });
            valid.then_some(record)
        };
        read().unwrap_or_default()
    }

    fn save(&self, path: &Path) {
        write_json_atomic(path, self, JsonCacheKind::ContextFootprint);
    }

    fn within(&self, window: Duration, now: SystemTime) -> bool {
        [&self.posted_at, &self.attempted_at]
            .into_iter()
            .any(|at| recent(at.as_deref(), window, now))
    }

    fn posted_within(&self, window: Duration, now: SystemTime) -> bool {
        recent(self.posted_at.as_deref(), window, now)
    }
}

fn recent(at: Option<&str>, window: Duration, now: SystemTime) -> bool {
    let Some(at) = at.and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()) else {
        return false;
    };
    let age = OffsetDateTime::from(now) - at;
    age >= time::Duration::ZERO && age < window
}
