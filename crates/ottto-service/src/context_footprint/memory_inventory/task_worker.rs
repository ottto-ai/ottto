//! Live task permissions and positive matches for the footprint thread.

use super::scheduled_tasks::{post, read, send_list, SCHEMA};
use super::{lifecycle, record_path, rfc3339, Record, BODY_BUDGET_BYTES, SCAN_CEILING};
use crate::context_footprint::{local_harvest_disabled, FootprintInputs, PassAccount};
use crate::external_scheduler_attribution::matched_timers;
use crate::session_attribution::attribution_key;
use crate::snapshot_client::{
    load_snapshot_device_credentials, ActivityHintResponse, SnapshotApiClient,
};
use crate::snapshot_sync::{snapshot_api_base_url, snapshot_machine_id};
use crate::snapshots::{SnapshotItem, SnapshotSource as Source, SnapshotUploadPolicy};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};
use zeroize::Zeroizing;

#[derive(PartialEq)]
struct Scope {
    source: Source,
    machine: String,
    binding: [u8; 32],
    account: [u8; 32],
    key_hash: String,
    epoch: i64,
    names: bool,
    launchd: bool,
    list: bool,
}

// Only the ordinary scan and queued work need a key. An idle slot holds no key.
#[derive(Clone)]
pub(crate) struct Grant(Arc<Scope>, Zeroizing<Vec<u8>>);

#[derive(Default)]
struct Slot {
    since: Option<Instant>,
    current: Option<Arc<Scope>>,
    due: Option<Instant>,
    pending: Option<Grant>,
    work: (bool, BTreeSet<String>),
}

static SLOTS: Mutex<BTreeMap<PathBuf, [Slot; Source::COUNT]>> = Mutex::new(BTreeMap::new());

pub(crate) fn stop(dir: &Path, source: Option<Source>) {
    if let Ok(mut slots) = SLOTS.lock() {
        for s in Source::ALL {
            if source.is_none() || source == Some(s) {
                let slot = &mut slots.entry(dir.into()).or_default()[s.slot()];
                *slot = Slot::default();
                slot.since = Some(Instant::now());
            }
        }
    }
}

pub(crate) fn observe(
    inputs: &FootprintInputs,
    dir: &Path,
    source: Source,
    hint: &ActivityHintResponse,
    owner: (&str, [u8; 32]),
    issued: Instant,
    binding: impl FnOnce() -> [u8; 32],
) -> Option<Grant> {
    let (machine, account) = owner;
    let policy = SnapshotUploadPolicy::from_hint(hint);
    let names = policy.names()
        && policy.private_labels()
        && hint.workspace_labels_explicit == Some(true)
        && hint.session_attribution_scheduler_labels;
    let list = source == Source::ClaudeCode
        && hint.scheduled_task_inventory_contract.as_deref() == Some(SCHEMA);
    let launchd = names
        && hint.launchd_schedule
        && (source != Source::ClaudeCode || hint.entrypoint_inherited_supported);
    let enabled = (list || launchd)
        && hint.source == source.api_slug()
        && super::task_consent(hint)
        && hint.backfill_window_days > 0
        && (1..=128).contains(&machine.chars().count());
    let allowed = enabled && hint.session_attribution_enabled && hint.task_epoch.is_some();
    let raw = hint.session_attribution_hmac_key.as_deref();
    let version = hint.session_attribution_hmac_key_version.as_deref();
    let Some(key) = attribution_key(allowed, raw, version) else {
        stop(dir, Some(source));
        return None;
    };
    let scope = Scope {
        source,
        machine: machine.into(),
        binding: binding(),
        account,
        key_hash: crate::hex::sha256_lower(&key),
        epoch: hint.task_epoch?,
        names,
        launchd,
        list,
    };
    let mut slots = SLOTS.lock().ok()?;
    let slot = &mut slots.entry(dir.into()).or_default()[source.slot()];
    if slot.since.is_some_and(|at| at > issued) {
        return None;
    }
    if slot.current.as_deref() != Some(&scope) {
        *slot = Slot::default();
    }
    slot.since = Some(issued);
    let current = slot.current.get_or_insert_with(|| Arc::new(scope));
    let grant = Grant(current.clone(), key);
    if list && slot.due.is_none_or(|due| issued >= due) {
        slot.due = Some(issued + SCAN_CEILING);
        slot.pending = Some(grant.clone());
        slot.work.0 = true;
        inputs.0.lock().ok()?.1 = true;
        inputs.1.notify_one();
    }
    launchd.then_some(grant)
}

impl Grant {
    fn active(&self, slot: &Slot) -> bool {
        slot.current
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, &self.0))
    }

    pub(crate) fn offer<'a>(
        self,
        inputs: &FootprintInputs,
        dir: &Path,
        items: impl IntoIterator<Item = &'a SnapshotItem>,
    ) {
        let source = self.0.source;
        let ids = items
            .into_iter()
            .filter_map(|item| matched_id(source, item));
        let ids: BTreeSet<_> = ids.map(str::to_owned).collect();
        if let (Ok(mut slots), Ok(mut ready)) = (SLOTS.try_lock(), inputs.0.try_lock()) {
            let slot = &mut slots.entry(dir.into()).or_default()[source.slot()];
            if self.active(slot) && !ids.is_empty() {
                slot.work.1.extend(ids);
                slot.pending = Some(self);
                ready.1 = true;
                inputs.1.notify_one();
            }
        }
    }

    fn run(
        self,
        daemon: &crate::LocalDaemon,
        home: &Path,
        dir: &Path,
        (list, ids): (bool, BTreeSet<String>),
    ) -> anyhow::Result<()> {
        let scope = &self.0;
        let source = scope.source;
        let (device, secret) = load_snapshot_device_credentials()?;
        let account = PassAccount::begin(&device, dir);
        let client = SnapshotApiClient::new(snapshot_api_base_url()?);
        let stopped = || {
            let ok = !local_harvest_disabled(dir)
                && account.may_send(dir, source)
                && daemon.snapshot_scan_account_witness().ok() == Some(scope.account)
                && snapshot_machine_id(&device).ok().flatten().as_ref() == Some(&scope.machine)
                && snapshot_api_base_url().is_ok_and(|url| client.matches_api_base(&url))
                && client.relay_auth_binding(&device, &secret, source) == scope.binding
                && !lifecycle(dir).1
                && SLOTS
                    .lock()
                    .is_ok_and(|slots| self.active(&slots[dir][source.slot()]));
            (!ok).then_some("stopped")
        };
        let mint = || client.issue_relay_token(&device, &secret, source);
        let send = |bytes: &[u8], kind| post(&client, &mint, bytes, &stopped, kind);
        if list && stopped().is_none() {
            let path = record_path(dir);
            let mut record = Record::load(&path);
            let dest = crate::hex::sha256_lower(&scope.binding);
            let now = SystemTime::now();
            let key = Some(self.1.as_slice());
            let body = read(home, scope.names, key, &scope.machine, &rfc3339(now));
            let upload = |bytes: &[u8]| send(bytes, None);
            let list = (body, Some(scope.epoch));
            send_list(list, &mut record, &path, &dest, &upload, &stopped, now);
        }
        let user = home.join("Library/LaunchAgents");
        let dirs = [user.as_path(), Path::new("/Library/LaunchAgents")];
        if !ids.is_empty()
            && stopped().is_none()
            && let Some(rows) = matched_timers(dirs, &self.1, &ids, &rfc3339(SystemTime::now()))
        {
            let upload = |bytes: &[u8]| send(bytes, Some(source));
            send_timers(scope, &rows, &upload)?;
        }
        Ok(())
    }
}

pub(crate) fn drain(daemon: &crate::LocalDaemon, home: &Path, dir: &Path) {
    for source in Source::ALL {
        let work = SLOTS.lock().ok().and_then(|mut slots| {
            let slot = &mut slots.get_mut(dir)?[source.slot()];
            Some((slot.pending.take()?, std::mem::take(&mut slot.work)))
        });
        if let Some((grant, work)) = work {
            let _ = grant.run(daemon, home, dir, work);
        }
    }
}

fn matched_id(source: Source, item: &SnapshotItem) -> Option<&str> {
    if item.origin.as_ref().and_then(|o| o.entrypoint_inherited) == Some(true) {
        return None;
    }
    let unique = |name: &str| {
        let mut facts = item.attribution_facts.iter().filter(|f| f.field == name);
        let first = facts.next()?;
        facts.next().is_none().then_some(first)
    };
    let origin = unique("origin_kind")?;
    let kind = unique("scheduler_kind")?;
    let id = unique("schedule_definition_id")?;
    let ev = &origin.evidence;
    let proof = (ev.kind.as_str(), ev.strength.as_str());
    (origin.value == "external_scheduler"
        && kind.value == "launchd"
        && (proof == ("live_process", "direct")
            || (source != Source::Pi && proof == ("scheduler_inventory", "corroborated")))
        && [kind, id].iter().all(|f| {
            f.evidence.kind == ev.kind
                && f.evidence.strength == ev.strength
                && f.evidence.source_version == ev.source_version
                && f.evidence.observed_at == ev.observed_at
        }))
    .then_some(id.value.as_str())
}

fn send_timers(
    scope: &Scope,
    rows: &[Value],
    upload: &impl Fn(&[u8]) -> anyhow::Result<&'static str>,
) -> anyhow::Result<()> {
    let payload = serde_json::to_vec(&json!({
        "schema":"launchd_schedule.v1", "machine_id":scope.machine, "source":scope.source,
        "task_epoch":scope.epoch, "observations":rows
    }))?;
    if !rows.is_empty() && payload.len() <= BODY_BUDGET_BYTES {
        anyhow::ensure!(upload(&payload)? == "uploaded", "task refused");
    } else if rows.len() > 1 {
        drop(payload);
        let (left, right) = rows.split_at(rows.len() / 2);
        send_timers(scope, left, upload)?;
        send_timers(scope, right, upload)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
