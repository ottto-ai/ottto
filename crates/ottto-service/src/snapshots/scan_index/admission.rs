//! Derived scan eligibility. Registration never replaces retained evidence.
use super::ScanIndex;
use crate::snapshot_roots::confirmed::Scope;
use crate::snapshots::{claude_index_path_family_member, SnapshotSource};
use crate::snapshots::{claude_money_birth_store::location_key, upload_context_receipt::SlotRows};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

#[derive(Clone, Default)]
pub(crate) struct Admission {
    admitted: Vec<PathBuf>,
    stopped: Vec<PathBuf>,
    unavailable: Vec<PathBuf>,
    members: BTreeSet<String>,
    linked: BTreeSet<String>,
    slots: BTreeSet<String>,
    legacy: usize,
}
crate::heap_layout_bound::fields!(Admission; admitted,stopped,unavailable,members,linked,slots,legacy);
impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission")
            .field("parked", &self.members.len())
            .finish()
    }
}

fn inside(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}
impl Admission {
    pub(in crate::snapshots) fn excluded(&self, path: &Path) -> bool {
        (inside(path, &self.stopped) || inside(path, &self.unavailable))
            && !inside(path, &self.admitted)
    }
    pub(crate) fn parked(&self, path: &Path) -> bool {
        self.excluded(path)
            || (!self.members.is_empty()
                && claude_index_path_family_member(path)
                    .is_some_and(|(_, member)| self.members.contains(&member)))
            || (!self.linked.is_empty() && self.linked.contains(path.to_string_lossy().as_ref()))
    }
    /// Gate retained keys before any filesystem operation, including cache validation.
    pub(in crate::snapshots) fn probe<T>(
        &self,
        path: &Path,
        read: impl FnOnce(&Path) -> T,
    ) -> Option<T> {
        (!self.parked(path)).then(|| read(path))
    }
    pub(in crate::snapshots) fn hint(&self, path: &Path) -> bool {
        self.admitted.is_empty() || (inside(path, &self.admitted) && !self.parked(path))
    }
    pub(in crate::snapshots) fn incomplete(&self) -> bool {
        !self.unavailable.is_empty()
    }
    pub(in crate::snapshots) fn desktop<'a>(&self, roots: &'a [PathBuf]) -> &'a [PathBuf] {
        if self.admitted.is_empty() {
            roots
        } else {
            &roots[..self.legacy]
        }
    }
    pub(in crate::snapshots) fn filter_if_needed(&self, filter: impl FnOnce(&Self)) {
        #[cfg(test)]
        FILTER_CALLS.set(FILTER_CALLS.get() + 1);
        if self.has_exclusions() {
            #[cfg(test)]
            FILTER_WALKS.set(FILTER_WALKS.get() + 1);
            filter(self);
        }
    }
    pub(in crate::snapshots) fn has_exclusions(&self) -> bool {
        !self.stopped.is_empty() || !self.unavailable.is_empty()
    }
    pub(in crate::snapshots) fn held(&self, session: &str) -> bool {
        self.members.contains(session)
            || (!self.slots.is_empty() && self.slots.contains(&SlotRows::session_slot(session)))
    }
    pub(in crate::snapshots) fn park_dependent(&mut self, path: &Path) {
        self.linked.insert(crate::snapshots::local_index_key(path));
    }
    pub(in crate::snapshots) fn stopped_only(&self, path: &Path) -> bool {
        self.excluded(path) && !inside(path, &self.unavailable)
    }
    pub(in crate::snapshots) fn protects(&self, path: &Path) -> bool {
        inside(path, &self.stopped)
    }
}

impl ScanIndex {
    pub(crate) fn legacy_root_count(&self) -> Option<usize> {
        (!self.admission.admitted.is_empty()).then_some(self.admission.legacy)
    }

    pub(crate) fn admit_folders(
        &mut self,
        source: SnapshotSource,
        scope: &Scope,
        roots: &mut Vec<PathBuf>,
    ) {
        let legacy = roots.len();
        scope.append(roots);
        let mut admission = Admission {
            legacy,
            stopped: scope.stopped_trees().collect(),
            unavailable: scope.unavailable_trees().collect(),
            ..Default::default()
        };
        if legacy == roots.len() && admission.stopped.is_empty() && admission.unavailable.is_empty()
        {
            self.admission = Admission::default();
            return;
        }
        admission.admitted.clone_from(roots);
        if source.claude_prepare().is_some() && admission.has_exclusions() {
            // A member is a root or a particular subagent, not the entire family.
            let mut witnesses = BTreeSet::<&String>::new();
            let mut rejoined = BTreeSet::new();
            let mut returning = BTreeSet::new();
            let mut stopped = BTreeSet::new();
            let keys = || {
                self.files
                    .keys()
                    .map(String::as_str)
                    .chain(self.decode_held_file_keys())
                    .chain(self.accepted_rebuild_incidence.keys().map(String::as_str))
                    .chain(
                        self.claude_account_deferred_holds
                            .keys()
                            .map(String::as_str),
                    )
                    .chain(self.file_snapshot_fingerprints.keys().map(String::as_str))
                    .chain(
                        self.claude_request_census
                            .records()
                            .map(|(key, _)| key.as_str()),
                    )
            };
            let mut overlaps = BTreeSet::new();
            for key in keys() {
                let path = Path::new(key);
                if admission.excluded(path) {
                    if !stopped.insert(location_key(key)) {
                        continue;
                    }
                    if let Some((_, member)) = claude_index_path_family_member(path) {
                        admission.members.insert(member);
                    }
                    if let Some(set) = self.file_snapshot_fingerprints.get(key) {
                        witnesses.extend(set.iter());
                    }
                    if let Some(record) = self.claude_request_census.get(key) {
                        overlaps.extend(record.request_hashes().iter().copied());
                    }
                } else if admission.protects(path) {
                    returning.insert(location_key(key));
                    if let Some((_, member)) = claude_index_path_family_member(path)
                        && self
                            .claude_money_birth_store
                            .observations(&member)
                            .nth(1)
                            .is_some()
                    {
                        rejoined.insert(member);
                    }
                }
            }
            // A stored contribution can bind a session whose filename differs.
            // Keep only intersecting hashes. A resolved owner in another session
            // can advance without rereading its unavailable copy.
            let mut dependent = BTreeSet::new();
            let mut owned = BTreeSet::new();
            // A filename is not a session id. Check all accepted contributors
            // of a returning slot against their own committed sizes before
            // discovery can retire a missing file or accept a shorter copy.
            let mut contributors = std::collections::BTreeMap::new();
            if !returning.is_empty() {
                for (key, entry) in &self.files {
                    contributors.insert(location_key(key), (key, entry.size_bytes));
                }
            }
            for (slot, proof) in &self.upload_context_proof.request_contributions {
                if proof.rows.iter().any(|(loc, _)| stopped.contains(loc))
                    || (proof.rows.len() > 1
                        && !returning.is_empty()
                        && proof.rows.iter().any(|(loc, _)| returning.contains(loc))
                        && proof.rows.iter().any(|(loc, _)| {
                            !contributors.get(loc).is_some_and(|(key, size)| {
                                admission.probe(Path::new(key), |p| {
                                    std::fs::symlink_metadata(p)
                                        .is_ok_and(|m| m.is_file() && m.len() >= *size)
                                }) == Some(true)
                            })
                        }))
                {
                    admission.slots.insert(slot.clone());
                    dependent.extend(proof.rows.iter().map(|(loc, _)| *loc));
                } else if !overlaps.is_empty() {
                    for (loc, hashes) in &proof.rows {
                        owned.extend(
                            hashes
                                .iter()
                                .filter(|hash| overlaps.contains(*hash))
                                .map(|&hash| (*loc, hash)),
                        );
                    }
                }
            }
            for key in keys() {
                if admission.excluded(Path::new(key)) {
                    continue;
                }
                let location = location_key(key);
                let unresolved = !overlaps.is_empty()
                    && self.claude_request_census.get(key).is_some_and(|r| {
                        r.request_hashes().iter().any(|hash| {
                            overlaps.contains(hash) && !owned.contains(&(location, *hash))
                        })
                    });
                if dependent.contains(&location)
                    || unresolved
                    || self
                        .file_snapshot_fingerprints
                        .get(key)
                        .is_some_and(|set| set.iter().any(|fp| witnesses.contains(fp)))
                {
                    admission.linked.insert(key.to_owned());
                }
            }
            // Keep the last union when a contributor vanished or shrank during a stop.
            if !rejoined.is_empty() {
                for (key, entry) in &self.files {
                    let path = Path::new(key);
                    if let Some((_, member)) = claude_index_path_family_member(path) {
                        if rejoined.contains(&member)
                            && !admission.excluded(path)
                            && !std::fs::symlink_metadata(path)
                                .is_ok_and(|m| m.is_file() && m.len() >= entry.size_bytes)
                        {
                            admission.members.insert(member);
                        }
                    }
                }
            }
            for key in &admission.linked {
                if let Some((_, member)) = claude_index_path_family_member(Path::new(key)) {
                    admission.members.insert(member);
                }
            }
            for key in keys() {
                if !admission.excluded(Path::new(key))
                    && claude_index_path_family_member(Path::new(key))
                        .is_some_and(|(_, member)| admission.held(&member))
                {
                    admission.linked.insert(key.to_owned());
                }
            }
        }
        if admission.has_exclusions()
            && let Some(walk) = self.traversal.as_mut()
        {
            walk.pending_candidates
                .retain(|c| !admission.parked(&c.path));
        }
        self.admission = admission;
    }
    // An ACK or hashed cache head can outlive its file association after a
    // crash. Absence outside the admitted roots cannot discharge it.
    pub(crate) fn may_hide_files(&self) -> bool {
        let a = &self.admission;
        !a.members.is_empty()
            || !a.linked.is_empty()
            || a.stopped
                .iter()
                .chain(&a.unavailable)
                .any(|root| a.excluded(root))
    }
    // Legacy rebuild carry under the empty key retains an ACK without
    // identifying a file. Only an actual association resolves that ambiguity.
    pub(crate) fn mapped_ack_incidence(&self) -> impl Iterator<Item = &str> {
        self.current_snapshot_fingerprint_refs().chain(
            self.accepted_rebuild_incidence
                .iter()
                .filter(|(key, _)| !key.is_empty())
                .flat_map(|(_, members)| members.iter().map(String::as_str)),
        )
    }
    pub(crate) fn parked_history(&self) -> bool {
        self.may_hide_files()
            && (!self.admission.members.is_empty()
                || !self.admission.linked.is_empty()
                || self
                    .files
                    .keys()
                    .chain(self.file_snapshot_fingerprints.keys())
                    .chain(self.accepted_rebuild_incidence.keys())
                    .chain(self.claude_account_deferred_holds.keys())
                    .any(|key| self.parked(key))
                || self.decode_held_file_keys().any(|key| self.parked(key))
                // A never-indexed file can still own a committed Tail head.
                || self.parked_tail())
    }
    fn parked_tail(&self) -> bool {
        use crate::snapshots::state_v2;
        match state_v2::tail_route_path(self) {
            Ok(None) => false,
            Ok(Some(_)) => state_v2::tail_head_keys(self)
                .map_or(true, |keys| keys.iter().any(|key| self.parked(key))),
            Err(_) => true,
        }
    }
    pub(crate) fn parked(&self, key: &str) -> bool {
        self.admission.parked(Path::new(key))
    }
}

#[cfg(test)]
impl Admission {
    pub(crate) fn stop_for_test(&mut self, root: &Path) {
        self.stopped.push(root.to_owned());
    }
}

#[cfg(test)]
thread_local! {
    pub(in crate::snapshots) static FILTER_CALLS: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};
    pub(in crate::snapshots) static FILTER_WALKS: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};
}
