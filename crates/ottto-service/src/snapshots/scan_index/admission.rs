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
pub(in crate::snapshots) struct Admission {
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
    pub(in crate::snapshots) fn parked(&self, path: &Path) -> bool {
        self.excluded(path)
            || (!self.members.is_empty()
                && claude_index_path_family_member(path)
                    .is_some_and(|(_, member)| self.members.contains(&member)))
            || (!self.linked.is_empty() && self.linked.contains(path.to_string_lossy().as_ref()))
    }
    pub(in crate::snapshots) fn hint(&self, path: &Path) -> bool {
        self.admitted.is_empty() || (inside(path, &self.admitted) && !self.parked(path))
    }
    pub(in crate::snapshots) fn incomplete(&self) -> bool {
        !self.unavailable.is_empty() || !self.linked.is_empty()
    }
    pub(in crate::snapshots) fn desktop<'a>(&self, roots: &'a [PathBuf]) -> &'a [PathBuf] {
        if self.admitted.is_empty() {
            roots
        } else {
            &roots[..self.legacy]
        }
    }
    pub(in crate::snapshots) fn held(&self, session: &str) -> bool {
        self.members.contains(session)
            || (!self.slots.is_empty() && self.slots.contains(&SlotRows::session_slot(session)))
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
        if source.claude_prepare().is_some()
            && (!admission.stopped.is_empty() || !admission.unavailable.is_empty())
        {
            // A member is a root or a particular subagent, not the entire family.
            let mut witnesses = BTreeSet::<&String>::new();
            let mut rejoined = BTreeSet::new();
            let mut stopped = BTreeSet::new();
            let mut live = std::collections::BTreeMap::new();
            for key in self
                .files
                .keys()
                .map(String::as_str)
                .chain(self.decode_held_file_keys())
                .chain(self.file_snapshot_fingerprints.keys().map(String::as_str))
                .chain(
                    self.claude_request_census
                        .records()
                        .map(|(key, _)| key.as_str()),
                )
            {
                let path = Path::new(key);
                if admission.excluded(path) {
                    stopped.insert(location_key(key));
                    if let Some((_, member)) = claude_index_path_family_member(path) {
                        admission.members.insert(member);
                    }
                    if let Some(set) = self.file_snapshot_fingerprints.get(key) {
                        witnesses.extend(set.iter());
                    }
                } else {
                    live.insert(location_key(key), key);
                    if admission.protects(path) {
                        if let Some((_, member)) = claude_index_path_family_member(path) {
                            if self
                                .claude_money_birth_store
                                .observations(&member)
                                .nth(1)
                                .is_some()
                            {
                                rejoined.insert(member);
                            }
                        }
                    }
                }
            }
            // A stored contribution can bind a session whose filename differs.
            for (slot, proof) in &self.upload_context_proof.request_contributions {
                if proof.rows.iter().any(|(loc, _)| stopped.contains(loc)) {
                    admission.slots.insert(slot.clone());
                    for (loc, _) in &proof.rows {
                        if let Some(key) = live.get(loc) {
                            admission.linked.insert((*key).to_owned());
                        }
                    }
                }
            }
            for &key in live.values() {
                if self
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
            for &key in live.values() {
                if claude_index_path_family_member(Path::new(key))
                    .is_some_and(|(_, member)| admission.held(&member))
                {
                    admission.linked.insert(key.to_owned());
                }
            }
        }
        if let Some(walk) = self.traversal.as_mut() {
            walk.pending_candidates
                .retain(|c| !admission.parked(&c.path));
        }
        self.admission = admission;
    }
    pub(crate) fn parked(&self, key: &str) -> bool {
        self.admission.parked(Path::new(key))
    }
}
