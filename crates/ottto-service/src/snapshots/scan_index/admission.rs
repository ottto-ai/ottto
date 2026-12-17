//! Derived scan eligibility. Registration never replaces retained evidence.
use super::ScanIndex;
use crate::snapshot_roots::confirmed::Scope;
use crate::snapshots::{claude_index_path_family_member, SnapshotSource};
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
    legacy: usize,
}
crate::heap_layout_bound::fields!(Admission; admitted,stopped,unavailable,members,linked,legacy);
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
        !self.unavailable.is_empty() || !self.members.is_empty() || !self.linked.is_empty()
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
    }
    pub(in crate::snapshots) fn protects(&self, path: &Path) -> bool {
        inside(path, &self.stopped)
    }
}

impl ScanIndex {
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
                    if let Some((_, member)) = claude_index_path_family_member(path) {
                        admission.members.insert(member);
                    }
                    if let Some(set) = self.file_snapshot_fingerprints.get(key) {
                        witnesses.extend(set.iter());
                    }
                } else if admission.protects(path) {
                    if let Some((_, member)) = claude_index_path_family_member(path) {
                        rejoined.insert(member);
                    }
                }
            }
            for (key, set) in &self.file_snapshot_fingerprints {
                if !admission.excluded(Path::new(key))
                    && set.iter().any(|fp| witnesses.contains(fp))
                {
                    admission.linked.insert(key.clone());
                    if let Some((_, member)) = claude_index_path_family_member(Path::new(key)) {
                        admission.members.insert(member);
                    }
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
