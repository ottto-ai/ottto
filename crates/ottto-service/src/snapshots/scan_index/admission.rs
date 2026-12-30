//! Keep configured trees separate from paths a reader may open.
use super::ScanIndex;
use crate::snapshot_roots::confirmed::Scope;
use crate::snapshots::SnapshotSource;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Default)]
pub(crate) struct Admission {
    pub(in crate::snapshots) unavailable: Vec<PathBuf>,
    incomplete: bool,
    legacy: Option<usize>,
    /// Readable trees of stopped registrations, for this pass only.
    stopped: Vec<PathBuf>,
}
crate::heap_layout_bound::fields!(Admission; unavailable,incomplete,legacy,stopped);
impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission")
            .field("unavailable", &self.unavailable.len())
            .finish()
    }
}

impl Admission {
    pub(crate) fn excluded(&self, path: &Path) -> bool {
        self.unavailable.iter().any(|root| path.starts_with(root))
    }
    pub(in crate::snapshots) fn probe<T>(
        &self,
        path: &Path,
        read: impl FnOnce(&Path) -> T,
    ) -> Option<T> {
        (!self.excluded(path)).then(|| read(path))
    }
    pub(in crate::snapshots) fn incomplete(&self) -> bool {
        self.incomplete
    }
    pub(in crate::snapshots) fn desktop<'a>(&self, roots: &'a [PathBuf]) -> &'a [PathBuf] {
        self.legacy.map_or(roots, |count| &roots[..count])
    }
    pub(in crate::snapshots) fn has_exclusions(&self) -> bool {
        !self.unavailable.is_empty()
    }
    #[cfg(test)]
    pub(crate) fn exclude_for_test(&mut self, root: &Path) {
        self.unavailable.push(root.to_owned());
        self.incomplete = true;
    }
}

impl ScanIndex {
    pub(crate) fn legacy_root_count(&self) -> Option<usize> {
        self.admission.legacy
    }
    pub(crate) fn admit_folders(
        &mut self,
        _source: SnapshotSource,
        scope: &Scope,
        roots: &mut Vec<PathBuf>,
    ) {
        let mut admission = Admission::default();
        if scope.registered_source {
            admission.legacy = Some(roots.len());
            scope.append(roots);
            admission.stopped = scope.stopped_trees().cloned().collect();
            for (tree, invalid) in scope.unavailable_trees() {
                // A running process can independently admit the same home.
                if roots.contains(&tree) {
                    continue;
                }
                admission.incomplete |= invalid
                    || self
                        .known_configured_scan_roots
                        .contains(&crate::snapshots::local_index_key(&tree))
                    || self
                        .files
                        .keys()
                        .any(|key| Path::new(key).starts_with(&tree));
                admission.unavailable.push(tree);
            }
            if admission.has_exclusions()
                && let Some(walk) = self.traversal.as_mut()
            {
                walk.pending_candidates
                    .retain(|c| !admission.excluded(&c.path));
            }
        }
        self.admission = admission;
    }
    pub(crate) fn may_hide_files(&self) -> bool {
        self.admission.incomplete()
    }
    pub(crate) fn unavailable(&self, key: &str) -> bool {
        self.admission.excluded(Path::new(key))
    }
    /// Whether this pass has a stopped folder. Without one every folder sends.
    pub(crate) fn any_folder_stopped(&self) -> bool {
        !self.admission.stopped.is_empty()
    }
    /// Whether this path is in a stopped folder's tree.
    pub(crate) fn folder_stopped(&self, path: &Path) -> bool {
        self.admission
            .stopped
            .iter()
            .any(|tree| path.starts_with(tree))
    }
    /// A file read in full while its folder was stopped, now in a folder that
    /// sends: its session is owed again.
    pub(crate) fn resume_due(&self, path: &Path) -> bool {
        self.files
            .get(&crate::snapshots::local_index_key(path))
            .is_some_and(|entry| entry.withheld)
            && !self.folder_stopped(path)
    }
    /// Bodies of marked files whose folder is still stopped. They wait: no
    /// retry, re-offer or walk is owed for them.
    pub(crate) fn parked_snapshot_fingerprints(&self) -> BTreeSet<&str> {
        if !self.any_folder_stopped() {
            return BTreeSet::new();
        }
        self.files
            .iter()
            .filter(|(key, entry)| entry.withheld && self.folder_stopped(Path::new(key.as_str())))
            .filter_map(|(key, _)| self.file_snapshot_fingerprints.get(key))
            .flatten()
            .map(String::as_str)
            .collect()
    }
}
#[cfg(test)]
impl ScanIndex {
    pub(in crate::snapshots) fn stop_folders_for_test(&mut self, trees: Vec<PathBuf>) {
        self.admission.stopped = trees;
    }
}
#[cfg(test)]
pub(in crate::snapshots) mod probes {
    use super::*;
    thread_local! {
        static DENIED: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    }

    pub(in crate::snapshots) fn deny_probes(root: Option<PathBuf>) {
        DENIED.set(root);
    }

    pub(in crate::snapshots) fn check_probe(path: &Path) {
        DENIED.with_borrow(|root| {
            assert!(
                !root.as_ref().is_some_and(|root| path.starts_with(root)),
                "unavailable transcript probe"
            );
        });
    }
}
