//! Keep configured trees separate from paths a reader may open.
use super::ScanIndex;
use crate::snapshot_roots::confirmed::Scope;
use crate::snapshots::SnapshotSource;
use std::path::{Path, PathBuf};

#[derive(Clone, Default)]
pub(crate) struct Admission {
    readable: Option<Vec<PathBuf>>,
    pub(in crate::snapshots) unavailable: Vec<PathBuf>,
    incomplete: bool,
    legacy: usize,
}
crate::heap_layout_bound::fields!(Admission; readable,unavailable,incomplete,legacy);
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
    pub(in crate::snapshots) fn hint(&self, path: &Path) -> bool {
        self.readable
            .as_ref()
            .is_none_or(|roots| roots.iter().any(|root| path.starts_with(root)))
            && !self.excluded(path)
    }
    pub(in crate::snapshots) fn incomplete(&self) -> bool {
        self.incomplete
    }
    pub(in crate::snapshots) fn desktop<'a>(&self, roots: &'a [PathBuf]) -> &'a [PathBuf] {
        if self.readable.is_some() {
            &roots[..self.legacy]
        } else {
            roots
        }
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
        self.admission
            .readable
            .as_ref()
            .map(|_| self.admission.legacy)
    }
    pub(crate) fn admit_folders(
        &mut self,
        _source: SnapshotSource,
        scope: &Scope,
        roots: &mut Vec<PathBuf>,
    ) {
        let mut admission = Admission::default();
        if scope.registered_source {
            admission.legacy = roots.len();
            scope.append(roots);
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
            admission.readable = Some(roots.clone());
            if let Some(walk) = self.traversal.as_mut() {
                walk.pending_candidates.retain(|c| admission.hint(&c.path));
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
