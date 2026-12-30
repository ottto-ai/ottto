//! Registration and page-local proof. A folder confers no account authority.
use super::*;
use crate::snapshots::SnapshotItem;
use ottto_protocol::ClaudeConfigSlotOwnership;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Default,
    OtttoSlot,
    CustomEnv,
    Confirmed,
}

pub(crate) struct Folder {
    pub(super) source: SnapshotSource,
    pub(crate) dir: PathBuf,
    pub(crate) kind: Kind,
    pub(crate) id: String,
}

pub(crate) fn valid_id(source: SnapshotSource, id: &str) -> bool {
    let prefix = match source {
        SnapshotSource::ClaudeCode => "claude_slot_",
        SnapshotSource::Codex => "codex_slot_",
        SnapshotSource::Pi => return false,
    };
    id == "default"
        || id
            .strip_prefix(prefix)
            .or_else(|| id.strip_prefix("folder_"))
            .is_some_and(|hex| {
                hex.len() == 32
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
}

pub(crate) fn claude(
    home: &Path,
    store: &FileClaudeConfigSlotSettingsStore,
) -> Result<Vec<Folder>> {
    let source = SnapshotSource::ClaudeCode;
    let slots = store
        .registered_folders()?
        .map(|(dir, id, ownership)| Folder {
            source,
            dir,
            id,
            kind: match ownership {
                ClaudeConfigSlotOwnership::Managed => Kind::OtttoSlot,
                ClaudeConfigSlotOwnership::External => Kind::CustomEnv,
            },
        });
    Ok(std::iter::once(Folder {
        source,
        dir: home.join(".claude"),
        kind: Kind::Default,
        id: "default".into(),
    })
    .chain(slots)
    .collect())
}

/// Label capture and recheck share one registry read per call.
fn codex<'a>(
    home: &Path,
    store: &'a FileCodexAccountSlotSettingsStore,
) -> Result<impl Iterator<Item = Result<Folder>> + use<'a>> {
    let slots = store
        .registered_transcript_homes()
        .context("read registered Codex transcript homes")?
        .map(|entry| entry.context("resolve registered Codex transcript home"));
    Ok(codex_folders(home, slots))
}

/// Keep the collector's per-slot validation, retaining the id already read.
pub(crate) fn footprint_roots(home: &Path) -> Result<(Vec<PathBuf>, Vec<Folder>)> {
    let store = FileCodexAccountSlotSettingsStore::default();
    let folders =
        codex_folders(home, registered_codex_slots(&store)?).collect::<Result<Vec<_>>>()?;
    let homes = folders
        .iter()
        .skip(1)
        .map(|f| f.dir.clone())
        .collect::<Vec<_>>();
    Ok((scan_roots(SnapshotSource::Codex, home, &homes)?, folders))
}

pub(crate) fn codex_folders<I: Iterator<Item = Result<(String, PathBuf)>>>(
    home: &Path,
    slots: I,
) -> impl Iterator<Item = Result<Folder>> + use<I> {
    let source = SnapshotSource::Codex;
    let default = Folder {
        source,
        dir: home.join(".codex"),
        kind: Kind::Default,
        id: "default".into(),
    };
    let slots = slots.map(move |entry| {
        let (id, dir) = entry?;
        Ok(Folder {
            source,
            dir,
            kind: Kind::OtttoSlot,
            id,
        })
    });
    std::iter::once(Ok(default)).chain(slots)
}

/// Discovery keeps the configured spelling except for a relocated leaf.
/// Keep both sides so a retargeted link also invalidates the projection.
#[derive(Clone, PartialEq, Eq)]
struct Binding {
    id: Option<String>,
    roots: Vec<(PathBuf, PathBuf)>,
}

fn pair(configured: PathBuf) -> Result<(PathBuf, PathBuf)> {
    let resolved = match std::fs::symlink_metadata(&configured) {
        Ok(meta) if meta.is_symlink() => std::fs::canonicalize(&configured)?,
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => configured.clone(),
    };
    Ok((configured, resolved))
}

/// The page owns one ordinal per emitted session. No path or label enters
/// a snapshot, even temporarily. Missing proof and disagreements are sticky.
/// While a folder is stopped the page also records which sessions have a
/// present contributor in a folder that sends.
#[derive(Default, Clone)]
pub(crate) struct Page {
    bindings: Vec<Binding>,
    sessions: BTreeMap<String, Option<usize>>,
    /// Captured only to enforce a stop: no label goes on the wire.
    no_labels: bool,
    stopped: Vec<PathBuf>,
    sending: BTreeSet<String>,
    /// Source file fingerprints read for each session.
    files: BTreeMap<String, BTreeSet<String>>,
}

impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Page")
            .field("sessions", &self.sessions.len())
            .finish()
    }
}

impl Page {
    pub(crate) fn capture(source: SnapshotSource, home: &Path, roots: &[PathBuf]) -> Result<Self> {
        // An unreadable optional registry cannot invalidate legacy labels.
        let scope =
            confirmed::Scope::capture(&ottto_core::default_support_dir(), home, source).ok();
        Self::capture_in(source, home, roots, scope.as_ref())
    }

    /// The page of a prepared scope. Pass `labels: false` to keep it for
    /// stop enforcement only.
    pub(crate) fn prepared(
        source: SnapshotSource,
        home: &Path,
        roots: &[PathBuf],
        scope: &confirmed::Scope,
        labels: bool,
    ) -> Result<Self> {
        let mut page = Self::capture_in(source, home, roots, Some(scope))?;
        page.no_labels = !labels;
        Ok(page)
    }

    fn capture_in(
        source: SnapshotSource,
        home: &Path,
        roots: &[PathBuf],
        scope: Option<&confirmed::Scope>,
    ) -> Result<Self> {
        let mut folders = match source {
            SnapshotSource::ClaudeCode => claude(home, &Default::default())?,
            SnapshotSource::Codex => codex(home, &Default::default())?.collect::<Result<_>>()?,
            SnapshotSource::Pi => return Ok(Self::default()),
        };
        if let Some(registered) = scope {
            folders.extend(registered.folders());
        }
        Self::bind_readable(folders, roots, scope)
    }

    #[cfg(test)]
    pub(crate) fn with_registry(
        mut folders: Vec<Folder>,
        roots: &[PathBuf],
        support: &Path,
        home: &Path,
        source: SnapshotSource,
    ) -> Result<Self> {
        // An unreadable optional registry cannot invalidate legacy labels.
        let scope = confirmed::Scope::capture(support, home, source).ok();
        if let Some(registered) = &scope {
            folders.extend(registered.folders());
        }
        Self::bind_readable(folders, roots, scope.as_ref())
    }

    #[cfg(test)]
    fn bind(folders: impl IntoIterator<Item = Folder>, roots: &[PathBuf]) -> Result<Self> {
        Self::bind_readable(folders, roots, None)
    }
    fn bind_readable(
        folders: impl IntoIterator<Item = Folder>,
        roots: &[PathBuf],
        scope: Option<&confirmed::Scope>,
    ) -> Result<Self> {
        let mut bindings = Vec::new();
        for folder in folders {
            bindings.push(Binding {
                id: (valid_id(folder.source, &folder.id)
                    && (folder.kind == Kind::Confirmed) == folder.id.starts_with("folder_"))
                .then_some(folder.id),
                roots: folder_roots(folder.source, &folder.dir)
                    .filter(|p| {
                        folder.kind != Kind::Confirmed
                            || scope.is_none_or(|s| s.registration(p).is_some())
                    })
                    .map(pair)
                    .collect::<Result<_>>()?,
            });
        }
        // A process-only root can resolve to the same directory as a registration.
        for root in roots {
            if !bindings
                .iter()
                .flat_map(|b| &b.roots)
                .any(|(path, _)| path == root)
            {
                bindings.push(Binding {
                    id: None,
                    roots: vec![pair(root.clone())?],
                });
            }
        }
        Ok(Self {
            bindings,
            stopped: scope
                .map(|s| s.stopped_trees().cloned().collect())
                .unwrap_or_default(),
            ..Default::default()
        })
    }

    pub(crate) fn current(&self, source: SnapshotSource, home: &Path) -> bool {
        let unknown = self
            .bindings
            .iter()
            .filter(|b| b.id.is_none())
            .flat_map(|b| b.roots.iter().map(|(root, _)| root.clone()))
            .collect::<Vec<_>>();
        Self::capture(source, home, &unknown)
            .is_ok_and(|now| self.bindings == now.bindings && self.stopped == now.stopped)
    }

    #[cfg(test)]
    pub(crate) fn stopping_for_test(stopped: Vec<PathBuf>) -> Self {
        Self {
            stopped,
            ..Default::default()
        }
    }

    /// Whether this page enforces a stopped folder.
    pub(crate) fn enforcing(&self) -> bool {
        !self.stopped.is_empty()
    }

    /// A file read for this item's session; `sending` when a present
    /// contributor of it is in a folder that sends.
    pub(crate) fn note_contributor(&mut self, item: &SnapshotItem, file: &str, sending: bool) {
        if !self.enforcing() {
            return;
        }
        let session = &item.source_session_id;
        if sending && !self.sending.contains(session) {
            self.sending.insert(session.clone());
        }
        self.files
            .entry(session.clone())
            .or_default()
            .insert(file.to_owned());
    }

    /// Every file read for a session that nothing sends.
    pub(crate) fn withheld_files(&self) -> impl Iterator<Item = &str> {
        self.files
            .iter()
            .filter(|(session, _)| !self.sending.contains(*session))
            .flat_map(|(_, files)| files.iter().map(String::as_str))
    }

    /// Every present contributor of this item's session is in a stopped
    /// folder, or none was observed: it is read and kept, but not sent.
    pub(crate) fn withholds(&self, item: &SnapshotItem) -> bool {
        self.enforcing() && !self.sending.contains(&item.source_session_id)
    }

    pub(crate) fn transcript_id(&self, path: &Path) -> Option<String> {
        let mut matches = path.ancestors().filter_map(|root| self.unique(root));
        let id = self.bindings[matches.next()?].id.clone();
        // A delayed day retry can outlive the registration that labelled
        // its session. Only default and slot labels survive that boundary.
        id.filter(|id| !id.starts_with("folder_") && matches.next().is_none())
    }

    fn unique(&self, root: &Path) -> Option<usize> {
        let mut matches = self
            .bindings
            .iter()
            .enumerate()
            .filter(|(_, b)| b.roots.iter().any(|(_, resolved)| resolved == root));
        let (index, binding) = matches.next()?;
        (binding.id.is_some() && matches.next().is_none()).then_some(index)
    }

    pub(crate) fn enabled(&self) -> bool {
        !self.bindings.is_empty()
    }

    pub(crate) fn observe<'a>(
        &mut self,
        roots: impl Iterator<Item = Option<&'a Path>>,
        item: &SnapshotItem,
    ) {
        let mut proofs = roots.map(|root| self.unique(root?));
        let proof = proofs
            .next()
            .flatten()
            .filter(|first| proofs.all(|next| next == Some(*first)));
        self.sessions
            .entry(item.source_session_id.clone())
            .and_modify(|previous| {
                if *previous != proof {
                    *previous = None
                }
            })
            .or_insert(proof);
    }

    pub(crate) fn has_labels<'a>(&self, mut items: impl Iterator<Item = &'a SnapshotItem>) -> bool {
        !self.no_labels && !self.sessions.is_empty() && items.any(|item| self.id(item).is_some())
    }

    pub(crate) fn id(&self, item: &SnapshotItem) -> Option<&str> {
        if item.evidence_basis == Some("otel_only") {
            return None;
        }
        let index = (*self.sessions.get(&item.source_session_id)?)?;
        self.bindings[index].id.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshots::{SnapshotUploadPolicy, MAX_SNAPSHOT_BATCH_WIRE_BYTES};

    /// [money] Aliases and twins agree only within one registered home.
    /// Each independent session has its own proof, including on a retry.
    #[test]
    fn contributing_folders_and_stale_registration() {
        for (source, tree, alias, prefix) in [
            (
                SnapshotSource::ClaudeCode,
                "projects",
                "projects",
                "claude_slot_",
            ),
            (
                SnapshotSource::Codex,
                "sessions",
                "archived_sessions",
                "codex_slot_",
            ),
        ] {
            let slot = format!("{prefix}{}", "a".repeat(32));
            let scratch = crate::test_scratch::ScratchDir::canonical("folder-labels");
            let one = scratch.join("one");
            let two = scratch.join("two");
            let registered = |id: &str| {
                Page::bind(
                    [
                        Folder {
                            source,
                            dir: one.clone(),
                            kind: Kind::Default,
                            id: "default".into(),
                        },
                        Folder {
                            source,
                            dir: two.clone(),
                            kind: Kind::OtttoSlot,
                            id: id.into(),
                        },
                    ],
                    &[],
                )
                .unwrap()
            };
            let mut page = registered(&slot);
            let mut item = SnapshotItem {
                source_session_id: "parent".into(),
                ..Default::default()
            };
            let child = SnapshotItem {
                source_session_id: "child".into(),
                ..Default::default()
            };
            let root = one.join(tree);
            let other = two.join(tree);
            let archive = one.join(alias);
            let process = Path::new("unregistered").join(tree);
            let observe = |page: &mut Page, roots: &[&Path], item: &SnapshotItem| {
                page.observe(roots.iter().copied().map(Some), item);
            };
            observe(&mut page, &[&root, &archive], &item);
            assert_eq!(page.id(&item), Some("default"));
            assert_eq!(page.id(&child), None);
            observe(&mut page, &[&other], &child);
            observe(&mut page, &[&other], &item);
            observe(&mut page, &[&root], &item);
            assert_eq!(page.id(&item), None);
            assert_eq!(page.id(&child), Some(slot.as_str()));
            item.source_session_id = "fork".into();
            observe(&mut page, &[&other, &process], &item);
            assert_eq!(page.id(&item), None);
            let changed = registered(&format!("{prefix}{}", "b".repeat(32)));
            assert!(page.bindings != changed.bindings);

            // On either page the other path is known only from the twin index.
            if tree == "projects" {
                for (read, indexed, stem) in [
                    (&root, &other, "fork"),
                    (&other, &root, "fork"),
                    (&root, &other, "different-file-name"),
                ] {
                    let mut next = registered(&slot);
                    crate::snapshots::sampled_scan::transition_fixture::observe_indexed_twin(
                        &mut next, &item, read, indexed, stem,
                    );
                    assert_eq!(next.id(&item), None);
                }
            }

            // The configured leaf can point inside a different registered
            // home or outside either home. Two bindings to one target conflict.
            let target = if tree == "projects" {
                two.join("relocated")
            } else {
                scratch.join("relocated")
            };
            std::fs::create_dir_all(&target).unwrap();
            std::fs::create_dir_all(&one).unwrap();
            std::fs::create_dir_all(&two).unwrap();
            std::os::unix::fs::symlink(&target, &root).unwrap();
            let mut relocated = registered(&slot);
            observe(&mut relocated, &[&target], &item);
            assert_eq!(relocated.id(&item), Some("default"));
            std::os::unix::fs::symlink(&target, &other).unwrap();
            let mut ambiguous = registered(&slot);
            observe(&mut ambiguous, &[&target], &item);
            assert_eq!(ambiguous.id(&item), None);
        }
    }

    /// [money] Crossing either physical limit loses only the label. A
    /// telemetry-only projection never takes even a matching session's id.
    #[test]
    fn folder_labels_yield_to_the_original_offer() {
        let source = SnapshotSource::Codex;
        let mut page = Page::bind(
            [Folder {
                source,
                dir: "one".into(),
                kind: Kind::Default,
                id: "default".into(),
            }],
            &[],
        )
        .unwrap();
        let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
        page.observe(std::iter::once(Some(Path::new("one/sessions"))), &item);
        let encode = |item: &SnapshotItem, cap, labels: bool| {
            let request = crate::snapshot_sync::snapshot_batch_request(
                source,
                "machine",
                vec![item],
                SnapshotUploadPolicy::default(),
                crate::client_report::ClientReport::empty(),
            );
            request
                .upload_bytes(true, labels.then_some(&page), cap)
                .unwrap()
        };
        let (baseline, projected) = encode(&item, usize::MAX, false);
        assert!(!projected);
        let wire: serde_json::Value = serde_json::from_slice(&baseline).unwrap();
        let size = serde_json::to_vec(&wire["snapshots"][0]).unwrap().len();
        let (labelled, projected) = encode(&item, size + 27, true);
        assert!(projected);
        assert_eq!(labelled.len(), baseline.len() + 27);
        assert_eq!(encode(&item, size + 26, true), (baseline, false));
        item.session_display_name = Some(String::new());
        let pad = MAX_SNAPSHOT_BATCH_WIRE_BYTES - encode(&item, usize::MAX, false).0.len();
        item.session_display_name = Some("x".repeat(pad));
        let full = encode(&item, usize::MAX, false);
        assert_eq!(full.0.len(), MAX_SNAPSHOT_BATCH_WIRE_BYTES);
        assert_eq!(encode(&item, usize::MAX, true), full);
        item.evidence_basis = Some("otel_only");
        assert!(page.id(&item).is_none());
    }
}
