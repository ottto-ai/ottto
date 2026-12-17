//! Registration and page-local proof. A folder confers no account authority.
use super::*;
use crate::snapshots::SnapshotItem;
use ottto_protocol::ClaudeConfigSlotOwnership;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Default,
    OtttoSlot,
    CustomEnv,
}

pub(crate) struct Folder {
    source: SnapshotSource,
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
        || id.strip_prefix(prefix).is_some_and(|hex| {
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
    let status = store.load_bounded()?;
    Ok(std::iter::once(status.default_slot)
        .chain(status.managed_slots)
        .chain(status.external_slots)
        .map(|slot| Folder {
            source: SnapshotSource::ClaudeCode,
            kind: match (&slot.config_dir, slot.ownership) {
                (None, _) => Kind::Default,
                (_, ClaudeConfigSlotOwnership::Managed) => Kind::OtttoSlot,
                (_, ClaudeConfigSlotOwnership::External) => Kind::CustomEnv,
            },
            dir: slot
                .config_dir
                .map_or_else(|| home.join(".claude"), PathBuf::from),
            id: slot.slot_id,
        })
        .collect())
}

/// Resolve lazily so aggregate collectors fail on the first unavailable
/// home while the watcher and ordinary scans can skip it.
pub(super) fn codex<'a>(
    home: &Path,
    store: &'a FileCodexAccountSlotSettingsStore,
) -> Result<impl Iterator<Item = Result<Folder>> + use<'a>> {
    let source = SnapshotSource::Codex;
    let default = Folder {
        source,
        dir: home.join(".codex"),
        kind: Kind::Default,
        id: "default".into(),
    };
    let slots = store
        .registered_bindings()
        .context("read registered Codex transcript homes")?
        .into_iter()
        .filter(|binding| binding.accepted)
        .map(move |binding| {
            Ok(Folder {
                source,
                dir: store
                    .slot_home(&binding.slot_id)
                    .context("resolve registered Codex transcript home")?,
                kind: Kind::OtttoSlot,
                id: binding.slot_id,
            })
        });
    Ok(std::iter::once(Ok(default)).chain(slots))
}

/// Keys are the registration scope. A duplicate home has no unique label.
#[derive(Clone, Default)]
pub(crate) struct Admitted {
    homes: BTreeMap<PathBuf, Option<String>>,
}

crate::heap_layout_bound::fields!(Admitted; homes);

impl Admitted {
    pub(super) fn new(folders: impl IntoIterator<Item = Folder>) -> Self {
        let mut map = Self::default();
        for folder in folders {
            let id = valid_id(folder.source, &folder.id).then_some(folder.id);
            map.homes
                .entry(folder.dir)
                .and_modify(|old| *old = None)
                .or_insert(id);
        }
        map
    }

    pub(super) fn codex(home: &Path) -> Result<Self> {
        let store = FileCodexAccountSlotSettingsStore::default();
        Ok(Self::new(codex(home, &store)?.filter_map(Result::ok)))
    }

    pub(crate) fn check(&self, source: SnapshotSource, home: &Path) -> Result<bool> {
        let current = match source {
            SnapshotSource::ClaudeCode => Self::new(claude(home, &Default::default())?),
            SnapshotSource::Codex => Self::codex(home)?,
            SnapshotSource::Pi => return Ok(false),
        };
        self.compare(source, &current)
    }

    pub(super) fn compare(&self, source: SnapshotSource, current: &Self) -> Result<bool> {
        if !self.homes.keys().eq(current.homes.keys()) {
            anyhow::bail!(match source {
                SnapshotSource::ClaudeCode => CLAUDE_ROOTS_CHANGED_DURING_SCAN,
                _ => "registered Codex transcript roots changed during scan",
            });
        }
        Ok(self.homes == current.homes)
    }
}

/// The page owns one ordinal per emitted session. No path or label enters
/// a snapshot, even temporarily. Missing proof and disagreements are sticky.
#[derive(Default, Clone)]
pub(crate) struct Page {
    homes: Vec<(PathBuf, Option<String>)>,
    sessions: BTreeMap<String, Option<usize>>,
}

impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Page")
            .field("sessions", &self.sessions.len())
            .finish()
    }
}

impl Page {
    pub(crate) fn new(admitted: &Admitted) -> Self {
        Self {
            homes: admitted.homes.clone().into_iter().collect(),
            ..Default::default()
        }
    }

    pub(crate) fn observe<'a>(
        &mut self,
        roots: impl Iterator<Item = &'a Path>,
        items: &[SnapshotItem],
    ) {
        if self.homes.is_empty() {
            return;
        }
        let mut proofs = roots.map(|root| {
            let home = root.parent()?;
            self.homes
                .binary_search_by(|(path, _)| path.as_path().cmp(home))
                .ok()
        });
        let proof = proofs
            .next()
            .flatten()
            .filter(|first| proofs.all(|next| next == Some(*first)));
        for item in items {
            self.sessions
                .entry(item.source_session_id.clone())
                .and_modify(|previous| {
                    if *previous != proof {
                        *previous = None
                    }
                })
                .or_insert(proof);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub(crate) fn id(&self, item: &SnapshotItem) -> Option<&str> {
        if item.evidence_basis == Some("otel_only") {
            return None;
        }
        let index = (*self.sessions.get(&item.source_session_id)?)?;
        self.homes[index].1.as_deref()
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
            let registered = |id: &str| {
                Admitted::new([
                    Folder {
                        source,
                        dir: "one".into(),
                        kind: Kind::Default,
                        id: "default".into(),
                    },
                    Folder {
                        source,
                        dir: "two".into(),
                        kind: Kind::OtttoSlot,
                        id: id.into(),
                    },
                ])
            };
            let admitted = registered(&slot);
            let mut page = Page::new(&admitted);
            let mut item = SnapshotItem {
                source_session_id: "parent".into(),
                ..Default::default()
            };
            let child = SnapshotItem {
                source_session_id: "child".into(),
                ..Default::default()
            };
            let root = Path::new("one").join(tree);
            let other = Path::new("two").join(tree);
            let archive = Path::new("one").join(alias);
            let process = Path::new("unregistered").join(tree);
            let observe = |page: &mut Page, roots: &[&Path], item: &SnapshotItem| {
                page.observe(roots.iter().copied(), std::slice::from_ref(item));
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
            assert!(!admitted.compare(source, &changed).unwrap());
            assert!(admitted.compare(source, &Admitted::default()).is_err());
        }
    }

    /// [money] Crossing either physical limit loses only the label. A
    /// telemetry-only projection never takes even a matching session's id.
    #[test]
    fn folder_labels_yield_to_the_original_offer() {
        let source = SnapshotSource::Codex;
        let mut page = Page::new(&Admitted::new([Folder {
            source,
            dir: "one".into(),
            kind: Kind::Default,
            id: "default".into(),
        }]));
        let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
        page.observe(
            std::iter::once(Path::new("one/sessions")),
            std::slice::from_ref(&item),
        );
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
        let baseline = encode(&item, usize::MAX, false);
        let wire: serde_json::Value = serde_json::from_slice(&baseline).unwrap();
        let size = serde_json::to_vec(&wire["snapshots"][0]).unwrap().len();
        assert_eq!(encode(&item, size + 27, true).len(), baseline.len() + 27);
        assert_eq!(encode(&item, size + 26, true), baseline);
        item.session_display_name = Some(String::new());
        let pad = MAX_SNAPSHOT_BATCH_WIRE_BYTES - encode(&item, usize::MAX, false).len();
        item.session_display_name = Some("x".repeat(pad));
        let full = encode(&item, usize::MAX, false);
        assert_eq!(full.len(), MAX_SNAPSHOT_BATCH_WIRE_BYTES);
        assert_eq!(encode(&item, usize::MAX, true), full);
        item.evidence_basis = Some("otel_only");
        assert!(page.id(&item).is_none());
    }
}
