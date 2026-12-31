//! Local transcript admission. Neither a registration nor a sighting is account proof.
use super::{folder_roots, folders, SnapshotSource};
use crate::context_footprint::{open_regular, volume_is_local};
use anyhow::Result;
use folders::{Folder, Kind};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::{
    cell::Cell,
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

mod recognition;

pub(crate) type Checked<T> = std::result::Result<T, &'static str>;
const UNKNOWN: &str = "registry_unavailable";
const INVALID: &str = "invalid_folder";
const LINK: &str = "linked_tree";
const SHARED: &str = "shared_tree";
const FILE: &str = "transcript-folders.json";
type Identity = (u64, u64);
type Trees = Vec<(PathBuf, Identity)>;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    pub(crate) source: SnapshotSource,
    pub(crate) id: String,
    pub(crate) path: PathBuf,
    device: u64,
    inode: u64,
    /// A stopped folder is still read, but its usage is sent only through a
    /// folder that sends. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) stopped: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registry {
    schema_version: u16,
    pub(crate) rows: Vec<Row>,
    #[serde(skip)]
    pub(super) absent: bool,
}

fn supported(source: SnapshotSource) -> bool {
    match source {
        SnapshotSource::ClaudeCode | SnapshotSource::Codex => true,
        SnapshotSource::Pi => false,
    }
}

fn owned(m: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    m.uid() == unsafe { libc::geteuid() }
}

impl Registry {
    pub(crate) fn load(support: &Path) -> Checked<Self> {
        let path = support.join(FILE);
        let empty = Self {
            schema_version: 1,
            rows: vec![],
            absent: true,
        };
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(empty),
            Ok(m) if m.is_file() => (),
            _ => return Err(UNKNOWN),
        }
        let file = open_regular(&path, false)
            .map_err(|_| UNKNOWN)?
            .ok_or(UNKNOWN)?;
        let m = file.metadata().map_err(|_| UNKNOWN)?;
        if !owned(&m) || m.mode() & 0o077 != 0 || m.nlink() != 1 || !volume_is_local(&file) {
            return Err(UNKNOWN);
        }
        let mut bytes = vec![];
        file.take(m.len())
            .read_to_end(&mut bytes)
            .map_err(|_| UNKNOWN)?;
        let data: Self = serde_json::from_slice(&bytes).map_err(|_| UNKNOWN)?;
        let mut ids = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        if data.schema_version != 1
            || bytes.len() as u64 != m.len()
            || data.rows.iter().any(|r| {
                !supported(r.source)
                    || !r.path.is_absolute()
                    || r.path
                        .components()
                        .any(|c| c == std::path::Component::ParentDir)
                    || !r.id.starts_with("folder_")
                    || !folders::valid_id(r.source, &r.id)
                    || !ids.insert(&r.id)
                    || !paths.insert((r.source.slot(), &r.path))
            })
        {
            return Err(UNKNOWN);
        }
        Ok(data)
    }

    pub(crate) fn save(&self, support: &Path) -> Checked<()> {
        #[cfg(test)]
        crate::test_effects::record("save_transcript_folders", vec![]);
        let bytes = serde_json::to_vec(self).map_err(|_| "save_failed")?;
        ottto_core::write_owner_only_file_atomic(&support.join(FILE), &bytes)
            .map_err(|_| "save_failed")
    }

    pub(crate) fn add(&mut self, home: &Path, source: SnapshotSource, path: &Path) -> Checked<Row> {
        self.add_with(
            source,
            path,
            &legacy(home, source)?,
            &mut Comparisons::new(),
        )
    }

    fn add_with(
        &mut self,
        source: SnapshotSource,
        path: &Path,
        covered: &[PathBuf],
        comparisons: &mut Comparisons,
    ) -> Checked<Row> {
        let path: PathBuf = path.components().collect();
        let (device, inode) = directory(&path)?;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| "save_failed")?;
        let row = Row {
            source,
            id: format!(
                "folder_{}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
            path,
            device,
            inode,
            stopped: false,
        };
        validate(&row, covered, &self.rows, comparisons)?;
        self.rows.push(row.clone());
        Ok(row)
    }

    pub(crate) fn remove(&mut self, source: SnapshotSource, id: &str) -> Checked<()> {
        let at = self
            .rows
            .iter()
            .position(|r| r.source == source && r.id == id)
            .ok_or("stale_folder")?;
        self.rows[at].require_missing()?;
        self.rows.remove(at);
        Ok(())
    }
}

impl Row {
    pub(crate) fn require_missing(&self) -> Checked<()> {
        let path: PathBuf = self.path.components().collect();
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Ok(_) => Err("folder_present"),
            Err(_) => Err("not_permitted"),
        }
    }
}

pub(crate) fn legacy(home: &Path, source: SnapshotSource) -> Checked<Vec<PathBuf>> {
    let dirs = match source {
        SnapshotSource::ClaudeCode => folders::claude(home, &Default::default()),
        SnapshotSource::Codex => folders::footprint_roots(home).map(|(_, dirs)| dirs),
        SnapshotSource::Pi => return Err("wrong_source"),
    }
    .map_err(|_| UNKNOWN)?;
    Ok(dirs.into_iter().map(|f| f.dir).collect())
}

fn directory(path: &Path) -> Checked<Identity> {
    if !path.is_absolute() || path.to_str().is_none() {
        return Err(INVALID);
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
        return Err(LINK);
    }
    if fs::canonicalize(path).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            "missing"
        } else {
            "not_permitted"
        }
    })? != path
    {
        return Err(LINK);
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "not_permitted")?;
    let m = f.metadata().map_err(|_| INVALID)?;
    if !owned(&m) || !volume_is_local(&f) {
        return Err("not_permitted");
    }
    Ok((m.dev(), m.ino()))
}

// Discard comparison identities after each individual roster check.
type Comparisons =
    std::collections::BTreeMap<PathBuf, Result<(PathBuf, Identity), Option<ErrorKind>>>;
fn validate(
    row: &Row,
    legacy: &[PathBuf],
    rows: &[Row],
    comparisons: &mut Comparisons,
) -> Checked<(Trees, bool)> {
    let path = &row.path;
    let id = directory(path)?;
    let adding = !rows.iter().any(|r| r.id == row.id);
    let mut invalid = false;
    let mut trees = vec![];
    for root in folder_roots(row.source, path) {
        match directory(&root) {
            Ok(identity) => trees.push((root, identity)),
            Err("missing")
                if fs::symlink_metadata(&root).is_err_and(|e| e.kind() == ErrorKind::NotFound) => {}
            Err(_) if !adding => invalid = true,
            Err(reason) => return Err(reason),
        }
    }
    if trees.is_empty() {
        return Err(INVALID);
    }
    let others = rows.iter().filter(|r| r.id != row.id);
    for (other, source, stored) in legacy
        .iter()
        .map(|p| (p, row.source, None))
        .chain(others.map(|r| (&r.path, r.source, Some((r.device, r.inode)))))
    {
        if path == other {
            return Err("already_covered");
        }
        if adding && stored == Some(id) {
            return Err(SHARED);
        }
        for p in std::iter::once(other.clone()).chain(folder_roots(source, other)) {
            if path.starts_with(&p) || p.starts_with(path) {
                return Err(SHARED);
            }
            let comparison = comparisons.entry(p).or_insert_with_key(|p| {
                let real = fs::canonicalize(p).map_err(|e| Some(e.kind()))?;
                let m = fs::metadata(&real).map_err(|_| None)?;
                Ok((real, (m.dev(), m.ino())))
            });
            match &*comparison {
                Ok((real, other_id)) => {
                    let other_id = *other_id;
                    if real.starts_with(path)
                        || path.starts_with(real)
                        || id == other_id
                        || trees.iter().any(|(_, tree)| *tree == other_id)
                    {
                        return Err(SHARED);
                    }
                }
                Err(None) => return Err(SHARED),
                Err(Some(ErrorKind::NotFound)) => (),
                // An inaccessible registration cannot contribute a tree.
                // Its saved home identity and containment still apply.
                Err(_) if stored.is_some() && !adding => (),
                Err(_) => return Err(SHARED),
            }
        }
    }
    if let SnapshotSource::Codex = row.source {
        for name in [
            "state_5.sqlite",
            "thread_history_1.sqlite",
            "session_index.jsonl",
        ] {
            match open_regular(&path.join(name), false) {
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Ok(Some(f))
                    if volume_is_local(&f)
                        && f.metadata().is_ok_and(|m| owned(&m) && m.nlink() == 1) => {}
                _ => return Err(LINK),
            }
        }
    }
    Ok((trees, invalid))
}

#[derive(PartialEq, Eq)]
struct Entry {
    row: Row,
    trees: Trees,
    invalid: bool,
}

/// An interrupted source stays interrupted for this pass, even after recovery.
pub(crate) struct Scope {
    support: PathBuf,
    source: SnapshotSource,
    entries: Vec<Entry>,
    stale: Cell<bool>,
    pub(crate) registered_source: bool,
    /// Every stopped row's home and trees, valid or not, as written and as
    /// resolved when that differs. Resolved once here.
    stopped: Vec<PathBuf>,
    /// The view of readers other than the session scan.
    sending_only: bool,
}

impl Scope {
    pub(crate) fn capture(support: &Path, home: &Path, source: SnapshotSource) -> Result<Self> {
        Self::capture_with(support, home, source, |_| {})
    }

    pub(crate) fn capture_with(
        support: &Path,
        home: &Path,
        source: SnapshotSource,
        before: impl FnOnce(&mut Registry),
    ) -> Result<Self> {
        let mut registry = supported(source)
            .then(|| Registry::load(support))
            .transpose()
            .map_err(anyhow::Error::msg)?;
        if let Some(db) = &mut registry {
            before(db);
        }
        let entries = registry
            .as_ref()
            .map(|db| Self::entries(db, home, source))
            .unwrap_or_default();
        let stopped = registry
            .iter()
            .flat_map(|db| &db.rows)
            .filter(|row| row.source == source && row.stopped)
            .flat_map(|row| {
                std::iter::once(row.path.clone()).chain(folder_roots(source, &row.path))
            })
            .flat_map(|tree| {
                let real = fs::canonicalize(&tree).ok().filter(|real| *real != tree);
                std::iter::once(tree).chain(real)
            })
            .collect();
        Ok(Self {
            support: support.into(),
            source,
            entries,
            stale: Cell::new(false),
            registered_source: registry.is_some_and(|db| !db.absent),
            stopped,
            sending_only: false,
        })
    }
    fn entries(registry: &Registry, home: &Path, source: SnapshotSource) -> Vec<Entry> {
        let mut comparisons = Comparisons::new();
        let mut entries = vec![];
        let mut dirs = None;
        for row in registry.rows.iter().filter(|r| r.source == source) {
            let (trees, invalid) = dirs
                .get_or_insert_with(|| legacy(home, source))
                .as_ref()
                .ok()
                .and_then(|dirs| validate(row, dirs, &registry.rows, &mut comparisons).ok())
                .unwrap_or_else(|| (vec![], true));
            entries.push(Entry {
                row: row.clone(),
                trees,
                invalid,
            });
        }
        entries.sort_by(|a, b| a.row.id.cmp(&b.row.id));
        entries
    }
    pub(crate) fn current(&self) -> bool {
        if !supported(self.source)
            || (!self.stale.get()
                && Registry::load(&self.support).is_ok_and(|db| {
                    let mut rows: Vec<_> =
                        db.rows.iter().filter(|r| r.source == self.source).collect();
                    rows.sort_by(|a, b| a.id.cmp(&b.id));
                    rows.into_iter()
                        .map(|r| (&r.id, &r.path, r.stopped))
                        .eq(self
                            .entries
                            .iter()
                            .map(|e| (&e.row.id, &e.row.path, e.row.stopped)))
                }))
        {
            return true;
        }
        self.stale.set(true);
        false
    }
    #[cfg(test)]
    pub(crate) fn incomplete(&self) -> bool {
        self.entries.iter().any(|e| e.invalid)
    }
    /// The same scope for readers other than the session scan: nothing
    /// from a stopped folder, under any spelling.
    pub(crate) fn sending(mut self) -> Self {
        self.sending_only = true;
        self
    }
    pub(crate) fn stopped_trees(&self) -> &[PathBuf] {
        &self.stopped
    }
    /// Whether this path lies in a stopped folder as spelled. No disk access.
    pub(crate) fn stops(&self, path: &Path) -> bool {
        self.stopped.iter().any(|tree| path.starts_with(tree))
    }
    /// Whether this root lies in a stopped folder as spelled or once resolved,
    /// so a home linked into a stopped folder is stopped too.
    pub(crate) fn stops_root(&self, root: &Path) -> bool {
        self.stops(root)
            || (!self.stopped.is_empty() && fs::canonicalize(root).is_ok_and(|r| self.stops(&r)))
    }
    fn visible(&self) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(|e| !(self.sending_only && e.row.stopped))
    }
    pub(crate) fn registrations(&self) -> impl Iterator<Item = (&Row, bool)> {
        self.visible().map(|e| (&e.row, !e.trees.is_empty()))
    }
    pub(crate) fn folders(&self) -> impl Iterator<Item = Folder> + '_ {
        self.registrations()
            .filter(|(_, readable)| *readable)
            .map(|(row, _)| Folder {
                source: self.source,
                kind: Kind::Confirmed,
                dir: row.path.clone(),
                id: row.id.clone(),
            })
    }
    pub(crate) fn registration(&self, root: &Path) -> Option<[u8; 39]> {
        let entry = self
            .visible()
            .find(|e| e.trees.iter().any(|(tree, _)| tree == root))?;
        entry.row.id.as_bytes().try_into().ok()
    }
    pub(crate) fn append(&self, roots: &mut Vec<PathBuf>) {
        if self.sending_only {
            roots.retain(|root| !self.stops_root(root));
        }
        for (root, _) in self.visible().flat_map(|e| &e.trees) {
            if !roots.contains(root) {
                roots.push(root.clone())
            }
        }
    }
    pub(crate) fn admits_pin(&self, roots: &[PathBuf], path: &Path) -> bool {
        // Even an empty saved registry may have lost the pin's registration.
        !self.registered_source || roots.iter().any(|root| path.starts_with(root))
    }
}

impl Scope {
    pub(crate) fn unavailable_trees(&self) -> impl Iterator<Item = (PathBuf, bool)> + '_ {
        self.entries.iter().flat_map(|entry| {
            folder_roots(self.source, &entry.row.path)
                .filter(move |tree| !entry.trees.iter().any(|(p, _)| p == tree))
                .map(move |tree| (tree, entry.invalid))
        })
    }
    pub(super) fn extend_watch(
        registry: &Registry,
        home: &Path,
        source: SnapshotSource,
        roots: &mut Vec<(SnapshotSource, PathBuf)>,
    ) {
        for (root, _) in Self::entries(registry, home, source)
            .into_iter()
            .flat_map(|e| e.trees)
        {
            let pair = (source, root);
            if !roots.contains(&pair) {
                roots.push(pair)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
