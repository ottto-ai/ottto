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

pub(crate) type Checked<T> = std::result::Result<T, &'static str>;
const UNKNOWN: &str = "registry_unavailable";
const INVALID: &str = "invalid_folder";
const LINK: &str = "linked_tree";
const SHARED: &str = "shared_tree";
const FILE: &str = "transcript-folders.json";
type Identity = (u64, u64);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    pub(crate) source: SnapshotSource,
    pub(crate) id: String,
    pub(crate) path: PathBuf,
    device: u64,
    inode: u64,
    pub(crate) active: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registry {
    schema_version: u16,
    pub(crate) rows: Vec<Row>,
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
                    || !paths.insert((r.source.slot(), &r.path, r.active))
            })
        {
            return Err(UNKNOWN);
        }
        Ok(data)
    }

    pub(crate) fn save(&self, support: &Path) -> Checked<()> {
        let bytes = serde_json::to_vec(self).map_err(|_| "save_failed")?;
        ottto_core::write_owner_only_file_atomic(&support.join(FILE), &bytes)
            .map_err(|_| "save_failed")
    }

    pub(crate) fn add(&mut self, home: &Path, source: SnapshotSource, path: &Path) -> Checked<Row> {
        // A stopped tree can only be re-entered by its exact home.
        // Compare saved names before touching a possible descendant.
        if self.rows.iter().any(|row| {
            !row.active
                && row.path != path
                && (path.starts_with(&row.path) || row.path.starts_with(path))
        }) {
            return Err(SHARED);
        }
        let (device, inode) = directory(path)?;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| "save_failed")?;
        let row = Row {
            source,
            id: format!(
                "folder_{}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
            path: path.to_owned(),
            device,
            inode,
            active: true,
        };
        validate(
            &row,
            &legacy(home, source)?,
            &self.rows,
            &mut Default::default(),
        )?;
        self.rows.push(row.clone());
        Ok(row)
    }

    pub(crate) fn remove(&mut self, source: SnapshotSource, id: &str) -> Checked<()> {
        let at = self
            .rows
            .iter()
            .position(|r| r.active && r.source == source && r.id == id)
            .ok_or("stale_folder")?;
        let mut row = self.rows.remove(at);
        row.active = false;
        // A single tombstone keeps path custody across successive registrations.
        self.rows
            .retain(|r| r.active || r.source != source || r.path != row.path);
        self.rows.push(row);
        Ok(())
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
) -> Checked<Vec<(PathBuf, Identity)>> {
    let path = &row.path;
    let id = directory(path)?;
    if id != (row.device, row.inode) {
        return Err("stale_folder");
    }
    let mut trees = vec![];
    for root in folder_roots(row.source, path) {
        match directory(&root) {
            Ok(identity) => trees.push((root, identity)),
            Err("missing")
                if fs::symlink_metadata(&root).is_err_and(|e| e.kind() == ErrorKind::NotFound) => {}
            Err(reason) => return Err(reason),
        }
    }
    if trees.is_empty() {
        return Err(INVALID);
    }
    let others = rows.iter().filter(|r| r.active && r.id != row.id);
    for (other, source, stored) in legacy
        .iter()
        .map(|p| (p, row.source, None))
        .chain(others.map(|r| (&r.path, r.source, Some((r.device, r.inode)))))
    {
        if path == other {
            return Err("already_covered");
        }
        if stored == Some(id) {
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
                Err(_) if stored.is_some() && rows.iter().any(|r| r.id == row.id) => (),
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
    Ok(trees)
}

#[derive(PartialEq, Eq)]
struct Entry {
    row: Row,
    trees: Vec<(PathBuf, Identity)>,
}

/// An interrupted source stays interrupted for this pass, even after recovery.
pub(crate) struct Scope {
    support: PathBuf,
    home: PathBuf,
    source: SnapshotSource,
    entries: Vec<Entry>,
    stale: Cell<bool>,
}

impl Scope {
    pub(crate) fn capture(support: &Path, home: &Path, source: SnapshotSource) -> Result<Self> {
        let entries = Self::read(support, home, source).map_err(anyhow::Error::msg)?;
        Ok(Self {
            support: support.into(),
            home: home.into(),
            source,
            entries,
            stale: Cell::new(false),
        })
    }
    fn read(support: &Path, home: &Path, source: SnapshotSource) -> Checked<Vec<Entry>> {
        if !supported(source) {
            return Ok(vec![]);
        }
        Ok(Self::entries(&Registry::load(support)?, home, source))
    }
    fn entries(registry: &Registry, home: &Path, source: SnapshotSource) -> Vec<Entry> {
        let mut comparisons = Comparisons::new();
        let mut entries = vec![];
        let mut dirs = None;
        for row in registry.rows.iter().filter(|r| r.source == source) {
            let trees = if row.active {
                let legacy = dirs.get_or_insert_with(|| legacy(home, source));
                legacy
                    .as_ref()
                    .ok()
                    .and_then(|dirs| validate(row, dirs, &registry.rows, &mut comparisons).ok())
                    .unwrap_or_default()
            } else {
                vec![]
            };
            entries.push(Entry {
                row: row.clone(),
                trees,
            });
        }
        entries.sort_by(|a, b| a.row.id.cmp(&b.row.id));
        entries
    }
    pub(crate) fn current(&self) -> bool {
        if !self.stale.get()
            && Self::read(&self.support, &self.home, self.source)
                .is_ok_and(|now| now == self.entries)
        {
            return true;
        }
        self.stale.set(true);
        false
    }
    pub(crate) fn incomplete(&self) -> bool {
        self.entries
            .iter()
            .any(|e| e.row.active && e.trees.is_empty())
    }
    pub(crate) fn folders(&self) -> impl Iterator<Item = Folder> + '_ {
        self.entries
            .iter()
            .filter(|e| !e.trees.is_empty())
            .map(|e| Folder {
                source: self.source,
                kind: Kind::Confirmed,
                dir: e.row.path.clone(),
                id: e.row.id.clone(),
            })
    }
    pub(crate) fn registration(&self, root: &Path) -> Option<[u8; 39]> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.trees.iter().any(|(tree, _)| tree == root))?;
        entry.row.id.as_bytes().try_into().ok()
    }
    pub(crate) fn append(&self, roots: &mut Vec<PathBuf>) {
        for (root, _) in self.entries.iter().flat_map(|e| &e.trees) {
            if !roots.contains(root) {
                roots.push(root.clone())
            }
        }
    }
    pub(crate) fn admits_pin(&self, path: &Path) -> bool {
        self.entries
            .iter()
            .any(|e| e.trees.iter().any(|(t, _)| path.starts_with(t)))
            || !self
                .entries
                .iter()
                .any(|e| folder_roots(self.source, &e.row.path).any(|t| path.starts_with(t)))
    }
}

impl Scope {
    pub(crate) fn stopped_trees(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.entries
            .iter()
            .filter(|e| !e.row.active)
            .flat_map(|e| folder_roots(self.source, &e.row.path))
    }
    pub(crate) fn unavailable_trees(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.entries
            .iter()
            .filter(|e| e.row.active && e.trees.is_empty())
            .flat_map(|e| folder_roots(self.source, &e.row.path))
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
