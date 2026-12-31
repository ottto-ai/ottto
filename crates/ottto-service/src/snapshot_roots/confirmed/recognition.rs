//! Shallow discovery of additional transcript homes during ordinary sync.
use super::{folder_roots, legacy, Comparisons, Registry, SnapshotSource};
use std::collections::HashSet;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

fn directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

fn marked(source: SnapshotSource, path: &Path) -> bool {
    let file = |name: &str| fs::symlink_metadata(path.join(name)).is_ok_and(|m| m.is_file());
    directory(path)
        && match source {
            SnapshotSource::ClaudeCode => {
                directory(&path.join("projects")) && (file(".claude.json") || file("settings.json"))
            }
            SnapshotSource::Codex => {
                file("config.toml") && folder_roots(source, path).any(|root| directory(&root))
            }
            SnapshotSource::Pi => false,
        }
}

impl Registry {
    /// The caller holds the sync lock. Keep the captured roster on a failed write.
    pub(crate) fn recognize(
        &mut self,
        support: &Path,
        home: &Path,
        source: SnapshotSource,
        scan_homes: &[PathBuf],
    ) -> bool {
        let (prefix, containers): (&str, &[&str]) = match source {
            SnapshotSource::ClaudeCode => (
                ".claude",
                &[
                    ".claude-profiles",
                    ".ccswap/accounts",
                    ".ccam/accounts",
                    ".claude-switch/profiles",
                    ".claudeswitch/accounts",
                    "Library/Application Support/claude-account/profiles",
                ],
            ),
            SnapshotSource::Codex => (
                ".codex",
                &[
                    ".cxs/accounts",
                    "Library/Application Support/codex-profile-switcher/profiles",
                ],
            ),
            SnapshotSource::Pi => return false,
        };
        let skip = |path: &Path| {
            path.starts_with(support)
                || self
                    .rows
                    .iter()
                    .any(|r| r.source == source && r.path == path)
        };
        let mut paths = Vec::new();
        for container in std::iter::once("").chain(containers.iter().copied()) {
            let mut root = home.to_owned();
            if !Path::new(container).iter().all(|part| {
                root.push(part);
                !skip(&root) && directory(&root)
            }) {
                continue;
            }
            let Ok(entries) = fs::read_dir(root) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if (container.is_empty()
                    && (!name.as_encoded_bytes().starts_with(prefix.as_bytes()) || name == prefix))
                    || name == ".claude-swap-backup"
                {
                    continue;
                }
                let path = entry.path();
                if !skip(&path) && !support.starts_with(&path) {
                    paths.push(path);
                }
            }
        }
        if paths.is_empty() {
            return false;
        }
        let Ok(covered) = legacy(home, source) else {
            return false;
        };
        paths.sort_unstable();
        let before = self.rows.len();
        let mut comparisons = Comparisons::new();
        for path in paths {
            if covered.contains(&path)
                || !marked(source, &path)
                || self
                    .add_with(source, &path, &covered, &mut comparisons)
                    .is_err()
            {
                continue;
            }
            if let SnapshotSource::Codex = source {
                if overlaps_codex(&path, &self.rows, &covered, scan_homes).unwrap_or(true) {
                    self.rows.pop();
                }
            }
        }
        if before == self.rows.len() {
            return false;
        }
        if self.save(support).is_err() {
            self.rows.truncate(before);
            return false;
        }
        self.absent = false;
        true
    }
}

/// Compare basenames even across dates and archives. Never open a transcript.
fn overlaps_codex(
    candidate: &Path,
    rows: &[super::Row],
    covered: &[PathBuf],
    scan_homes: &[PathBuf],
) -> io::Result<bool> {
    let source = SnapshotSource::Codex;
    let earlier = rows.iter().filter(|r| r.source == source).map(|r| &r.path);
    let homes = covered
        .iter()
        .chain(earlier)
        .chain(scan_homes)
        .map(PathBuf::as_path);
    let mut seen = HashSet::new();
    let mut names = HashSet::new();
    for home in std::iter::once(candidate)
        .chain(homes)
        .filter(|p| seen.insert(*p))
    {
        if home != candidate && names.is_empty() {
            break;
        }
        for root in folder_roots(source, home) {
            match fs::symlink_metadata(&root) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
                Ok(m) if !m.is_dir() => continue,
                Ok(_) => (),
            }
            let mut dirs = vec![root];
            while let Some(dir) = dirs.pop() {
                for entry in fs::read_dir(dir)? {
                    let entry = entry?;
                    let kind = entry.file_type()?;
                    if kind.is_dir() {
                        dirs.push(entry.path());
                    } else if kind.is_file() {
                        let name = entry.file_name();
                        if home != candidate {
                            if names.contains(&name) {
                                return Ok(true);
                            }
                        } else if crate::snapshots::transcript_path_admitted(
                            source,
                            Path::new(&name),
                        ) {
                            names.insert(name);
                        }
                    }
                }
            }
        }
    }
    Ok(false)
}
