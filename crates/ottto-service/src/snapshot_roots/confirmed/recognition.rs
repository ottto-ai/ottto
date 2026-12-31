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
                // A regular home file such as .claude.json needs no slot lookup.
                if !skip(&path)
                    && !support.starts_with(&path)
                    && entry.file_type().is_ok_and(|kind| kind.is_dir())
                {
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
        paths.retain(|path| !covered.contains(path) && marked(source, path));
        paths.sort_unstable();
        let before = self.rows.len();
        let mut comparisons = Comparisons::new();
        for path in &paths {
            if self
                .add_with(source, path, &covered, &mut comparisons)
                .is_err()
            {
                continue;
            }
            if let SnapshotSource::Codex = source {
                if overlaps_codex(path, &paths, &self.rows[..before], &covered, scan_homes)
                    .unwrap_or(true)
                {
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
        eprintln!(
            "transcript folders added source={} count={}",
            source.api_slug(),
            self.rows.len() - before
        );
        self.absent = false;
        true
    }
}

/// Compare basenames even across dates and archives. Never open a transcript.
fn overlaps_codex(
    candidate: &Path,
    marked: &[PathBuf],
    rows: &[super::Row],
    covered: &[PathBuf],
    scan_homes: &[PathBuf],
) -> io::Result<bool> {
    let source = SnapshotSource::Codex;
    let configured = covered
        .iter()
        .chain(scan_homes)
        .map(|home| (home.as_path(), !marked.contains(home)));
    let registered = rows
        .iter()
        .filter(|r| r.source == source)
        .map(|r| &r.path)
        // All marked peers count, including those rejected earlier in this pass.
        .chain(marked)
        .map(|home| (home.as_path(), false));
    let mut seen = HashSet::new();
    let mut names = HashSet::new();
    for (home, configured) in std::iter::once((candidate, false))
        .chain(configured)
        .chain(registered)
    {
        if !seen.insert(home) {
            continue;
        }
        if home != candidate && names.is_empty() {
            break;
        }
        for root in folder_roots(source, home) {
            // The existing scan can read a relocated configured root. Never
            // follow a link in a candidate or below any root.
            let metadata = if configured {
                fs::metadata(&root)
            } else {
                fs::symlink_metadata(&root)
            };
            match metadata {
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
                    }
                    if !kind.is_file() {
                        continue;
                    }
                    let name = entry.file_name();
                    if !crate::snapshots::transcript_path_admitted(source, Path::new(&name)) {
                        continue;
                    }
                    let bytes = name.as_encoded_bytes();
                    let session = bytes.strip_suffix(b".zst").unwrap_or(bytes);
                    if home == candidate {
                        names.insert(session.to_vec());
                    } else if names.contains(session) {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}
