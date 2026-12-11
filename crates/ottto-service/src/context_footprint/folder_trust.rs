//! Which workspaces the user trusted in Claude Code. The `/context` read runs
//! inside those, exactly as before, and from the fixed empty folder for every
//! other one. Every check fails closed: anything it cannot settle counts as
//! never trusted.

use super::{git_stdout_capped, ContextRoute, GIT_STDOUT_MAX_BYTES};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Larger than any `.claude.json` seen in practice; a bigger file is skipped.
const TRUST_FILE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// A `.git` file or a worktree's `gitdir` record holds one path.
const GIT_LINK_MAX_BYTES: u64 = 64 * 1024;

/// Each file's trusted folders from its last good parse. A file that cannot
/// be parsed in a cycle (for example while Claude Code rewrites it) keeps
/// those answers for that one cycle; then they are dropped.
static LAST_GOOD: Mutex<BTreeMap<PathBuf, BTreeSet<PathBuf>>> = Mutex::new(BTreeMap::new());

/// The folders the user trusted in Claude Code, read once per cycle. Trust is
/// the user's answer about a folder under whichever account they gave it, so
/// the default login's `~/.claude.json` and the `.claude.json` of every
/// Claude config slot Ottto registered all count, each read at most once. A
/// folder counts when it, or a folder above it, has
/// `hasTrustDialogAccepted: true`, or when it is a linked git worktree whose
/// main checkout has and lists it; this is the rule Claude Code applies to its
/// own working folder, which it keys by its resolved (symlink-free) path.
pub(super) struct ClaudeFolderTrust {
    trusted: BTreeSet<PathBuf>,
    /// Claude Code never keeps the home folder's trust past one session, so
    /// neither it nor a folder above it counts.
    home: PathBuf,
    /// Files read, absent, and skipped (unreadable, not a regular file, too
    /// large, not valid JSON, or a slot file not under this user's control).
    pub(super) files_read: usize,
    pub(super) files_missing: usize,
    pub(super) files_skipped: usize,
}

enum TrustFile {
    Missing,
    Skipped,
    Unparsed,
    Read(BTreeSet<PathBuf>),
}

impl ClaudeFolderTrust {
    pub(super) fn load(home: &Path, slot_config_dirs: &[PathBuf]) -> Self {
        // File -> the slot folder it belongs to (none for the default login).
        let mut files: BTreeMap<PathBuf, Option<&Path>> = slot_config_dirs
            .iter()
            .map(|dir| (dir.join(".claude.json"), Some(dir.as_path())))
            .collect();
        files.insert(home.join(".claude.json"), None);
        let mut trust = Self {
            trusted: BTreeSet::new(),
            home: fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf()),
            files_read: 0,
            files_missing: 0,
            files_skipped: 0,
        };
        let mut last_good = LAST_GOOD.lock().unwrap_or_else(PoisonError::into_inner);
        let mut good = BTreeMap::new();
        for (file, slot_dir) in files {
            let folders = match read_trust_file(&file, slot_dir) {
                TrustFile::Missing => {
                    trust.files_missing += 1;
                    continue;
                }
                TrustFile::Skipped => {
                    trust.files_skipped += 1;
                    continue;
                }
                TrustFile::Unparsed => {
                    trust.files_skipped += 1;
                    match last_good.remove(&file) {
                        Some(folders) => folders,
                        None => continue,
                    }
                }
                TrustFile::Read(folders) => {
                    trust.files_read += 1;
                    good.insert(file, folders.clone());
                    folders
                }
            };
            trust.trusted.extend(folders);
        }
        *last_good = good;
        trust
    }

    pub(super) fn route(&self, workspace: &Path) -> ContextRoute {
        if self.trusted.is_empty() {
            return ContextRoute::EmptyFolder;
        }
        // Claude Code keys a folder by its resolved path, as its working
        // folder reports it; a path that does not resolve is not trusted.
        let Ok(folder) = fs::canonicalize(workspace) else {
            return ContextRoute::EmptyFolder;
        };
        if folder.ancestors().any(|candidate| self.counts(candidate)) {
            return ContextRoute::Workspace;
        }
        match linked_worktree(&folder) {
            Some(link) if self.counts(&link.main) && listed_worktree(&link.main, &link.root) => {
                ContextRoute::Workspace
            }
            _ => ContextRoute::EmptyFolder,
        }
    }

    fn counts(&self, folder: &Path) -> bool {
        self.trusted.contains(folder) && !self.home.starts_with(folder)
    }
}

/// One `.claude.json`'s trusted folders. A slot's file is used only when it
/// and its folder are this user's and writable by no one else, and the file
/// itself is not a link.
fn read_trust_file(file: &Path, slot_dir: Option<&Path>) -> TrustFile {
    let (metadata, bytes) = match read_bounded(file, TRUST_FILE_MAX_BYTES, slot_dir.is_some()) {
        Bounded::Missing => return TrustFile::Missing,
        Bounded::Refused => return TrustFile::Skipped,
        Bounded::Bytes(metadata, bytes) => (metadata, bytes),
    };
    if let Some(dir) = slot_dir {
        let dir_ok =
            fs::symlink_metadata(dir).is_ok_and(|dir| dir.is_dir() && user_controlled(&dir));
        if !dir_ok || !user_controlled(&metadata) {
            return TrustFile::Skipped;
        }
    }
    let Some(config) = crate::mcp_inventory::parse_json(&bytes) else {
        return TrustFile::Unparsed;
    };
    TrustFile::Read(
        config
            .get("projects")
            .and_then(serde_json::Value::as_object)
            .into_iter()
            .flatten()
            .filter(|(_, project)| crate::mcp_inventory::project_trusted(project))
            .map(|(folder, _)| PathBuf::from(folder))
            .filter(|folder| folder.is_absolute())
            .collect(),
    )
}

enum Bounded {
    Missing,
    Refused,
    Bytes(fs::Metadata, Vec<u8>),
}

/// A regular file's bytes, read through the one handle that was checked:
/// opened without blocking (a pipe never stalls the cycle), and refused past
/// `max` bytes even if the file grows while it is read.
fn read_bounded(path: &Path, max: u64, no_follow: bool) -> Bounded {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
        if no_follow {
            flags |= libc::O_NOFOLLOW;
        }
        options.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = no_follow;
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Bounded::Missing,
        Err(_) => return Bounded::Refused,
    };
    let Ok(metadata) = file.metadata() else {
        return Bounded::Refused;
    };
    if !metadata.is_file() || metadata.len() > max {
        return Bounded::Refused;
    }
    let mut bytes = Vec::new();
    if file.take(max + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > max {
        return Bounded::Refused;
    }
    Bounded::Bytes(metadata, bytes)
}

#[cfg(unix)]
fn user_controlled(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0
}

#[cfg(not(unix))]
fn user_controlled(_metadata: &fs::Metadata) -> bool {
    true
}

struct WorktreeLink {
    /// The worktree's own folder (resolved), holding its `.git` file.
    root: PathBuf,
    /// The main checkout whose `.git/worktrees/` holds the worktree's record.
    main: PathBuf,
}

/// The linked git worktree holding `folder` (resolved), only when the link
/// holds both ways: the nearest `.git` above the folder is a regular file
/// naming an administrative folder directly inside a main checkout's
/// `.git/worktrees/`, and that folder's `gitdir` record names this `.git` file
/// by its exact resolved path. Records written with relative paths, links and
/// anything else are not followed.
fn linked_worktree(folder: &Path) -> Option<WorktreeLink> {
    let root = folder
        .ancestors()
        .find(|dir| fs::symlink_metadata(dir.join(".git")).is_ok())?;
    let dot_git = root.join(".git");
    if !fs::symlink_metadata(&dot_git).ok()?.is_file() {
        return None;
    }
    let named = read_git_link(&dot_git)?;
    let named = Path::new(named.strip_prefix("gitdir: ")?);
    if !named.is_absolute() {
        return None;
    }
    let admin = fs::canonicalize(named).ok()?;
    let worktrees = admin.parent()?;
    let common = worktrees.parent()?;
    if worktrees.file_name()? != "worktrees" || common.file_name()? != ".git" {
        return None;
    }
    if Path::new(&read_git_link(&admin.join("gitdir"))?) != dot_git {
        return None;
    }
    Some(WorktreeLink {
        root: root.to_path_buf(),
        main: common.parent()?.to_path_buf(),
    })
}

/// The first line of a small git link file (`.git` or `gitdir`).
fn read_git_link(path: &Path) -> Option<String> {
    let Bounded::Bytes(_, bytes) = read_bounded(path, GIT_LINK_MAX_BYTES, true) else {
        return None;
    };
    let text = String::from_utf8(bytes).ok()?;
    let line = text.lines().next()?.trim_end();
    (!line.is_empty()).then(|| line.to_string())
}

/// Whether `main`'s own `git worktree list` holds a live (not prunable)
/// record for exactly `root`.
fn listed_worktree(main: &Path, root: &Path) -> bool {
    let Some(root) = root.to_str() else {
        return false;
    };
    git_stdout_capped(
        main,
        &["worktree", "list", "--porcelain", "-z"],
        GIT_STDOUT_MAX_BYTES,
    )
    .is_ok_and(|listing| live_worktree_listed(&listing, root))
}

/// Parses NUL-delimited porcelain output: each record's fields end in NUL and
/// an empty field ends the record. Only complete records count.
pub(super) fn live_worktree_listed(listing: &[u8], root: &str) -> bool {
    let mut path: Option<&[u8]> = None;
    let mut prunable = false;
    let fields: Vec<&[u8]> = listing.split(|byte| *byte == 0).collect();
    // The part after the last NUL is not a finished field.
    for &field in &fields[..fields.len().saturating_sub(1)] {
        if field.is_empty() {
            if path == Some(root.as_bytes()) && !prunable {
                return true;
            }
            path = None;
            prunable = false;
        } else if let Some(listed) = field.strip_prefix(b"worktree ") {
            path = Some(listed);
        } else if field == b"prunable" || field.starts_with(b"prunable ") {
            prunable = true;
        }
    }
    false
}
