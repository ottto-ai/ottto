//! Which workspaces the user trusted in Claude Code. The `/context` read runs
//! inside those, exactly as before, and from the fixed empty folder for every
//! other one. Every check fails closed: anything it cannot settle counts as
//! never trusted.

use super::{git_stdout_capped, GIT_STDOUT_MAX_BYTES};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Larger than any `.claude.json` seen in practice; a bigger file is skipped.
const TRUST_FILE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// A `.git` file or a worktree's `gitdir` record holds one path.
const GIT_LINK_MAX_BYTES: u64 = 64 * 1024;

/// The folders the user trusted in Claude Code, read once per cycle. Trust is
/// the user's answer about a folder under whichever account they gave it, so
/// the default login's `~/.claude.json` and the `.claude.json` of every
/// Claude config slot Ottto registered all count, each read at most once. A
/// folder counts when it, or a folder above it up to the root of the git
/// repository it sits in, has `hasTrustDialogAccepted: true`, or when it is a
/// linked git worktree whose main checkout has and lists it; this is the rule
/// Claude Code applies to its own working folder, which it keys by its
/// resolved (symlink-free) path. A repository nested inside a trusted folder,
/// such as a clone or a submodule, needs its own answer.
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
        for (file, slot_dir) in files {
            match read_trust_file(&file, slot_dir) {
                TrustFile::Missing => trust.files_missing += 1,
                // Including a file that does not parse: it grants nothing.
                TrustFile::Skipped => trust.files_skipped += 1,
                TrustFile::Read(folders) => {
                    trust.files_read += 1;
                    trust.trusted.extend(folders);
                }
            }
        }
        trust
    }

    #[cfg(test)]
    pub(super) fn route(&self, workspace: &Path) -> super::ContextRoute {
        super::ContextRoute::of(self.trusted_folder(workspace).as_ref())
    }

    /// The workspace's folder when the user trusted it, opened before its
    /// path is checked, so the read starts in the directory that was checked.
    pub(super) fn trusted_folder(&self, workspace: &Path) -> Option<TrustedFolder> {
        if self.trusted.is_empty() {
            return None;
        }
        #[cfg(unix)]
        let dir = crate::claude_spawn_gate::open_dir(workspace, false).ok()?;
        // Claude Code keys a folder by its resolved path, as its working
        // folder reports it; a path that does not resolve is not trusted.
        let folder = fs::canonicalize(workspace).ok()?;
        // That path must name the directory opened above.
        #[cfg(unix)]
        if !same_file(&dir.metadata().ok()?, &fs::metadata(&folder).ok()?) {
            return None;
        }
        self.folder_trusted(&folder).then_some(TrustedFolder {
            #[cfg(unix)]
            dir,
            #[cfg(not(unix))]
            path: folder,
        })
    }

    fn folder_trusted(&self, folder: &Path) -> bool {
        // Trust reaches down from a folder above only to the root of the
        // repository `folder` sits in: each repository gets its own answer.
        for candidate in folder.ancestors() {
            if self.counts(candidate) {
                return true;
            }
            match fs::symlink_metadata(candidate.join(".git")) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                // Where its repository starts cannot be told.
                Err(_) => return false,
            }
        }
        linked_worktree(folder).is_some_and(|link| {
            self.counts(&link.main)
                && user_controls_tree(folder, &link.root)
                && listed_worktree(&link.main, &link.root)
        })
    }

    fn counts(&self, folder: &Path) -> bool {
        self.trusted.contains(folder) && !self.home.starts_with(folder)
    }
}

/// A workspace the user trusted, held open from before its path was checked.
pub(super) struct TrustedFolder {
    #[cfg(unix)]
    dir: fs::File,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl TrustedFolder {
    /// Starts `command`'s process in this directory, whatever the
    /// workspace's path names by then.
    pub(super) fn start_in(&self, command: &mut std::process::Command) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            crate::claude_spawn_gate::start_in_dir(command, &self.dir)
        }
        #[cfg(not(unix))]
        {
            command.current_dir(&self.path);
            Ok(())
        }
    }
}

/// One `.claude.json`'s trusted folders, used only when the file and the
/// folder holding it are this user's and writable by no one else. A slot's
/// file is never a link; the default one may be (a linked dotfiles setup),
/// and then both the folder of the link and the folder of the file it
/// resolves to must pass.
fn read_trust_file(file: &Path, slot_dir: Option<&Path>) -> TrustFile {
    let (metadata, bytes) = match read_bounded(file, TRUST_FILE_MAX_BYTES, slot_dir.is_some()) {
        Bounded::Missing => return TrustFile::Missing,
        Bounded::Refused => return TrustFile::Skipped,
        Bounded::Bytes(metadata, bytes) => (metadata, bytes),
    };
    let folders_ok = match slot_dir {
        Some(dir) => user_controlled_dir(dir),
        None => default_file_folders_ok(file, &metadata),
    };
    if !folders_ok || !user_controlled(&metadata) {
        return TrustFile::Skipped;
    }
    let Some(config) = crate::mcp_inventory::parse_json(&bytes) else {
        return TrustFile::Skipped;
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

fn user_controlled_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|dir| dir.is_dir() && user_controlled(&dir))
}

/// The default `.claude.json` was opened following links: the folder it is
/// named in and the folder of the file it resolves to must both be this
/// user's alone, and the resolved file must be the one that was read.
fn default_file_folders_ok(file: &Path, opened: &fs::Metadata) -> bool {
    let (Some(named_in), Ok(resolved)) = (file.parent(), fs::canonicalize(file)) else {
        return false;
    };
    let (Ok(named_in), Some(resolved_in)) = (fs::canonicalize(named_in), resolved.parent()) else {
        return false;
    };
    fs::metadata(&resolved).is_ok_and(|resolved| same_file(opened, &resolved))
        && user_controlled_dir(&named_in)
        && user_controlled_dir(resolved_in)
}

/// Whether this user alone controls `folder` and every folder above it up to
/// `root`: a worktree registration left behind at a path someone else has
/// since taken over must not lend its main checkout's trust.
fn user_controls_tree(folder: &Path, root: &Path) -> bool {
    for dir in folder.ancestors() {
        if !user_controlled_dir(dir) {
            return false;
        }
        if dir == root {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

#[cfg(not(unix))]
fn same_file(_left: &fs::Metadata, _right: &fs::Metadata) -> bool {
    true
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
    let link_file = fs::symlink_metadata(&dot_git).ok()?;
    if !link_file.is_file() || !user_controlled(&link_file) {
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
