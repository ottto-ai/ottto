//! Which workspaces the user trusted in Claude Code. The `/context` read runs
//! inside those, exactly as before, and from the fixed empty folder for every
//! other one. Every check fails closed: anything it cannot settle counts as
//! never trusted.

#[cfg(unix)]
use super::{git_command, read_git_command, GIT_COMMAND_TIMEOUT, GIT_STDOUT_MAX_BYTES};
#[cfg(unix)]
use crate::claude_spawn_gate::{acl_grants_no_access, open_dir, same_file, start_in_dir};
use ottto_core::bounded_file::{read_checked, Owner, Refusal};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Larger than any `.claude.json` seen in practice; a bigger file is skipped.
const TRUST_FILE_MAX_BYTES: usize = 64 * 1024 * 1024;
/// A `.git` file or a worktree's `gitdir` record holds one path.
#[cfg(unix)]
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
    /// large, not valid JSON, or a file or folder not under this user's control).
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
        let folder = WorkspaceFolder::open(workspace)?;
        #[cfg(unix)]
        if self.classify(&folder).is_some() {
            return Some(TrustedFolder(folder));
        }
        #[cfg(not(unix))]
        let _ = folder;
        None
    }

    #[cfg(unix)]
    fn classify(&self, workspace: &WorkspaceFolder) -> Option<()> {
        let mut dir = workspace.dir.try_clone().ok()?;
        let mut controls_tree = true;
        for candidate in workspace.path.ancestors() {
            if !matches_dir(candidate, &dir) {
                return None;
            }
            if self.counts(candidate) {
                return workspace.path_if_current().map(|_| ());
            }
            controls_tree = controls_tree && user_controlled(&dir);
            if has_git_entry(&dir).ok()? {
                if !controls_tree {
                    return None;
                }
                self.trusted_worktree(candidate, &dir)?;
                return workspace.path_if_current().map(|_| ());
            }
            let parent = open_at(&dir, c"..", libc::O_DIRECTORY).ok()?;
            let name = std::ffi::CString::new(candidate.file_name()?.as_bytes()).ok()?;
            let child = open_at(&parent, &name, libc::O_DIRECTORY).ok()?;
            if !same_file(&dir.metadata().ok()?, &child.metadata().ok()?) {
                return None;
            }
            dir = parent;
        }
        None
    }

    #[cfg(unix)]
    fn counts(&self, folder: &Path) -> bool {
        self.trusted.contains(folder) && !self.home.starts_with(folder)
    }

    /// Confirm both directions of the registration and ask Git about the
    /// main checkout through its opened directory.
    #[cfg(unix)]
    fn trusted_worktree(&self, root: &Path, root_dir: &fs::File) -> Option<()> {
        let dot_git = open_at(root_dir, c".git", 0).ok()?;
        if !user_controlled(&dot_git) {
            return None;
        }
        let link = read_git_link(&dot_git)?;
        let named = Path::new(link.strip_prefix("gitdir: ")?);
        let worktrees = named.parent()?;
        let common = worktrees.parent()?;
        let main = common.parent()?;
        if !named.is_absolute()
            || worktrees.file_name()? != "worktrees"
            || common.file_name()? != ".git"
            || !self.counts(main)
            || fs::canonicalize(main).ok()?.as_path() != main
        {
            return None;
        }

        let main_dir = open_dir(main, true).ok()?;
        let common_dir = open_at(&main_dir, c".git", libc::O_DIRECTORY).ok()?;
        let records = open_at(&common_dir, c"worktrees", libc::O_DIRECTORY).ok()?;
        let name = std::ffi::CString::new(named.file_name()?.as_bytes()).ok()?;
        let admin = open_at(&records, &name, libc::O_DIRECTORY).ok()?;
        if !matches_dir(main, &main_dir) || !matches_dir(named, &admin) {
            return None;
        }
        let backlink = open_at(&admin, c"gitdir", 0).ok()?;
        if Path::new(&read_git_link(&backlink)?) != root.join(".git") {
            return None;
        }
        let deadline = std::time::Instant::now() + GIT_COMMAND_TIMEOUT;
        let command = worktree_list_command(&common_dir)?;
        let listing = read_git_command(command, GIT_STDOUT_MAX_BYTES, deadline).ok()?;
        (live_worktree_listed(&listing, root.to_str()?)
            && matches_dir(main, &main_dir)
            && matches_dir(common, &common_dir)
            && matches_dir(named, &admin)
            && matches_dir(root, root_dir))
        .then_some(())
    }
}

#[cfg(unix)]
fn worktree_list_command(common_dir: &fs::File) -> Option<std::process::Command> {
    // Resolve both -C and --git-dir from the directory held open above.
    let mut command = git_command(
        Path::new("."),
        &["--git-dir=.", "worktree", "list", "--porcelain", "-z"],
        std::env::vars_os().map(|(name, _)| name),
    )
    .ok()?;
    start_in_dir(&mut command, common_dir).ok()?;
    Some(command)
}

#[cfg(unix)]
fn open_at(dir: &fs::File, name: &std::ffi::CStr, flags: libc::c_int) -> std::io::Result<fs::File> {
    // SAFETY: the parent descriptor and NUL-terminated name are live.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | flags,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn has_git_entry(dir: &fs::File) -> std::io::Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the directory descriptor is live and stat is valid output storage.
    let result = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c".git".as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::NotFound {
        return Ok(false);
    }
    Err(error)
}

#[cfg(unix)]
fn matches_dir(path: &Path, dir: &fs::File) -> bool {
    let Ok(opened) = dir.metadata() else {
        return false;
    };
    fs::symlink_metadata(path).is_ok_and(|named| named.is_dir() && same_file(&named, &opened))
}

/// The resolved name and, on Unix, the opened directory backing it.
#[derive(Debug)]
pub(super) struct WorkspaceFolder {
    path: PathBuf,
    #[cfg(unix)]
    dir: fs::File,
}

impl WorkspaceFolder {
    pub(super) fn open(workspace: &Path) -> Option<Self> {
        #[cfg(unix)]
        return Self::from_open_dir(workspace, open_dir(workspace, false).ok()?);
        #[cfg(not(unix))]
        Some(Self {
            path: fs::canonicalize(workspace).ok()?,
        })
    }

    #[cfg(unix)]
    pub(super) fn from_open_dir(path: &Path, dir: fs::File) -> Option<Self> {
        let folder = Self {
            path: fs::canonicalize(path).ok()?,
            dir,
        };
        folder.path_if_current()?;
        Some(folder)
    }

    /// The spelling passed with --add-dir must still name the original
    /// workspace before any of its on-disk metadata is attached.
    pub(super) fn still_names(&self, path: &Path) -> bool {
        fs::canonicalize(path).is_ok_and(|resolved| resolved == self.path)
            && self.path_if_current().is_some()
    }

    pub(super) fn path_if_current(&self) -> Option<&Path> {
        #[cfg(unix)]
        if !matches_dir(&self.path, &self.dir) || fs::canonicalize(&self.path).ok()? != self.path {
            return None;
        }
        Some(&self.path)
    }
}

/// A workspace the user trusted, held open from before its path was checked.
pub(super) struct TrustedFolder(WorkspaceFolder);

impl TrustedFolder {
    pub(super) fn workspace(&self) -> &WorkspaceFolder {
        &self.0
    }

    /// Starts the child in the directory whose trust was verified.
    pub(super) fn start_in(&self, command: &mut std::process::Command) -> std::io::Result<()> {
        #[cfg(unix)]
        return start_in_dir(command, &self.0.dir);
        #[cfg(not(unix))]
        {
            command.current_dir(&self.0.path);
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
    let slot = slot_dir.map(Path::to_path_buf);
    let check = move |path: &Path, opened: &fs::File| {
        let folders_ok = match &slot {
            Some(dir) => user_controlled_dir(dir),
            None => default_file_folders_ok(path, opened),
        };
        folders_ok && user_controlled(opened)
    };
    let read = read_checked(
        file,
        TRUST_FILE_MAX_BYTES,
        Owner::User,
        slot_dir.is_some(),
        check,
    );
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(Refusal::Missing) => return TrustFile::Missing,
        Err(_) => return TrustFile::Skipped,
    };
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

/// An open file's bytes, when it is a regular file of at most `max` bytes.
#[cfg(unix)]
pub(crate) fn read_regular(file: &fs::File, max: u64) -> Option<Vec<u8>> {
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > max {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= max).then_some(bytes)
}

#[cfg(unix)]
fn user_controlled_dir(dir: &Path) -> bool {
    open_dir(dir, true).is_ok_and(|dir| user_controlled(&dir))
}

#[cfg(not(unix))]
fn user_controlled_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.is_dir())
}

/// A linked default config requires both containing folders to be controlled,
/// and its resolved path must still name the file whose bytes were read.
fn default_file_folders_ok(file: &Path, opened: &fs::File) -> bool {
    let (Some(named_in), Ok(resolved)) = (file.parent(), fs::canonicalize(file)) else {
        return false;
    };
    let (Ok(named_in), Some(resolved_in)) = (fs::canonicalize(named_in), resolved.parent()) else {
        return false;
    };
    #[cfg(unix)]
    if !opened.metadata().is_ok_and(|opened| {
        fs::symlink_metadata(&resolved).is_ok_and(|named| same_file(&opened, &named))
    }) {
        return false;
    }
    #[cfg(not(unix))]
    let _ = opened;
    user_controlled_dir(&named_in) && user_controlled_dir(resolved_in)
}

#[cfg(unix)]
fn user_controlled(file: &fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    file.metadata().is_ok_and(|metadata| {
        // SAFETY: geteuid has no preconditions and cannot fail.
        metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o022 == 0
    }) && acl_grants_no_access(file)
}

#[cfg(not(unix))]
fn user_controlled(_file: &fs::File) -> bool {
    true
}

/// The first line of a small git link file (`.git` or `gitdir`).
#[cfg(unix)]
fn read_git_link(file: &fs::File) -> Option<String> {
    let text = String::from_utf8(read_regular(file, GIT_LINK_MAX_BYTES)?).ok()?;
    let line = text.lines().next()?.trim_end();
    (!line.is_empty()).then(|| line.to_string())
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn worktree_listing_uses_the_git_probe_settings() {
        let dir = fs::File::open(".").unwrap();
        let command = worktree_list_command(&dir).unwrap();
        let args: Vec<_> = command.get_args().collect();
        assert!(args.contains(&std::ffi::OsStr::new("core.fsmonitor=")));
        assert!(command.get_envs().any(|(key, value)| {
            key == "GIT_NO_LAZY_FETCH" && value == Some(std::ffi::OsStr::new("1"))
        }));
    }

    #[test]
    fn oversized_trust_file_is_skipped() {
        use std::io::Write;

        const CAP: usize = 64 * 1024 * 1024;
        let home = crate::test_scratch::ScratchDir::new("context-trust-cap");
        let mut file = fs::File::create(home.join(".claude.json")).unwrap();
        let mut json = br#"{"projects":{}}"#.to_vec();
        json.resize(CAP, b' ');
        file.write_all(&json).unwrap();
        drop(json);
        assert_eq!(ClaudeFolderTrust::load(&home, &[]).files_read, 1);

        file.write_all(b" ").unwrap();
        let trust = ClaudeFolderTrust::load(&home, &[]);
        assert_eq!(trust.files_skipped, 1);
    }

    #[test]
    fn repository_boundary_belongs_to_the_open_directory() {
        let root = crate::test_scratch::private_dir("context-held-repo-boundary")
            .canonicalize()
            .unwrap();
        let workspace = root.join("workspace");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        let trust = ClaudeFolderTrust {
            trusted: BTreeSet::from([root.clone()]),
            home: root.with_extension("home"),
            files_read: 0,
            files_missing: 0,
            files_skipped: 0,
        };
        let held = WorkspaceFolder::open(&workspace).unwrap();
        assert!(trust.classify(&held).is_none());

        fs::rename(&workspace, root.join("moved")).unwrap();
        fs::create_dir(&workspace).unwrap();
        assert!(has_git_entry(&held.dir).unwrap());
        assert!(trust.classify(&held).is_none());
        assert!(trust.trusted_folder(&workspace).is_some());
        fs::remove_dir_all(root).unwrap();
    }
}
