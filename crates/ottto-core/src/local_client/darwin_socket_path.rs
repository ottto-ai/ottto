//! Select and validate the per-user fallback for an oversized Darwin socket address.

mod acl;
mod listener;

use super::LocalRequestError;
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::CStr;
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

const RESERVED: &str = "net.ottto";

/// How a socket address relates to Darwin's per-user `net.ottto` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reserved {
    /// An ordinary path outside the reserved directory.
    No,
    /// A path inside `<root>/net.ottto`, which gets the reserved checks.
    Root(PathBuf),
    /// The address needs the reserved directory, but Darwin's per-user
    /// directory is unavailable. Connect and bind both refuse.
    Unavailable,
}

impl Reserved {
    pub(super) fn bind(&self, path: &Path) -> Option<Result<UnixListener>> {
        match self {
            Reserved::No => None,
            Reserved::Root(root) => Some(listener::bind_reserved(root, path)),
            Reserved::Unavailable => Some(Err(unavailable())),
        }
    }

    pub(super) fn connect(
        &self,
        path: &Path,
        connect: impl FnOnce() -> std::result::Result<UnixStream, LocalRequestError>,
    ) -> std::result::Result<UnixStream, LocalRequestError> {
        match self {
            Reserved::No => connect(),
            Reserved::Root(root) => connect_checked(root, path, connect),
            Reserved::Unavailable => Err(LocalRequestError::UnsafeSocketPath(unavailable())),
        }
    }
}

fn unavailable() -> anyhow::Error {
    anyhow::anyhow!("Darwin user directory is unavailable for the local service socket")
}

fn user_directory() -> Option<PathBuf> {
    let mut bytes = [0u8; libc::PATH_MAX as usize];
    // SAFETY: confstr receives the full writable buffer, including the NUL.
    let count = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_DIR,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if count < 2 || count > bytes.len() {
        return None;
    }
    let path = Path::new(std::ffi::OsStr::from_bytes(
        CStr::from_bytes_with_nul(&bytes[..count]).ok()?.to_bytes(),
    ));
    path.is_absolute().then(|| path.components().collect())
}

fn fits(final_path: &Path) -> bool {
    let Some(parent) = final_path.parent() else {
        return false;
    };
    // Legacy listeners bind a sibling in a private .s<8 hex digits>/s.
    final_path.as_os_str().as_bytes().len() <= 103
        && parent.join(".s00000000/s").as_os_str().as_bytes().len() <= 103
}

/// Use the same spelling for a support override in the CLI and in launchd.
/// The longest existing prefix is resolved by the filesystem, so symlink
/// aliases and `..` through existing directories name one scope. Components
/// that do not exist yet stay literal.
pub fn normalize_support_dir(path: &Path) -> io::Result<PathBuf> {
    let absolute: PathBuf = std::path::absolute(path)?.components().collect();
    let components: Vec<_> = absolute.components().collect();
    for end in (1..=components.len()).rev() {
        let prefix: PathBuf = components[..end].iter().collect();
        if let Ok(mut resolved) = fs::canonicalize(&prefix) {
            resolved.extend(&components[end..]);
            return Ok(resolved);
        }
    }
    Ok(absolute)
}

/// `None` when the legacy address fits. Otherwise the short address, or the
/// legacy address marked unavailable when no short address can be computed.
pub(super) fn select(legacy: &Path, state: Option<&Path>) -> Option<(PathBuf, Reserved)> {
    select_in(legacy, state, user_directory())
}

fn select_in(
    legacy: &Path,
    state: Option<&Path>,
    root: Option<PathBuf>,
) -> Option<(PathBuf, Reserved)> {
    if fits(legacy) {
        return None;
    }
    let short = root.and_then(|root| {
        let scope = state
            .filter(|s| !s.as_os_str().is_empty())
            .or_else(|| legacy.parent())?;
        let scope = normalize_support_dir(scope).ok()?;
        let digest = Sha256::digest(scope.as_os_str().as_bytes());
        let name = format!(
            "s-{:016x}",
            u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 prefix"))
        );
        let short = root.join(RESERVED).join(name);
        fits(&short).then_some((short, Reserved::Root(root)))
    });
    Some(short.unwrap_or_else(|| (legacy.to_path_buf(), Reserved::Unavailable)))
}

/// Classify an explicit address. Aliases of the Darwin parent get the same
/// checks as computed paths; a reserved name with no Darwin directory refuses.
pub(super) fn classify(path: &Path) -> Reserved {
    match user_directory() {
        Some(root) => reserved_root_in(path, &root).map_or(Reserved::No, Reserved::Root),
        None if names_reserved(path) => Reserved::Unavailable,
        None => Reserved::No,
    }
}

fn names_reserved(path: &Path) -> bool {
    path.parent()
        .and_then(Path::file_name)
        .is_some_and(is_reserved_name)
}

// APFS volumes are usually case-insensitive, so any case of the reserved name
// can reach the same entry.
fn is_reserved_name(name: &std::ffi::OsStr) -> bool {
    name.as_bytes().eq_ignore_ascii_case(RESERVED.as_bytes())
}

fn reserved_root_in(path: &Path, root: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    // Identify the reserved entry by name under the Darwin root before
    // resolving it, so a link at that name is inspected rather than followed.
    if names_reserved(path) {
        let spelled_root = parent.parent()?;
        let same = spelled_root == root
            || darwin_var_alias(spelled_root, root)
            || fs::metadata(spelled_root)
                .ok()
                .zip(fs::metadata(root).ok())
                .is_some_and(|(spelled, root)| identity(&spelled) == identity(&root));
        if same {
            return Some(root.to_path_buf());
        }
    }
    // Any other spelling that resolves to the reserved directory is checked,
    // and the spelling check then refuses it.
    let canonical_root = fs::canonicalize(root).ok()?;
    let canonical = fs::canonicalize(parent).ok()?;
    (canonical.parent() == Some(canonical_root.as_path())
        && canonical.file_name().is_some_and(is_reserved_name))
    .then(|| root.to_path_buf())
}

fn darwin_var_alias(first: &Path, second: &Path) -> bool {
    fn alias(private: &Path, public: &Path) -> bool {
        private.starts_with("/private/var")
            && public.starts_with("/var")
            && private.strip_prefix("/private").ok() == public.strip_prefix("/").ok()
    }
    alias(first, second) || alias(second, first)
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments.
    unsafe { libc::geteuid() }
}

type Identity = (u64, u64);

fn identity(metadata: &Metadata) -> Identity {
    (metadata.dev(), metadata.ino())
}

fn check_root(metadata: &Metadata) -> Result<()> {
    ensure!(
        metadata.is_dir() && metadata.uid() == uid() && metadata.mode() & 0o022 == 0,
        "unsafe Darwin user directory for local service"
    );
    Ok(())
}

fn check_directory(metadata: &Metadata) -> Result<()> {
    ensure!(
        metadata.is_dir() && metadata.uid() == uid() && metadata.mode() & 0o7777 == 0o700,
        "unsafe local service socket directory"
    );
    Ok(())
}

fn metadata_if_present(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn check_spelling(root: &Metadata, path: &Path) -> Result<()> {
    let spelled = path
        .parent()
        .and_then(Path::parent)
        .context("local service socket path has no Darwin user directory")?;
    ensure!(
        identity(root) == identity(&fs::metadata(spelled)?),
        "local service socket path left its Darwin user directory"
    );
    Ok(())
}

// A missing directory or entry is ordinary startup. Dangling symlinks and
// entries that cannot be inspected are path refusals, even before connect.
fn snapshot(root_path: &Path, path: &Path) -> Result<Option<(Identity, Identity, Identity)>> {
    let root = fs::symlink_metadata(root_path).context("inspect Darwin user directory")?;
    check_root(&root)?;
    acl::check_path(root_path)?;
    check_spelling(&root, path)?;
    let dir = path
        .parent()
        .context("local service socket has no parent")?;
    let Some(directory) =
        metadata_if_present(dir).context("inspect local service socket directory")?
    else {
        return Ok(None);
    };
    check_directory(&directory)?;
    acl::check_path(dir)?;
    let Some(entry) = metadata_if_present(path).context("inspect local service socket entry")?
    else {
        return Ok(None);
    };
    ensure!(
        entry.file_type().is_socket() && entry.uid() == uid() && entry.mode() & 0o7777 == 0o600,
        "unsafe local service socket entry"
    );
    acl::check_path(path)?;
    Ok(Some((
        identity(&root),
        identity(&directory),
        identity(&entry),
    )))
}

fn connect_checked(
    root: &Path,
    path: &Path,
    connect: impl FnOnce() -> std::result::Result<UnixStream, LocalRequestError>,
) -> std::result::Result<UnixStream, LocalRequestError> {
    let checked = || snapshot(root, path).map_err(LocalRequestError::UnsafeSocketPath);
    let Some(before) = checked()? else {
        return Err(LocalRequestError::Connect(
            anyhow::Error::new(io::Error::from_raw_os_error(libc::ENOENT))
                .context(format!("connect socket {}", path.display())),
        ));
    };
    let stream = connect();
    let after = checked()?;
    if stream.is_ok() && after != Some(before) {
        return Err(LocalRequestError::UnsafeSocketPath(anyhow::anyhow!(
            "local service socket path changed while connecting"
        )));
    }
    stream
}

#[cfg(test)]
mod tests;
