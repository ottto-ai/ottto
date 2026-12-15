//! Select and validate the per-user fallback for an oversized Darwin socket address.

mod listener;

use super::LocalRequestError;
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::CStr;
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

pub use listener::bind_reserved;

const RESERVED: &str = "net.ottto";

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

/// Use the same absolute spelling for a support override in the CLI and in
/// launchd. Keep parent components so traversal across symlinks stays literal.
pub fn normalize_support_dir(path: &Path) -> io::Result<PathBuf> {
    Ok(std::path::absolute(path)?.components().collect())
}

pub(super) fn select(legacy: &Path, state: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    if fits(legacy) {
        return None;
    }
    let root = user_directory()?;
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
    fits(&short).then_some((short, root))
}

/// Explicit aliases of the Darwin parent get the same checks as computed paths.
pub(super) fn reserved_root(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let root = user_directory()?;
    if parent.ends_with(RESERVED) {
        let spelled_root = parent.parent()?;
        let same = spelled_root == root
            || darwin_var_alias(spelled_root, &root)
            || fs::metadata(spelled_root)
                .ok()
                .zip(fs::metadata(&root).ok())
                .is_some_and(|(spelled, root)| identity(&spelled) == identity(&root));
        if same {
            return Some(root);
        }
    }
    let canonical_root = fs::canonicalize(&root).ok()?;
    (fs::canonicalize(parent).ok()? == canonical_root.join(RESERVED)).then_some(root)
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
fn snapshot(root: &Path, path: &Path) -> Result<Option<(Identity, Identity, Identity)>> {
    let root = fs::symlink_metadata(root).context("inspect Darwin user directory")?;
    check_root(&root)?;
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
    let Some(entry) = metadata_if_present(path).context("inspect local service socket entry")?
    else {
        return Ok(None);
    };
    ensure!(
        entry.file_type().is_socket() && entry.uid() == uid() && entry.mode() & 0o7777 == 0o600,
        "unsafe local service socket entry"
    );
    Ok(Some((
        identity(&root),
        identity(&directory),
        identity(&entry),
    )))
}

pub(super) fn connect_checked(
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
