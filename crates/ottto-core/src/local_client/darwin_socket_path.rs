//! Darwin's sockaddr_un has 104 bytes including the terminating NUL.
//! Only oversized implicit defaults use the user directory supplied by Darwin.
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::CStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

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
    // The listener first binds a sibling in a private .s<8 hex digits>/s.
    final_path.as_os_str().as_bytes().len() <= 103
        && parent.join(".s00000000/s").as_os_str().as_bytes().len() <= 103
}

pub(super) fn select(legacy: PathBuf, state: Option<&Path>) -> PathBuf {
    if fits(&legacy) {
        return legacy;
    }
    let Some(root) = user_directory() else {
        return legacy;
    };
    let scope = state
        .filter(|s| !s.as_os_str().is_empty())
        .unwrap_or_else(|| legacy.parent().expect("home socket has parent"));
    let digest = Sha256::digest(scope.as_os_str().as_bytes());
    let name = format!(
        "s-{:016x}",
        u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 prefix"))
    );
    let short = root.join("net.ottto").join(name);
    if fits(&short) {
        short
    } else {
        legacy
    }
}

pub fn reserved_parent(path: &Path) -> bool {
    path.parent().is_some_and(|dir| {
        dir.ends_with("net.ottto")
            && user_directory().is_some_and(|root| dir == root.join("net.ottto"))
    })
}

/// Check reserved directory ownership before connecting or creating a listener.
/// Clients never create directories. Missing sockets use normal launch readiness.
pub fn check(path: &Path, server: bool) -> Result<()> {
    let Some(dir) = path.parent().filter(|d| d.ends_with("net.ottto")) else {
        return Ok(());
    };
    let Some(root) = user_directory() else {
        return Ok(());
    };
    if dir != root.join("net.ottto") {
        return Ok(());
    }
    check_reserved(&root, dir, path, server)
}

fn check_reserved(root: &Path, dir: &Path, path: &Path, server: bool) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let root_stat = fs::symlink_metadata(root)?;
    ensure!(
        root_stat.is_dir() && root_stat.uid() == uid && root_stat.mode() & 0o022 == 0,
        "unsafe Darwin user directory for local service"
    );
    if server {
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    let dir_stat = fs::symlink_metadata(dir).context("check local service socket directory")?;
    ensure!(
        dir_stat.is_dir() && dir_stat.uid() == uid && dir_stat.mode() & 0o777 == 0o700,
        "unsafe local service socket directory"
    );
    match fs::symlink_metadata(path) {
        Ok(m) => ensure!(
            m.file_type().is_socket() && m.uid() == uid && m.mode() & 0o077 == 0,
            "unsafe local service socket entry"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn byte_boundary_and_namespace_match_companion() {
        let p = |length: usize| {
            PathBuf::from("/")
                .join("a".repeat(length - 20))
                .join("ottto-service.sock")
        };
        assert_eq!(p(103).as_os_str().len(), 103);
        assert_eq!(select(p(103), None), p(103));
        let state = Path::new("/Users/example/Library/Application Support/Ottto");
        let selected = select(p(104), Some(state));
        assert!(fits(&selected));
        assert!(selected.ends_with("net.ottto/s-ba431c96cd2afe88"));
        assert_ne!(select(p(104), Some(Path::new("/another/state"))), selected);
        let unicode = PathBuf::from("/")
            .join("é".repeat(43))
            .join("ottto-service.sock");
        assert!(unicode.as_os_str().len() > 103);
        assert_eq!(select(unicode, Some(state)), selected);
    }

    #[test]
    fn private_directory_rejects_links_and_broad_modes_before_touching_entries() {
        let root = std::env::temp_dir().join(format!(
            "ottto-short-socket-{:016x}",
            getrandom::u64().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let dir = root.as_path().join("net.ottto");
        let entry = dir.join("s-fixture");
        symlink(root.as_path(), &dir).unwrap();
        assert!(check_reserved(root.as_path(), &dir, &entry, true).is_err());
        fs::remove_file(&dir).unwrap();
        check_reserved(root.as_path(), &dir, &entry, true).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_reserved(root.as_path(), &dir, &entry, true).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(root.as_path(), &entry).unwrap();
        assert!(check_reserved(root.as_path(), &dir, &entry, true).is_err());
        assert!(fs::symlink_metadata(entry).unwrap().is_symlink());
        fs::remove_dir_all(root).unwrap();
    }
}
