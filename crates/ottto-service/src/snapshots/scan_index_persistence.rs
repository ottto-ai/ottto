//! Scan index route identity and directory-relative native store operations.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

/// Storage binding only. Use the existing destination/store namespace, never
/// release identity or the scratch directory used by a side harness.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub source: Source,
    pub namespace_hash: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    Claude,
    Codex,
    Pi,
}

fn cstring(bytes: &[u8]) -> Result<std::ffi::CString> {
    std::ffi::CString::new(bytes).context("scan_index_invalid_component")
}
pub(super) fn open_at(dir: &File, name: &std::ffi::CStr, flags: i32) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
pub(super) fn unlink_at(dir: &File, name: &std::ffi::CStr) -> io::Result<()> {
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
pub(super) fn visit_storage_directory(
    dir: &File,
    mut visit: impl FnMut(&std::ffi::CStr) -> Result<()>,
) -> Result<()> {
    let file = open_at(dir, &cstring(b".")?, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let fd = std::os::fd::IntoRawFd::into_raw_fd(file);
    let pointer = unsafe { libc::fdopendir(fd) };
    if pointer.is_null() {
        unsafe {
            libc::close(fd);
        }
        bail!("scan_index_directory_scan");
    }
    struct Scan(*mut libc::DIR);
    impl Drop for Scan {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let scan = Scan(pointer);
    loop {
        #[cfg(target_os = "macos")]
        let errno = unsafe { libc::__error() };
        #[cfg(not(target_os = "macos"))]
        let errno = unsafe { libc::__errno_location() };
        unsafe {
            *errno = 0;
        }
        let entry = unsafe { libc::readdir(scan.0) };
        if entry.is_null() {
            ensure!(unsafe { *errno } == 0, "scan_index_directory_scan");
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        visit(name)?;
    }
    Ok(())
}
