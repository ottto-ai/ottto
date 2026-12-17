//! Refuse macOS access control lists that grant another account access.
//!
//! The owner and mode checks alone miss an extended ACL: a directory or
//! socket with mode 0700 or 0600 can still allow another account to list,
//! add, delete or connect. Any `allow` entry whose qualifier is not this user
//! is refused, including inherit-only entries on the Darwin user directory, so
//! entries created inside an accepted directory cannot inherit a grant.
//! `deny` entries only narrow access and are accepted.

use anyhow::{bail, ensure, Result};
use std::ffi::{c_char, c_int, c_void, CString};
use std::io;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

// <sys/acl.h> and <membership.h> on Darwin.
const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ACL_EXTENDED_ALLOW: c_int = 1;
const ID_TYPE_UID: c_int = 0;

unsafe extern "C" {
    fn acl_get_link_np(path: *const c_char, kind: c_int) -> *mut c_void;
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_get_qualifier(entry: *mut c_void) -> *mut c_void;
    fn acl_free(object: *mut c_void) -> c_int;
    fn mbr_uuid_to_id(uuid: *const u8, id: *mut u32, id_type: *mut c_int) -> c_int;
}

/// Check the entry at `path` without following a final symlink.
pub(super) fn check_path(path: &Path) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: the path is NUL-terminated; a returned ACL is freed by `check`.
    check(unsafe { acl_get_link_np(path.as_ptr(), ACL_TYPE_EXTENDED) })
}

/// Check the directory held by `fd`.
pub(super) fn check_fd(fd: RawFd) -> Result<()> {
    // SAFETY: the caller holds the descriptor; a returned ACL is freed by `check`.
    check(unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) })
}

struct Owned(*mut c_void);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an ACL call that transfers ownership.
        unsafe { acl_free(self.0) };
    }
}

fn check(acl: *mut c_void) -> Result<()> {
    if acl.is_null() {
        let error = io::Error::last_os_error();
        // Darwin reports an entry with no extended ACL as ENOENT.
        return match error.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP) => Ok(()),
            _ => Err(anyhow::Error::new(error).context("read local service socket ACL")),
        };
    }
    let acl = Owned(acl);
    let mut which = ACL_FIRST_ENTRY;
    let mut entry = std::ptr::null_mut();
    // SAFETY: the ACL is live, and `entry` receives a pointer into it.
    while unsafe { acl_get_entry(acl.0, which, &mut entry) } == 0 {
        which = ACL_NEXT_ENTRY;
        let mut tag = 0;
        // SAFETY: `entry` belongs to the live ACL.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
            bail!("read local service socket ACL entry");
        }
        ensure!(
            tag != ACL_EXTENDED_ALLOW || names_this_user(entry),
            "local service socket path has an ACL that grants another account access"
        );
    }
    Ok(())
}

fn names_this_user(entry: *mut c_void) -> bool {
    // SAFETY: `entry` belongs to a live ACL; the returned UUID is freed by Owned.
    let qualifier = unsafe { acl_get_qualifier(entry) };
    if qualifier.is_null() {
        return false;
    }
    let qualifier = Owned(qualifier);
    let (mut id, mut kind) = (0, -1);
    // SAFETY: an extended entry's qualifier is a 16-byte UUID.
    let resolved =
        unsafe { mbr_uuid_to_id(qualifier.0.cast::<u8>().cast_const(), &mut id, &mut kind) } == 0;
    resolved && kind == ID_TYPE_UID && id == super::uid()
}
