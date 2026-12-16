//! Publish the short socket through a held directory without changing the umask.

use super::{acl, check_directory, check_root, check_spelling, identity, snapshot, uid, Identity};
use anyhow::{ensure, Context, Result};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;

const DIRECTORY_FLAGS: i32 = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const RESERVED_NAME: &CStr = c"net.ottto";
const SOCKET_NAME: &CStr = c"s";

/// Bind and publish a socket inside the checked Darwin user directory.
pub(super) fn bind_reserved(root_path: &Path, path: &Path) -> Result<UnixListener> {
    bind_with(root_path, path, |_| Ok(()))
}

fn bind_with(
    root_path: &Path,
    path: &Path,
    before_publish: impl FnOnce(&Path) -> Result<()>,
) -> Result<UnixListener> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(DIRECTORY_FLAGS)
        .open(root_path)
        .context("open Darwin user directory")?;
    let root_metadata = root.metadata()?;
    check_root(&root_metadata)?;
    acl::check_fd(root.as_raw_fd())?;
    check_spelling(&root_metadata, path)?;

    let directory = match open_dir(&root, RESERVED_NAME) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Set exact permissions before making net.ottto visible. Exclusive
            // rename leaves a competing creation untouched.
            let staged = PrivateDirectory::create(&root)?;
            match rename_exclusive(&root, &staged.name, &root, RESERVED_NAME) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error).context("publish local service socket directory"),
            }
            open_dir(&root, RESERVED_NAME)
        }
        result => result,
    }
    .context("open local service socket directory")?;
    let directory_metadata = directory.metadata()?;
    check_directory(&directory_metadata)?;
    acl::check_fd(directory.as_raw_fd())?;

    let entry = CString::new(
        path.file_name()
            .context("local service socket name is missing")?
            .as_bytes(),
    )?;
    let existing = socket_at(&directory, &entry)?;
    let mut stage = PrivateDirectory::create(&root)?;
    // Darwin bind takes a pathname. Use a fresh private staging directory in
    // the checked root, and confirm the socket appeared in the held staging fd.
    ensure!(
        identity(&fs::symlink_metadata(root_path)?) == identity(&root_metadata),
        "Darwin user directory changed before binding"
    );
    let staged_path = root_path
        .join(std::ffi::OsStr::from_bytes(stage.name.to_bytes()))
        .join("s");
    stage.check_path(staged_path.parent().expect("staged socket has parent"))?;
    let listener = UnixListener::bind(&staged_path).context("bind staged local service socket")?;
    stage.check_path(staged_path.parent().expect("staged socket has parent"))?;
    let staged_entry =
        stat_at(&stage.directory, SOCKET_NAME)?.context("staged socket is missing")?;
    ensure!(
        is_socket(&staged_entry) && staged_entry.st_uid == uid(),
        "unsafe staged local service socket"
    );
    stage.socket = Some(stat_identity(&staged_entry));
    chmod_at(&stage.directory, SOCKET_NAME, 0o600).context("chmod staged local service socket")?;
    ensure!(
        socket_at(&stage.directory, SOCKET_NAME)? == Some(stat_identity(&staged_entry)),
        "staged local service socket changed"
    );

    before_publish(path)?;
    let published_root = fs::symlink_metadata(root_path)?;
    let published_parent =
        fs::symlink_metadata(path.parent().context("socket parent is missing")?)?;
    check_root(&published_root)?;
    check_directory(&published_parent)?;
    check_spelling(&published_root, path)?;
    ensure!(
        identity(&published_root) == identity(&root_metadata)
            && identity(&published_parent) == identity(&directory_metadata),
        "local service socket directory changed before publication"
    );
    ensure!(
        socket_at(&directory, &entry)? == existing,
        "local service socket entry changed before publication"
    );
    if existing.is_some() {
        // SAFETY: the descriptor is held and the validated entry is a single component.
        io_status(unsafe { libc::unlinkat(directory.as_raw_fd(), entry.as_ptr(), 0) })
            .context("remove stale local service socket")?;
    }
    rename_exclusive(&stage.directory, SOCKET_NAME, &directory, &entry)
        .context("publish local service socket")?;
    stage.socket = None;
    ensure!(
        snapshot(root_path, path)?
            == Some((
                identity(&root_metadata),
                identity(&directory_metadata),
                stat_identity(&staged_entry)
            )),
        "local service socket path changed during publication"
    );
    Ok(listener)
}

fn io_status(status: i32) -> io::Result<()> {
    if status == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn stat_at(parent: &File, name: &CStr) -> io::Result<Option<libc::stat>> {
    let mut stat = MaybeUninit::uninit();
    // SAFETY: fstatat accepts the held directory, C string and writable result.
    let status = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    match io_status(status) {
        // SAFETY: the successful fstatat initialized the result.
        Ok(()) => Ok(Some(unsafe { stat.assume_init() })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn stat_identity(stat: &libc::stat) -> Identity {
    (stat.st_dev as u64, stat.st_ino)
}

fn is_socket(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFSOCK
}

fn socket_at(parent: &File, name: &CStr) -> Result<Option<Identity>> {
    let Some(stat) = stat_at(parent, name)? else {
        return Ok(None);
    };
    ensure!(
        is_socket(&stat) && stat.st_uid == uid() && stat.st_mode & 0o7777 == 0o600,
        "unsafe local service socket entry"
    );
    Ok(Some(stat_identity(&stat)))
}

fn open_dir(parent: &File, name: &CStr) -> io::Result<File> {
    // SAFETY: openat uses a held descriptor and a NUL-terminated component.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), DIRECTORY_FLAGS) };
    io_status(fd)?;
    // SAFETY: openat returned a newly owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn chmod_at(parent: &File, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: the parent is held and the C string is a single component.
    io_status(unsafe {
        libc::fchmodat(
            parent.as_raw_fd(),
            name.as_ptr(),
            mode,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })
}

fn rename_exclusive(from: &File, name: &CStr, to: &File, target: &CStr) -> io::Result<()> {
    // SAFETY: both descriptors are held and the names are single components.
    io_status(unsafe {
        libc::renameatx_np(
            from.as_raw_fd(),
            name.as_ptr(),
            to.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    })
}

struct PrivateDirectory<'a> {
    parent: &'a File,
    directory: File,
    name: CString,
    id: Identity,
    socket: Option<Identity>,
}

impl<'a> PrivateDirectory<'a> {
    fn create(parent: &'a File) -> Result<Self> {
        for _ in 0..16 {
            let mut random = [0; 4];
            getrandom::fill(&mut random)
                .map_err(|error| anyhow::anyhow!("random socket staging name: {error}"))?;
            let name = CString::new(format!(".s{:08x}", u32::from_ne_bytes(random)))?;
            // SAFETY: the parent is held and the C string is a single component.
            match io_status(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) }) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                result => result.context("create socket staging directory")?,
            }
            let stat = stat_at(parent, &name)?.context("socket staging directory disappeared")?;
            ensure!(
                stat.st_mode & libc::S_IFMT == libc::S_IFDIR && stat.st_uid == uid(),
                "unsafe socket staging directory"
            );
            let id = stat_identity(&stat);
            let ready = (|| -> Result<File> {
                chmod_at(parent, &name, 0o700).context("chmod socket staging directory")?;
                let directory = open_dir(parent, &name)?;
                let metadata = directory.metadata()?;
                ensure!(
                    identity(&metadata) == id,
                    "socket staging directory changed"
                );
                check_directory(&metadata)?;
                acl::check_fd(directory.as_raw_fd())?;
                Ok(directory)
            })();
            let directory = match ready {
                Ok(directory) => directory,
                Err(error) => {
                    remove_staging(parent, &name, id);
                    return Err(error);
                }
            };
            return Ok(Self {
                parent,
                directory,
                name,
                id,
                socket: None,
            });
        }
        anyhow::bail!("could not create a unique socket staging directory")
    }

    fn check_path(&self, path: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        check_directory(&metadata)?;
        ensure!(
            identity(&metadata) == self.id,
            "socket staging directory changed"
        );
        Ok(())
    }
}

fn remove_staging(parent: &File, name: &CStr, id: Identity) {
    if stat_at(parent, name).is_ok_and(|stat| stat.is_some_and(|stat| stat_identity(&stat) == id)) {
        // SAFETY: the descriptor is held, and the name is a single component.
        let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
    }
}

impl Drop for PrivateDirectory<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.socket {
            if stat_at(&self.directory, SOCKET_NAME)
                .is_ok_and(|stat| stat.is_some_and(|stat| stat_identity(&stat) == id))
            {
                // SAFETY: the staging descriptor is held, even if the name moved.
                let _ =
                    unsafe { libc::unlinkat(self.directory.as_raw_fd(), SOCKET_NAME.as_ptr(), 0) };
            }
        }
        remove_staging(self.parent, &self.name, self.id);
    }
}

#[cfg(test)]
mod tests;
