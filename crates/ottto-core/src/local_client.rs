#[cfg(target_os = "macos")]
pub mod darwin_socket_path;

use crate::{OTTTO_SERVICE_SOCKET_NAME, OTTTO_SOCKET_ENV};
use anyhow::{Context, Result};
use ottto_protocol::{LocalControlRequest, LocalControlResponse};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Read/write bound for ordinary control-socket commands. These reply quickly,
/// so a tight bound surfaces a wedged daemon fast.
pub const LOCAL_CONTROL_SOCKET_TIMEOUT: Duration = Duration::from_secs(45);

/// Read/write bound for agent-status refresh commands. The daemon refreshes
/// agent status by collecting and uploading telemetry for every connected
/// source **serially** (Codex, Claude Code, Pi), and each source's
/// collect+upload round-trip can take ~18s in the worst case — far over the 10s
/// ordinary bound. Too short a bound here makes a slow-but-alive refresh look
/// like a dead daemon, so refresh commands get a budget well above the summed
/// server-side worst case.
pub const LOCAL_CONTROL_REFRESH_TIMEOUT: Duration = Duration::from_secs(180);

/// Why a control-socket round-trip failed, so the caller can decide whether an
/// autostart kickstart is warranted.
#[derive(Debug)]
pub enum LocalRequestError {
    /// The control socket could not be connected: the daemon is not accepting
    /// connections (not running, wrong socket path). Autostarting it is the
    /// right recovery.
    Connect(anyhow::Error),
    /// The reserved socket path failed its filesystem checks.
    UnsafeSocketPath(anyhow::Error),
    /// The connection succeeded but the request/response round-trip failed
    /// (write, read timeout, or parse), at the step named. A read timeout here
    /// means the daemon is alive but busy; kickstarting it would needlessly
    /// restart healthy work.
    Transport(LocalRequestStage, anyhow::Error),
}

/// The step of a connected exchange that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalRequestStage {
    /// Sending the request.
    Write,
    /// Waiting for or reading the response.
    Read,
    /// Decoding the response.
    Parse,
}

impl LocalRequestStage {
    fn as_str(self) -> &'static str {
        match self {
            LocalRequestStage::Write => "write",
            LocalRequestStage::Read => "read",
            LocalRequestStage::Parse => "parse",
        }
    }
}

impl LocalRequestError {
    /// True when the failure happened before a connection was established, i.e.
    /// the daemon is not accepting connections and an autostart is warranted.
    pub fn is_connect_failure(&self) -> bool {
        matches!(self, LocalRequestError::Connect(_))
    }

    /// The step that failed: `connect`, `socket_path`, `write`, `read` or `parse`.
    pub fn stage(&self) -> &'static str {
        match self {
            LocalRequestError::Connect(_) => "connect",
            LocalRequestError::UnsafeSocketPath(_) => "socket_path",
            LocalRequestError::Transport(stage, _) => stage.as_str(),
        }
    }

    /// A short cause with no path in it: the step that failed and how, with the errno name when
    /// the OS reported one. For example `connect: connection refused (ECONNREFUSED)`,
    /// `read: timed out (deadline passed)` or `parse: connection closed before a full response`.
    pub fn cause(&self) -> String {
        let error = match self {
            LocalRequestError::Connect(error)
            | LocalRequestError::UnsafeSocketPath(error)
            | LocalRequestError::Transport(_, error) => error,
        };
        format!("{}: {}", self.stage(), describe_failure(error))
    }

    /// Unwrap to the underlying error for callers that only need the message.
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            LocalRequestError::Connect(error)
            | LocalRequestError::UnsafeSocketPath(error)
            | LocalRequestError::Transport(_, error) => error,
        }
    }
}

impl std::fmt::Display for LocalRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LocalRequestError::Connect(error)
            | LocalRequestError::UnsafeSocketPath(error)
            | LocalRequestError::Transport(_, error) => {
                write!(f, "{error:#}")
            }
        }
    }
}

/// The deadline of a deadline-bound request passed; [`LocalRequestError::cause`] reports it as a
/// timeout rather than as the OS error of the call it cut short.
#[derive(Debug, thiserror::Error)]
#[error("local request deadline passed{0}")]
struct DeadlinePassed(&'static str);

/// A short, path-free summary of how `error` failed: the errno name and text, a timeout, a bad
/// response, or the innermost message only when it names no path. Used for local-request causes
/// and for autostart failures in cloud connect output.
pub fn failure_summary(error: &anyhow::Error) -> String {
    describe_failure(error)
}

/// How `error` failed, without the path its context names.
fn describe_failure(error: &anyhow::Error) -> String {
    for cause in error.chain() {
        if cause.downcast_ref::<DeadlinePassed>().is_some() {
            return "timed out (deadline passed)".to_string();
        }
        if let Some(error) = cause.downcast_ref::<io::Error>() {
            let kind = error.kind().to_string();
            return match error.raw_os_error() {
                Some(code) => format!("{kind} ({})", errno_name(code)),
                None => kind,
            };
        }
        if let Some(error) = cause.downcast_ref::<serde_json::Error>() {
            return if error.is_eof() {
                "connection closed before a full response".to_string()
            } else {
                "invalid response".to_string()
            };
        }
    }
    // Only a message that names no path: contexts and some messages carry the socket path or
    // the LaunchAgent plist path.
    let root = error.root_cause().to_string();
    if root.contains('/') || root.contains('\\') {
        "failed".to_string()
    } else {
        root
    }
}

/// The symbolic name of an errno a control-socket call can report.
#[cfg(unix)]
fn errno_name(code: i32) -> String {
    let name = match code {
        libc::ENOENT => "ENOENT",
        libc::EACCES => "EACCES",
        libc::EPERM => "EPERM",
        libc::ECONNREFUSED => "ECONNREFUSED",
        libc::ECONNRESET => "ECONNRESET",
        libc::ECONNABORTED => "ECONNABORTED",
        libc::EPIPE => "EPIPE",
        libc::ENOTCONN => "ENOTCONN",
        libc::ETIMEDOUT => "ETIMEDOUT",
        libc::EAGAIN => "EAGAIN",
        libc::EINTR => "EINTR",
        libc::EINPROGRESS => "EINPROGRESS",
        libc::EALREADY => "EALREADY",
        libc::EISCONN => "EISCONN",
        libc::ENOTSOCK => "ENOTSOCK",
        libc::EPROTOTYPE => "EPROTOTYPE",
        libc::ENAMETOOLONG => "ENAMETOOLONG",
        libc::ENOTDIR => "ENOTDIR",
        libc::ELOOP => "ELOOP",
        libc::EMFILE => "EMFILE",
        libc::ENFILE => "ENFILE",
        libc::ENOBUFS => "ENOBUFS",
        libc::ENOMEM => "ENOMEM",
        libc::EBADF => "EBADF",
        libc::EINVAL => "EINVAL",
        _ => return format!("errno {code}"),
    };
    name.to_string()
}

#[cfg(not(unix))]
fn errno_name(code: i32) -> String {
    format!("errno {code}")
}

impl std::error::Error for LocalRequestError {}

pub fn default_socket_path() -> PathBuf {
    LocalSocketPath::resolve(None).path
}

/// A resolved socket address with the Darwin directory selected for a short default.
#[derive(Debug, Clone)]
pub struct LocalSocketPath {
    path: PathBuf,
    #[cfg(target_os = "macos")]
    reserved: darwin_socket_path::Reserved,
}

impl From<PathBuf> for LocalSocketPath {
    fn from(path: PathBuf) -> Self {
        Self {
            #[cfg(target_os = "macos")]
            reserved: darwin_socket_path::classify(&path),
            path,
        }
    }
}

impl AsRef<Path> for LocalSocketPath {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl LocalSocketPath {
    /// The address named by `--socket`, then `OTTTO_SERVICE_SOCKET`, then the
    /// default. The CLI and the service resolve it the same way.
    pub fn resolve(explicit: Option<PathBuf>) -> Self {
        let explicit = explicit.or_else(|| std::env::var(OTTTO_SOCKET_ENV).ok().map(PathBuf::from));
        let home = std::env::var("HOME").ok().map(PathBuf::from);
        let support = std::env::var("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR")
            .ok()
            .map(PathBuf::from);
        Self::resolve_in(home.as_deref(), support.as_deref(), explicit)
    }

    /// Launchd jobs, and users following older instructions, name the legacy
    /// default explicitly. That address means the default, so an oversized
    /// one selects the same validated short address everywhere.
    fn resolve_in(
        home: Option<&Path>,
        support_dir: Option<&Path>,
        explicit: Option<PathBuf>,
    ) -> Self {
        match (explicit, home) {
            (Some(path), Some(home)) if names_legacy_default(&path, home) => {
                Self::for_home(home, support_dir)
            }
            (Some(path), _) => path.into(),
            (None, Some(home)) => Self::for_home(home, support_dir),
            (None, None) => Self::from(std::env::temp_dir().join(OTTTO_SERVICE_SOCKET_NAME)),
        }
    }

    /// Normal computed socket shared by launchd registration and clients.
    pub fn for_home(home: &Path, support_dir: Option<&Path>) -> Self {
        let legacy = legacy_socket_path(home);
        #[cfg(target_os = "macos")]
        if let Some((path, reserved)) = darwin_socket_path::select(&legacy, support_dir) {
            return Self { path, reserved };
        }
        #[cfg(not(target_os = "macos"))]
        let _ = support_dir;
        Self {
            path: legacy,
            #[cfg(target_os = "macos")]
            reserved: darwin_socket_path::Reserved::No,
        }
    }

    /// Whether the legacy default is too long, so the address lives under
    /// Darwin's per-user directory (or refuses when that is unavailable).
    #[cfg(target_os = "macos")]
    pub fn requires_reserved_directory(&self) -> bool {
        self.reserved != darwin_socket_path::Reserved::No
    }

    /// Bind a reserved address through its held, checked directory. `None`
    /// for an ordinary path; an error when the Darwin directory is unavailable.
    #[cfg(target_os = "macos")]
    pub fn bind_reserved(&self) -> Option<Result<std::os::unix::net::UnixListener>> {
        self.reserved.bind(&self.path)
    }

    pub fn request_with_timeout(
        &self,
        request: &LocalControlRequest,
        timeout: Duration,
    ) -> std::result::Result<LocalControlResponse, LocalRequestError> {
        #[cfg(unix)]
        let response = request_with_timeout(self, request, timeout);
        #[cfg(not(unix))]
        let response = request_unix_socket_with_timeout(&self.path, request, timeout);
        response
    }

    pub fn request_until(
        &self,
        request: &LocalControlRequest,
        deadline: Instant,
    ) -> std::result::Result<LocalControlResponse, LocalRequestError> {
        #[cfg(unix)]
        let response = request_until_retrying(self, request, deadline, REFUSED_CONNECT_RETRY);
        #[cfg(not(unix))]
        let response = request_unix_socket_until(&self.path, request, deadline);
        response
    }

    pub fn probe_until(
        &self,
        request: &LocalControlRequest,
        deadline: Instant,
    ) -> std::result::Result<LocalControlResponse, LocalRequestError> {
        #[cfg(unix)]
        let response = request_until_retrying(self, request, deadline, Duration::ZERO);
        #[cfg(not(unix))]
        let response = request_unix_socket_until(&self.path, request, deadline);
        response
    }
}

fn legacy_socket_path(home: &Path) -> PathBuf {
    home.join("Library/Application Support/Ottto")
        .join(OTTTO_SERVICE_SOCKET_NAME)
}

/// Whether `path` is the legacy default under `home`, spelled through any
/// path to the same home directory. A launchd job keeps the HOME spelling of
/// its registration, which can differ from the HOME it later runs with.
fn names_legacy_default(path: &Path, home: &Path) -> bool {
    if path == legacy_socket_path(home) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let suffix = legacy_socket_path(Path::new(""));
        if !path.ends_with(&suffix) {
            return false;
        }
        let Some(spelled_home) = path
            .ancestors()
            .nth(suffix.components().count())
            .filter(|spelled| spelled.is_absolute())
        else {
            return false;
        };
        let identity = |path: &Path| {
            std::fs::metadata(path)
                .ok()
                .map(|metadata| (metadata.dev(), metadata.ino()))
        };
        identity(spelled_home).is_some_and(|spelled| identity(home) == Some(spelled))
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn connect_checked(
    socket: &LocalSocketPath,
    connect: impl FnOnce(&Path) -> Result<std::os::unix::net::UnixStream>,
) -> std::result::Result<std::os::unix::net::UnixStream, LocalRequestError> {
    let path = socket.as_ref();
    let connect = || {
        connect(path)
            .with_context(|| format!("connect socket {}", path.display()))
            .map_err(LocalRequestError::Connect)
    };
    #[cfg(target_os = "macos")]
    let stream = socket.reserved.connect(path, connect);
    #[cfg(not(target_os = "macos"))]
    let stream = connect();
    stream
}

#[cfg(unix)]
pub fn request_unix_socket(
    path: &std::path::Path,
    request: &LocalControlRequest,
) -> Result<LocalControlResponse> {
    request_unix_socket_with_timeout(path, request, LOCAL_CONTROL_SOCKET_TIMEOUT)
        .map_err(LocalRequestError::into_anyhow)
}

/// Like [`request_unix_socket`] but with a caller-chosen read/write timeout, and
/// a typed error that distinguishes a pre-connect failure (the daemon is not
/// accepting connections) from a post-connect transport failure (the daemon is
/// alive but the round-trip stalled or failed). Callers use that distinction to
/// avoid kickstarting a daemon that is merely busy.
#[cfg(unix)]
pub fn request_unix_socket_with_timeout(
    path: &std::path::Path,
    request: &LocalControlRequest,
    timeout: Duration,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    LocalSocketPath::from(path.to_path_buf()).request_with_timeout(request, timeout)
}

#[cfg(unix)]
fn request_with_timeout(
    socket: &LocalSocketPath,
    request: &LocalControlRequest,
    timeout: Duration,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    use std::os::unix::net::UnixStream;

    let path = socket.as_ref();
    let mut stream = connect_checked(socket, |path| UnixStream::connect(path).map_err(Into::into))?;

    // Once connected, every remaining step (timeout setup, write, read, parse)
    // is a transport failure: the daemon is alive, so a read timeout means it is
    // busy, not absent.
    let mut stage = LocalRequestStage::Write;
    let mut exchange = || -> Result<LocalControlResponse> {
        stream
            .set_write_timeout(Some(timeout))
            .with_context(|| format!("set socket write timeout {}", path.display()))?;
        stream
            .set_read_timeout(Some(timeout))
            .with_context(|| format!("set socket read timeout {}", path.display()))?;
        let request = serde_json::to_vec(request)?;
        stream
            .write_all(&request)
            .with_context(|| format!("write socket request {}", path.display()))?;
        stream
            .shutdown(Shutdown::Write)
            .with_context(|| format!("finish socket request {}", path.display()))?;

        stage = LocalRequestStage::Read;
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .with_context(|| format!("read socket response {}", path.display()))?;
        stage = LocalRequestStage::Parse;
        serde_json::from_str(&response)
            .with_context(|| format!("parse socket response {}", path.display()))
    };

    let result = exchange();
    result.map_err(|error| LocalRequestError::Transport(stage, error))
}

/// Like [`request_unix_socket_with_timeout`], but the whole exchange (connect, write, then read)
/// must finish by `deadline`. The connect is non-blocking and retried or polled only until then,
/// so a full listen queue cannot hold it; each write gets only the time left, and each read
/// starts only once `poll` (bounded by the time left) reports something to read, so a daemon that
/// stalls or trickles its reply cannot stretch the exchange past the deadline, as a per-call
/// timeout would allow. Errors classify the same way: failing to connect (by the deadline
/// included) is `Connect`, everything after is `Transport`.
///
/// A connect refused while the socket file is there is retried for up to
/// [`REFUSED_CONNECT_RETRY`] (and never past `deadline`) before it counts as a connect failure:
/// macOS refuses a connect outright when the listener's queue is full, so a daemon whose accept
/// loop is momentarily behind would otherwise look like one that is not running.
#[cfg(unix)]
pub fn request_unix_socket_until(
    path: &std::path::Path,
    request: &LocalControlRequest,
    deadline: Instant,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    LocalSocketPath::from(path.to_path_buf()).request_until(request, deadline)
}

/// [`request_unix_socket_until`] with no retry of a refused connect, for callers that already
/// poll a starting daemon (the autostart boot loop) and must not add a window to every probe.
#[cfg(unix)]
pub fn request_unix_socket_until_once(
    path: &std::path::Path,
    request: &LocalControlRequest,
    deadline: Instant,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    LocalSocketPath::from(path.to_path_buf()).probe_until(request, deadline)
}

#[cfg(unix)]
fn request_until_retrying(
    socket: &LocalSocketPath,
    request: &LocalControlRequest,
    deadline: Instant,
    refused_retry: Duration,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;

    let path = socket.as_ref();
    let mut stream = connect_until_accepting(socket, deadline, refused_retry)?;
    let retryable = |kind: ErrorKind| {
        matches!(
            kind,
            ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
        )
    };
    let left = || -> Result<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(DeadlinePassed("").into());
        }
        Ok(left)
    };
    let mut stage = LocalRequestStage::Write;
    let mut exchange = || -> Result<LocalControlResponse> {
        // The only read timeout, set before the daemon can answer: a backstop, since each read
        // below starts only once `poll` reports something to read. Never set after the daemon
        // may have answered: when it closes, XNU marks this socket unable to send or receive and
        // refuses `setsockopt` with EINVAL, even with the answer still unread, so a per-read
        // timeout failed answers that a fast daemon had sent in full.
        stream.set_read_timeout(Some(left()?))?;
        let request = serde_json::to_vec(request)?;
        let mut sent = 0;
        while sent < request.len() {
            // Safe to set: the daemon answers only once it has the whole request.
            stream.set_write_timeout(Some(left()?))?;
            match stream.write(&request[sent..]) {
                Ok(0) => {
                    return Err(io::Error::from(ErrorKind::WriteZero))
                        .with_context(|| format!("write socket request {}", path.display()));
                }
                Ok(written) => sent += written,
                // A timed-out call loops back to `left`, which ends the exchange at the deadline.
                Err(error) if retryable(error.kind()) => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("write socket request {}", path.display()))
                }
            }
        }
        match stream.shutdown(Shutdown::Write) {
            // The daemon parsed the request, answered and closed first; its answer is read below.
            Err(error) if error.kind() == ErrorKind::NotConnected => {}
            other => {
                other.with_context(|| format!("finish socket request {}", path.display()))?;
            }
        }
        stage = LocalRequestStage::Read;
        let mut response = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            poll_until(stream.as_raw_fd(), libc::POLLIN, deadline, "")
                .with_context(|| format!("read socket response {}", path.display()))?;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(error) if retryable(error.kind()) => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("read socket response {}", path.display()))
                }
            }
        }
        stage = LocalRequestStage::Parse;
        serde_json::from_slice(&response)
            .with_context(|| format!("parse socket response {}", path.display()))
    };

    let result = exchange();
    result.map_err(|error| LocalRequestError::Transport(stage, error))
}

/// Longest a deadline-bound request keeps retrying a connect that the socket file's listener
/// refused (see [`request_unix_socket_until`]). Long enough for a busy accept loop to catch up;
/// short enough that a stale socket file left by a daemon that is gone delays the autostart only
/// briefly.
#[cfg(unix)]
const REFUSED_CONNECT_RETRY: Duration = Duration::from_secs(3);

/// [`connect_until`], retrying a refused connect while `path` is a socket file, for at most
/// `refused_retry` from the first attempt and never past `deadline`. Any other failure, a missing
/// socket file, or the end of that window returns the last error as is; no attempt starts once
/// the window has closed.
#[cfg(unix)]
fn connect_until_accepting(
    socket: &LocalSocketPath,
    deadline: Instant,
    refused_retry: Duration,
) -> std::result::Result<std::os::unix::net::UnixStream, LocalRequestError> {
    use std::os::unix::fs::FileTypeExt;

    let path = socket.as_ref();
    let give_up = deadline.min(Instant::now() + refused_retry);
    loop {
        let error = match connect_checked(socket, |path| connect_until(path, deadline)) {
            Ok(stream) => return Ok(stream),
            Err(error) => error,
        };
        let left = give_up.saturating_duration_since(Instant::now());
        let refused = matches!(&error, LocalRequestError::Connect(cause)
            if cause.chain().filter_map(|error| error.downcast_ref::<io::Error>())
                .any(|error| error.raw_os_error() == Some(libc::ECONNREFUSED)));
        if left.is_zero()
            || !refused
            || !std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
        {
            return Err(error);
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
        if Instant::now() >= give_up {
            return Err(error);
        }
    }
}

/// A Unix stream connect that gives up at `deadline`. Hand-written on `libc` because the
/// workspace has no socket crate with a deadline-bound connect.
///
/// - The path must be a non-empty pathname: an empty one (an empty `OTTTO_SERVICE_SOCKET`
///   included) is refused before any socket exists, so it can never become a Linux abstract
///   address that skips the daemon socket's filesystem permissions.
/// - The socket is created close-on-exec (atomically where the platform allows), and on Apple
///   platforms with `SO_NOSIGPIPE`, as std's own Unix stream would be.
/// - It is non-blocking while it connects: Linux answers a full listen queue with `EAGAIN`
///   (retried, with pauses capped by the time left) where a blocking connect would wait for
///   room. An in-progress connect is polled until it completes or the deadline passes. The
///   returned stream is blocking again.
#[cfg(unix)]
fn connect_until(
    path: &std::path::Path,
    deadline: Instant,
) -> Result<std::os::unix::net::UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let left = || -> Result<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(DeadlinePassed(" before connecting").into());
        }
        Ok(left)
    };
    let bytes = path.as_os_str().as_bytes();
    anyhow::ensure!(!bytes.is_empty(), "the socket path is empty");
    left()?;
    // SAFETY: sockaddr_un is plain data; all-zero is a valid empty address.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    anyhow::ensure!(
        !bytes.contains(&0) && bytes.len() < address.sun_path.len(),
        "socket path cannot be a Unix socket address"
    );
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        address.sun_len = length as u8;
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: plain socket(2); the descriptor is owned (and closed) by `socket` below.
    let fd = unsafe { libc::socket(libc::AF_UNIX, kind, 0) };
    anyhow::ensure!(fd >= 0, "create socket: {}", io::Error::last_os_error());
    // SAFETY: `fd` is a new descriptor nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let fd = socket.as_raw_fd();
    let flags = |get: libc::c_int, set: libc::c_int, add: libc::c_int, on: bool| -> Result<()> {
        // SAFETY: fcntl on a descriptor this function owns.
        let current = unsafe { libc::fcntl(fd, get) };
        anyhow::ensure!(
            current >= 0,
            "read socket flags: {}",
            io::Error::last_os_error()
        );
        let next = if on { current | add } else { current & !add };
        // SAFETY: as above.
        let done = unsafe { libc::fcntl(fd, set, next) };
        anyhow::ensure!(
            done >= 0,
            "set socket flags: {}",
            io::Error::last_os_error()
        );
        Ok(())
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        // No SOCK_CLOEXEC here (std does the same on these platforms).
        flags(libc::F_GETFD, libc::F_SETFD, libc::FD_CLOEXEC, true)?;
        flags(libc::F_GETFL, libc::F_SETFL, libc::O_NONBLOCK, true)?;
    }
    #[cfg(target_vendor = "apple")]
    {
        let on: libc::c_int = 1;
        // SAFETY: SO_NOSIGPIPE reads one c_int.
        let set = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const on).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        anyhow::ensure!(set == 0, "set SO_NOSIGPIPE: {}", io::Error::last_os_error());
    }
    loop {
        // SAFETY: `address` is a valid sockaddr_un of `length` bytes.
        let connected = unsafe {
            libc::connect(
                fd,
                (&raw const address).cast::<libc::sockaddr>(),
                length as libc::socklen_t,
            )
        };
        if connected == 0 {
            break;
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            // An interrupted connect carries on; the retry reports EALREADY, EISCONN or the
            // outcome.
            Some(libc::EINTR) => {}
            // The listen queue is full: try again until the deadline.
            Some(libc::EAGAIN) => std::thread::sleep(left()?.min(Duration::from_millis(10))),
            Some(libc::EINPROGRESS | libc::EALREADY) => {
                wait_connected(fd, deadline)?;
                break;
            }
            // An earlier, interrupted attempt completed.
            Some(libc::EISCONN) => break,
            _ => return Err(error.into()),
        }
        left()?;
    }
    flags(libc::F_GETFL, libc::F_SETFL, libc::O_NONBLOCK, false)?;
    Ok(std::os::unix::net::UnixStream::from(socket))
}

/// Polls `fd` for `events` until it reports any event or `deadline` passes, and returns what it
/// reported. Polls again after an interrupt or a wake before the deadline (the wait is rounded up
/// to whole milliseconds, so rounding alone never wakes it early), and refuses `POLLNVAL`.
/// `waiting` completes the deadline error, such as `" while connecting"`.
#[cfg(unix)]
fn poll_until(
    fd: std::os::fd::RawFd,
    events: libc::c_short,
    deadline: Instant,
    waiting: &'static str,
) -> Result<libc::c_short> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(DeadlinePassed(waiting).into());
        }
        let wait =
            libc::c_int::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX);
        let mut poll = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut poll, 1, wait) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            continue;
        }
        anyhow::ensure!(poll.revents & libc::POLLNVAL == 0, "invalid socket");
        return Ok(poll.revents);
    }
}

/// Waits for an in-progress connect on `fd` until `deadline` (see [`poll_until`]), and accepts
/// the connect only once the socket reports writable and `SO_ERROR` (read in full) is zero.
#[cfg(unix)]
fn wait_connected(fd: std::os::fd::RawFd, deadline: Instant) -> Result<()> {
    let revents =
        poll_until(fd, libc::POLLOUT, deadline, " while connecting").context("wait for connect")?;
    let mut status: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: SO_ERROR writes at most `size` bytes into `status`.
    let read = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut status).cast::<libc::c_void>(),
            &mut size,
        )
    };
    anyhow::ensure!(
        read == 0,
        "read connect status: {}",
        io::Error::last_os_error()
    );
    anyhow::ensure!(
        size as usize == std::mem::size_of::<libc::c_int>(),
        "read connect status: unexpected option length {size}"
    );
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status).into());
    }
    anyhow::ensure!(
        revents & libc::POLLOUT != 0,
        "connect ended without a writable socket (revents {revents:#x})"
    );
    Ok(())
}

#[cfg(not(unix))]
pub fn request_unix_socket(
    path: &std::path::Path,
    _request: &LocalControlRequest,
) -> Result<LocalControlResponse> {
    anyhow::bail!("unix socket transport is not supported: {}", path.display())
}

#[cfg(not(unix))]
pub fn request_unix_socket_with_timeout(
    path: &std::path::Path,
    _request: &LocalControlRequest,
    _timeout: Duration,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    Err(LocalRequestError::Connect(anyhow::anyhow!(
        "unix socket transport is not supported: {}",
        path.display()
    )))
}

#[cfg(not(unix))]
pub fn request_unix_socket_until(
    _path: &std::path::Path,
    _request: &LocalControlRequest,
    _deadline: Instant,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    Err(LocalRequestError::Connect(anyhow::anyhow!(
        "unix socket transport is not supported"
    )))
}

#[cfg(not(unix))]
pub fn request_unix_socket_until_once(
    path: &std::path::Path,
    request: &LocalControlRequest,
    deadline: Instant,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    request_unix_socket_until(path, request, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ottto_protocol::{LocalClientKind, LocalControlCommand, LOCAL_CONTROL_PROTOCOL_VERSION};

    pub(super) fn status_request() -> LocalControlRequest {
        LocalControlRequest {
            request_id: "req_local_client_status".to_string(),
            protocol_version: LOCAL_CONTROL_PROTOCOL_VERSION,
            token: Some("token".to_string()),
            client_kind: Some(LocalClientKind::Cli),
            client_install_owner: None,
            command: LocalControlCommand::Status {
                refresh_agent_status: false,
                retry_relay_authorization: false,
            },
        }
    }

    #[test]
    fn default_socket_path_uses_env_override() {
        let old = std::env::var(OTTTO_SOCKET_ENV).ok();
        unsafe { std::env::set_var(OTTTO_SOCKET_ENV, "/tmp/ottto-test.sock") };
        assert_eq!(default_socket_path(), PathBuf::from("/tmp/ottto-test.sock"));
        match old {
            Some(value) => unsafe { std::env::set_var(OTTTO_SOCKET_ENV, value) },
            None => unsafe { std::env::remove_var(OTTTO_SOCKET_ENV) },
        }
    }

    /// A job registered while HOME named the home through another path still
    /// names the default when launchd starts it with the account's spelling.
    /// The home is oversized, so on macOS the default is the short address.
    #[cfg(unix)]
    #[test]
    fn a_job_registered_under_another_home_spelling_resolves_the_default() {
        let root = std::env::temp_dir().join(format!(
            "ottto-home-spelling-{:016x}",
            getrandom::u64().unwrap()
        ));
        let home = root.join("h".repeat(120));
        let other = root.join("other");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir(&other).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&home, &alias).unwrap();

        // The job's `--socket` is the legacy default under the HOME that
        // registered it.
        let registered = legacy_socket_path(&alias);
        let launched = LocalSocketPath::resolve_in(Some(&home), None, Some(registered));
        let default = LocalSocketPath::for_home(&home, None);
        assert_eq!(launched.as_ref(), default.as_ref());
        #[cfg(target_os = "macos")]
        assert!(launched.requires_reserved_directory());
        let reverse =
            LocalSocketPath::resolve_in(Some(&alias), None, Some(legacy_socket_path(&home)));
        assert_eq!(
            reverse.as_ref(),
            LocalSocketPath::for_home(&alias, None).as_ref()
        );

        // The same layout under a different directory is a custom path.
        let custom = legacy_socket_path(&other);
        let custom_socket = LocalSocketPath::resolve_in(Some(&home), None, Some(custom.clone()));
        assert_eq!(custom_socket.as_ref(), custom.as_path());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_control_timeout_covers_slow_agent_status_refreshes() {
        assert!(LOCAL_CONTROL_SOCKET_TIMEOUT >= Duration::from_secs(45));
    }

    #[cfg(unix)]
    #[test]
    fn request_unix_socket_times_out_when_daemon_accepts_without_reply() {
        use std::os::unix::net::UnixListener;
        use std::thread;

        let path = std::env::temp_dir().join(format!(
            "ottto-local-client-timeout-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind timeout test socket");
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept timeout client");
            thread::sleep(Duration::from_millis(250));
        });

        let error =
            request_unix_socket_with_timeout(&path, &status_request(), Duration::from_millis(50))
                .expect_err("stalled daemon response should time out");
        assert!(
            matches!(error, LocalRequestError::Transport(..)),
            "a stalled reply after a successful connect is a transport failure, not a connect failure: {error:#}"
        );
        assert!(
            error.to_string().contains("read socket response"),
            "{error:#}"
        );
        let _ = std::fs::remove_file(&path);
        server.join().expect("timeout test server joins");
    }

    /// [behaviour] A daemon that accepts, then trickles whitespace forever, never trips a per-call
    /// read timeout. The deadline-bound exchange still ends at its deadline as a transport failure.
    #[cfg(unix)]
    #[test]
    fn request_unix_socket_until_bounds_a_trickling_reply_by_wall_clock() {
        use std::os::unix::net::UnixListener;
        use std::thread;

        let path =
            std::env::temp_dir().join(format!("ottto-lc-trickle-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind trickle test socket");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept trickle client");
            let mut request = Vec::new();
            let _ = stream.read_to_end(&mut request);
            // One byte of JSON whitespace every 50 ms for up to 5 s: never a whole reply.
            for _ in 0..100 {
                if stream.write_all(b" ").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });

        let started = Instant::now();
        let error = request_unix_socket_until(
            &path,
            &status_request(),
            started + Duration::from_millis(400),
        )
        .expect_err("a trickling reply must end at the deadline");
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(
            matches!(error, LocalRequestError::Transport(..)),
            "{error:#}"
        );
        assert!(
            error.to_string().contains("read socket response"),
            "{error:#}"
        );
        let _ = std::fs::remove_file(&path);
        server.join().expect("trickle test server joins");
    }

    /// [behaviour] A listener whose queue is full: a blocking Linux connect would wait for room
    /// indefinitely. The deadline-bound connect gives up at the deadline, as a connect failure.
    #[cfg(target_os = "linux")]
    #[test]
    fn request_unix_socket_until_gives_up_on_a_full_listen_queue_at_the_deadline() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixListener, UnixStream};

        let path =
            std::env::temp_dir().join(format!("ottto-lc-backlog-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind backlog test socket");
        // Room for one connection that is never accepted; a second finds the queue full.
        // SAFETY: listen(2) on the listener's own descriptor.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let _queued = UnixStream::connect(&path).expect("first connection fits the queue");

        let started = Instant::now();
        let error = request_unix_socket_until(
            &path,
            &status_request(),
            started + Duration::from_millis(300),
        )
        .expect_err("a full queue must end at the deadline");
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert!(error.is_connect_failure(), "{error:#}");
        drop(listener);
        let _ = std::fs::remove_file(&path);
    }

    /// A listener that answers one request with an empty payload.
    #[cfg(unix)]
    fn answer(stream: &mut std::os::unix::net::UnixStream) {
        let mut request = Vec::new();
        stream.read_to_end(&mut request).expect("read request");
        let response = LocalControlResponse {
            request_id: "req_local_client_status".to_string(),
            ok: true,
            payload: Some(serde_json::json!({})),
            error: None,
        };
        stream
            .write_all(&serde_json::to_vec(&response).expect("response serializes"))
            .expect("write response");
    }

    /// [behaviour] A daemon that answers as soon as the request parses, as the real one does,
    /// then closes with much of a large answer still unread. On macOS the closed socket refuses
    /// `setsockopt` (EINVAL), so a read timeout reset per read failed this exchange; the client
    /// waits in `poll` instead and reads the whole answer.
    #[cfg(unix)]
    #[test]
    fn request_unix_socket_until_reads_an_answer_the_daemon_closed_after_sending() {
        use std::os::unix::net::UnixListener;

        let path =
            std::env::temp_dir().join(format!("ottto-lc-closed-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind closed-answer test socket");
        let blob = "x".repeat(256 * 1024);
        let answer = serde_json::to_vec(&LocalControlResponse {
            request_id: "req_local_client_status".to_string(),
            ok: true,
            payload: Some(serde_json::json!({ "blob": blob })),
            error: None,
        })
        .expect("response serializes");
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept client");
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while serde_json::from_slice::<serde_json::Value>(&request).is_err() {
                    let read = stream.read(&mut chunk).expect("read request");
                    assert!(read > 0, "the request ended before it parsed");
                    request.extend_from_slice(&chunk[..read]);
                }
                stream.write_all(&answer).expect("write answer");
                // Dropped here: closed right after the last byte is queued.
            }
        });
        for _ in 0..3 {
            let response = request_unix_socket_until(
                &path,
                &status_request(),
                Instant::now() + Duration::from_secs(10),
            )
            .expect("the whole answer is read");
            assert_eq!(
                response
                    .payload
                    .as_ref()
                    .and_then(|payload| payload["blob"].as_str()),
                Some(blob.as_str())
            );
        }
        server.join().expect("closed-answer test server joins");
        let _ = std::fs::remove_file(&path);
    }

    /// [behaviour] A daemon whose accept loop is behind, with its listen queue full. macOS
    /// refuses the connect outright (`ECONNREFUSED`, as if nothing listened); Linux answers
    /// `EAGAIN`. Either way the deadline-bound request waits for the queue to drain and gets
    /// the answer, instead of reporting a daemon that is not running.
    #[cfg(unix)]
    #[test]
    fn request_unix_socket_until_waits_for_a_full_listen_queue_to_drain() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixListener, UnixStream};

        let path = std::env::temp_dir().join(format!("ottto-lc-full-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind full-queue test socket");
        // A queue with room for one connection, then connections nobody accepts until it is
        // full. On Linux a blocking connect would wait for room, so it takes one connection,
        // which fills a queue of backlog 0.
        let backlog = if cfg!(target_vendor = "apple") { 1 } else { 0 };
        // SAFETY: listen(2) on the listener's own descriptor.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), backlog) }, 0);
        let first = UnixStream::connect(&path).expect("first connection fits the queue");
        #[cfg(not(target_vendor = "apple"))]
        let queued = vec![first];
        #[cfg(target_vendor = "apple")]
        let queued = {
            let mut queued = vec![first];
            loop {
                // The condition this test reproduces: a plain connect is refused, as if the
                // daemon were not running.
                match UnixStream::connect(&path) {
                    Ok(stream) => {
                        queued.push(stream);
                        assert!(queued.len() < 64, "the listen queue never filled");
                    }
                    Err(refused) => {
                        assert_eq!(
                            refused.raw_os_error(),
                            Some(libc::ECONNREFUSED),
                            "{refused}"
                        );
                        break queued;
                    }
                }
            }
        };
        let waiting = queued.len();
        let server = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            // First in, first accepted: the queued connections, then the request.
            for _ in 0..waiting {
                let (stream, _) = listener.accept().expect("accept a queued connection");
                drop(stream);
            }
            let (mut stream, _) = listener.accept().expect("accept the request");
            answer(&mut stream);
        });

        let started = Instant::now();
        let response =
            request_unix_socket_until(&path, &status_request(), started + Duration::from_secs(10))
                .expect("the request waits for the queue to drain");
        assert!(response.ok);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        server.join().expect("full-queue test server joins");
        drop(queued);
        let _ = std::fs::remove_file(&path);
    }

    /// [behaviour] A socket file nothing listens on any more (a daemon that is gone): the refused
    /// connect is retried only for the short window, then reported as a connect failure, so the
    /// caller's autostart still runs. Its cause names the step and the errno, with no path.
    #[cfg(unix)]
    #[test]
    fn request_unix_socket_until_gives_up_on_a_stale_socket_after_the_retry_window() {
        use std::os::unix::net::UnixListener;

        let path = std::env::temp_dir().join(format!("ottto-lc-stale-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        drop(UnixListener::bind(&path).expect("bind stale test socket"));
        assert!(path.exists(), "the socket file outlives its listener");

        let started = Instant::now();
        let error =
            request_unix_socket_until(&path, &status_request(), started + Duration::from_secs(30))
                .expect_err("nothing listens");
        let elapsed = started.elapsed();
        assert!(elapsed >= REFUSED_CONNECT_RETRY, "{elapsed:?}");
        assert!(
            elapsed < REFUSED_CONNECT_RETRY + Duration::from_secs(2),
            "{elapsed:?}"
        );
        assert!(error.is_connect_failure(), "{error:#}");
        assert_eq!(error.cause(), "connect: connection refused (ECONNREFUSED)");

        // A short deadline ends the retry with it.
        let started = Instant::now();
        let error = request_unix_socket_until(
            &path,
            &status_request(),
            started + Duration::from_millis(300),
        )
        .expect_err("nothing listens");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert!(error.is_connect_failure(), "{error:#}");
        let _ = std::fs::remove_file(&path);
    }

    /// [behaviour] Each failure's cause names the step that failed and how: a missing socket, a
    /// daemon that never answers by the deadline, and one that closes without answering.
    #[cfg(unix)]
    #[test]
    fn request_errors_name_the_failed_step_and_errno() {
        use std::os::unix::net::UnixListener;

        let path = std::env::temp_dir().join(format!("ottto-lc-cause-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let error = request_unix_socket_until(
            &path,
            &status_request(),
            Instant::now() + Duration::from_secs(5),
        )
        .expect_err("no socket");
        assert_eq!(error.stage(), "connect");
        assert_eq!(error.cause(), "connect: entity not found (ENOENT)");

        let listener = UnixListener::bind(&path).expect("bind cause test socket");
        let server = std::thread::spawn(move || {
            // The first client gets no answer before its deadline; the second gets none at all.
            let (mut silent, _) = listener.accept().expect("accept silent client");
            let mut request = Vec::new();
            let _ = silent.read_to_end(&mut request);
            let (mut closing, _) = listener.accept().expect("accept closing client");
            let _ = closing.read_to_end(&mut request);
            drop(closing);
            drop(silent);
        });
        let error = request_unix_socket_until(
            &path,
            &status_request(),
            Instant::now() + Duration::from_millis(300),
        )
        .expect_err("no answer by the deadline");
        assert_eq!(error.stage(), "read");
        assert_eq!(error.cause(), "read: timed out (deadline passed)");
        let error = request_unix_socket_until(
            &path,
            &status_request(),
            Instant::now() + Duration::from_secs(5),
        )
        .expect_err("closed without an answer");
        assert_eq!(
            error.cause(),
            "parse: connection closed before a full response"
        );
        assert!(!error.cause().contains(".sock"));
        server.join().expect("cause test server joins");
        let _ = std::fs::remove_file(&path);
    }

    /// [behaviour] An empty socket path (an empty `OTTTO_SERVICE_SOCKET` override resolves to
    /// one) is refused before any socket exists. On Linux it would otherwise address the
    /// unnamed abstract socket: a listener bound there never sees the request.
    #[cfg(unix)]
    #[test]
    fn request_unix_socket_until_refuses_an_empty_socket_path() {
        #[cfg(target_os = "linux")]
        let abstract_listener = {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr, UnixListener};
            SocketAddr::from_abstract_name(b"")
                .and_then(|address| UnixListener::bind_addr(&address))
                .ok()
        };
        let error = request_unix_socket_until(
            std::path::Path::new(""),
            &status_request(),
            Instant::now() + Duration::from_secs(2),
        )
        .expect_err("an empty path is refused");
        assert!(error.is_connect_failure(), "{error:#}");
        assert!(
            error.to_string().contains("the socket path is empty"),
            "{error:#}"
        );
        #[cfg(target_os = "linux")]
        {
            if let Some(listener) = abstract_listener {
                listener.set_nonblocking(true).unwrap();
                assert!(
                    listener.accept().is_err(),
                    "nothing reached the abstract socket"
                );
            }
        }
    }

    /// [behaviour] With no time left the deadline-bound request does not connect at all.
    #[cfg(unix)]
    #[test]
    fn request_unix_socket_until_with_no_time_left_never_connects() {
        use std::os::unix::net::UnixListener;

        let path = std::env::temp_dir().join(format!("ottto-lc-late-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind late test socket");
        listener.set_nonblocking(true).unwrap();
        let error = request_unix_socket_until(&path, &status_request(), Instant::now())
            .expect_err("no time left");
        assert!(error.is_connect_failure(), "{error:#}");
        assert!(listener.accept().is_err(), "nothing connected");
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn request_unix_socket_classifies_missing_daemon_as_connect_failure() {
        // No listener is bound, so the connect itself fails. That must be a
        // Connect error (autostart is the right recovery), never a Transport
        // error (which would imply an alive-but-busy daemon).
        let path = std::env::temp_dir().join(format!(
            "ottto-local-client-missing-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let error =
            request_unix_socket_with_timeout(&path, &status_request(), Duration::from_millis(50))
                .expect_err("connecting to a missing socket must fail");
        assert!(
            error.is_connect_failure(),
            "a missing daemon socket must classify as a connect failure: {error:#}"
        );
    }
}
