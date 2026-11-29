use crate::{OTTTO_SERVICE_SOCKET_NAME, OTTTO_SOCKET_ENV};
use anyhow::{Context, Result};
use ottto_protocol::{LocalControlRequest, LocalControlResponse};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::PathBuf;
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
    /// The connection succeeded but the request/response round-trip failed
    /// (write, read timeout, or parse). A read timeout here means the daemon is
    /// alive but busy; kickstarting it would needlessly restart healthy work.
    Transport(anyhow::Error),
}

impl LocalRequestError {
    /// True when the failure happened before a connection was established, i.e.
    /// the daemon is not accepting connections and an autostart is warranted.
    pub fn is_connect_failure(&self) -> bool {
        matches!(self, LocalRequestError::Connect(_))
    }

    /// Unwrap to the underlying error for callers that only need the message.
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            LocalRequestError::Connect(error) | LocalRequestError::Transport(error) => error,
        }
    }
}

impl std::fmt::Display for LocalRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LocalRequestError::Connect(error) | LocalRequestError::Transport(error) => {
                write!(f, "{error:#}")
            }
        }
    }
}

impl std::error::Error for LocalRequestError {}

pub fn default_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var(OTTTO_SOCKET_ENV) {
        return PathBuf::from(path);
    }

    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("Ottto")
            .join(OTTTO_SERVICE_SOCKET_NAME);
    }

    std::env::temp_dir().join(OTTTO_SERVICE_SOCKET_NAME)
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
    use std::os::unix::net::UnixStream;

    // A failure to connect means the daemon is not accepting connections; an
    // autostart is the right recovery for it.
    let mut stream = UnixStream::connect(path)
        .with_context(|| format!("connect socket {}", path.display()))
        .map_err(LocalRequestError::Connect)?;

    // Once connected, every remaining step (timeout setup, write, read, parse)
    // is a transport failure: the daemon is alive, so a read timeout means it is
    // busy, not absent.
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

        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .with_context(|| format!("read socket response {}", path.display()))?;
        serde_json::from_str(&response)
            .with_context(|| format!("parse socket response {}", path.display()))
    };

    exchange().map_err(LocalRequestError::Transport)
}

/// Like [`request_unix_socket_with_timeout`], but the whole exchange (connect, write, then read)
/// must finish by `deadline`. The connect is non-blocking and retried or polled only until then,
/// so a full listen queue cannot hold it; each later socket call gets only the time left, so a
/// daemon that stalls or trickles its reply cannot stretch the exchange past the deadline, as a
/// per-call timeout would allow. Errors classify the same way: failing to connect (by the deadline
/// included) is `Connect`, everything after is `Transport`.
#[cfg(unix)]
pub fn request_unix_socket_until(
    path: &std::path::Path,
    request: &LocalControlRequest,
    deadline: Instant,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixStream;

    let mut stream: UnixStream = connect_until(path, deadline)
        .with_context(|| format!("connect socket {}", path.display()))
        .map_err(LocalRequestError::Connect)?;
    let retryable = |kind: ErrorKind| {
        matches!(
            kind,
            ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut
        )
    };
    let left = || -> Result<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(!left.is_zero(), "local request deadline passed");
        Ok(left)
    };
    let mut exchange = || -> Result<LocalControlResponse> {
        let request = serde_json::to_vec(request)?;
        let mut sent = 0;
        while sent < request.len() {
            stream.set_write_timeout(Some(left()?))?;
            match stream.write(&request[sent..]) {
                Ok(0) => anyhow::bail!("socket closed during request {}", path.display()),
                Ok(written) => sent += written,
                // A timed-out call loops back to `left`, which ends the exchange at the deadline.
                Err(error) if retryable(error.kind()) => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("write socket request {}", path.display()))
                }
            }
        }
        stream
            .shutdown(Shutdown::Write)
            .with_context(|| format!("finish socket request {}", path.display()))?;
        let mut response = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let wait =
                left().with_context(|| format!("read socket response {}", path.display()))?;
            stream.set_read_timeout(Some(wait))?;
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
        serde_json::from_slice(&response)
            .with_context(|| format!("parse socket response {}", path.display()))
    };

    exchange().map_err(LocalRequestError::Transport)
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
        anyhow::ensure!(
            !left.is_zero(),
            "local request deadline passed before connecting"
        );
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

/// Waits for an in-progress connect on `fd` until `deadline`. Polls again after an interrupt or
/// a wake before the deadline, and accepts the connect only once the socket reports writable and
/// `SO_ERROR` (read in full) is zero.
#[cfg(unix)]
fn wait_connected(fd: std::os::fd::RawFd, deadline: Instant) -> Result<()> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(
            !left.is_zero(),
            "local request deadline passed while connecting"
        );
        // Rounded up, so a wake never comes before the deadline only through rounding.
        let wait =
            libc::c_int::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX);
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut poll, 1, wait) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("wait for connect");
        }
        if ready == 0 {
            continue;
        }
        anyhow::ensure!(
            poll.revents & libc::POLLNVAL == 0,
            "wait for connect: invalid socket"
        );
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
            poll.revents & libc::POLLOUT != 0,
            "connect ended without a writable socket (revents {:#x})",
            poll.revents
        );
        return Ok(());
    }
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
    path: &std::path::Path,
    _request: &LocalControlRequest,
    _deadline: Instant,
) -> std::result::Result<LocalControlResponse, LocalRequestError> {
    Err(LocalRequestError::Connect(anyhow::anyhow!(
        "unix socket transport is not supported: {}",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ottto_protocol::{LocalClientKind, LocalControlCommand, LOCAL_CONTROL_PROTOCOL_VERSION};

    fn status_request() -> LocalControlRequest {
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
            matches!(error, LocalRequestError::Transport(_)),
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
            matches!(error, LocalRequestError::Transport(_)),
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
