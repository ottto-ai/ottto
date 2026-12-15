use super::*;
use crate::local_client::{legacy_socket_path, tests::status_request, LocalSocketPath};
use std::io::Read;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

pub(super) struct Fixture {
    pub(super) root: PathBuf,
    pub(super) dir: PathBuf,
    pub(super) socket: PathBuf,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let root = PathBuf::from(format!("/tmp/ottto-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = root.join(RESERVED);
        let socket = dir.join("sock");
        Self { root, dir, socket }
    }

    fn private_dir(&self) {
        fs::create_dir(&self.dir).unwrap();
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn byte_limit_and_support_path_spellings_select_the_same_namespace() {
    let path = |length: usize| {
        PathBuf::from("/")
            .join("a".repeat(length - 20))
            .join("ottto-service.sock")
    };
    assert_eq!(path(103).as_os_str().len(), 103);
    assert!(select(&path(103), None).is_none());
    let state = Path::new("/Users/example/Library/Application Support/Ottto");
    let (selected, _) = select(&path(104), Some(state)).unwrap();
    assert!(fits(&selected));
    assert!(selected.ends_with("net.ottto/s-ba431c96cd2afe88"));
    assert_ne!(
        select(&path(104), Some(Path::new("/another/state")))
            .unwrap()
            .0,
        selected
    );
    let unicode = PathBuf::from("/")
        .join("é".repeat(43))
        .join("ottto-service.sock");
    assert!(unicode.as_os_str().len() > 103);
    assert_eq!(select(&unicode, Some(state)).unwrap().0, selected);
    assert_eq!(
        select(&unicode, Some(&state.join("./"))).unwrap().0,
        selected
    );
    let relative = Path::new("fixture/./scope/");
    let absolute = std::env::current_dir().unwrap().join("fixture/scope");
    assert_eq!(
        select(&unicode, Some(relative)),
        select(&unicode, Some(&absolute))
    );
}

#[test]
fn new_daemon_accepts_the_legacy_homebrew_address_for_both_home_lengths() {
    let ordinary = Path::new("/Users/example");
    let ordinary_old_job = legacy_socket_path(ordinary);
    let ordinary_socket = LocalSocketPath::daemon_path(ordinary, None, ordinary_old_job.clone());
    assert_eq!(ordinary_socket.as_ref(), ordinary_old_job.as_path());
    assert!(ordinary_socket.reserved_root().is_none());

    let long = Path::new("/Users").join("ü".repeat(60));
    let long_old_job = legacy_socket_path(&long);
    let long_socket = LocalSocketPath::daemon_path(&long, None, long_old_job.clone());
    assert_ne!(long_socket.as_ref(), long_old_job.as_path());
    assert_eq!(
        long_socket.as_ref(),
        LocalSocketPath::for_home(&long, None).as_ref()
    );
    assert!(long_socket.reserved_root().is_some());

    let explicit = long.join("custom.sock");
    assert_eq!(
        LocalSocketPath::daemon_path(&long, None, explicit.clone()).as_ref(),
        explicit.as_path()
    );
}

#[test]
fn darwin_var_aliases_recognize_the_same_reserved_parent() {
    let root = user_directory().unwrap();
    let alias = if let Ok(path) = root.strip_prefix("/private") {
        Path::new("/").join(path)
    } else {
        Path::new("/private").join(root.strip_prefix("/").unwrap())
    };
    assert_eq!(
        reserved_root(&root.join(RESERVED).join("fixture")),
        Some(root.clone())
    );
    assert_eq!(
        reserved_root(&alias.join(RESERVED).join("fixture")),
        Some(root)
    );
    assert_eq!(
        reserved_root(Path::new("/tmp/unrelated/net.ottto/fixture")),
        None
    );
}

#[test]
fn missing_socket_can_start_service_but_unsafe_entries_refuse_before_connect() {
    let fixture = Fixture::new();
    let path = LocalSocketPath {
        path: fixture.socket.clone(),
        reserved_root: Some(fixture.root.clone()),
    };
    let request = status_request();
    let deadline = || Instant::now() + Duration::from_secs(2);
    let missing = path.probe_until(&request, deadline()).unwrap_err();
    assert!(missing.is_connect_failure());

    symlink(&fixture.root, &fixture.dir).unwrap();
    assert!(matches!(
        path.probe_until(&request, deadline()),
        Err(LocalRequestError::UnsafeSocketPath(_))
    ));
    fs::remove_file(&fixture.dir).unwrap();
    fixture.private_dir();
    symlink(fixture.dir.join("missing"), &fixture.socket).unwrap();
    assert!(matches!(
        path.probe_until(&request, deadline()),
        Err(LocalRequestError::UnsafeSocketPath(_))
    ));
    fs::remove_file(&fixture.socket).unwrap();

    let listener = UnixListener::bind(&fixture.socket).unwrap();
    fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o755)).unwrap();
    for response in [
        path.request_with_timeout(&request, Duration::from_secs(2)),
        path.request_until(&request, deadline()),
        path.probe_until(&request, deadline()),
    ] {
        let error = response.unwrap_err();
        assert!(matches!(error, LocalRequestError::UnsafeSocketPath(_)));
        assert!(!error.is_connect_failure());
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_socket_replaced_during_connect_receives_eof_without_request_bytes() {
    let fixture = Fixture::new();
    fixture.private_dir();
    let listener = UnixListener::bind(&fixture.socket).unwrap();
    fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o600)).unwrap();
    let error = connect_checked(&fixture.root, &fixture.socket, || {
        let stream = UnixStream::connect(&fixture.socket).unwrap();
        fs::rename(&fixture.socket, fixture.dir.join("old")).unwrap();
        let _replacement = UnixListener::bind(&fixture.socket).unwrap();
        fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o600)).unwrap();
        Ok(stream)
    })
    .unwrap_err();
    assert!(error.to_string().contains("changed while connecting"));
    let (mut accepted, _) = listener.accept().unwrap();
    accepted
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(accepted.read(&mut [0; 1]).unwrap(), 0);
}
