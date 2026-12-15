use super::*;
use crate::local_client::{legacy_socket_path, tests::status_request, LocalSocketPath};
use std::io::Read;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::process::Command;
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

    pub(super) fn private_dir(&self) {
        fs::create_dir(&self.dir).unwrap();
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

pub(super) fn chmod(arguments: &[&str], path: &Path) {
    let status = Command::new("/bin/chmod")
        .args(arguments)
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "chmod {arguments:?}");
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
fn every_entry_point_maps_the_exact_legacy_default_and_keeps_custom_paths_literal() {
    let ordinary = Path::new("/Users/example");
    let ordinary_old_job = legacy_socket_path(ordinary);
    let ordinary_socket =
        LocalSocketPath::resolve_in(Some(ordinary), None, Some(ordinary_old_job.clone()));
    assert_eq!(ordinary_socket.as_ref(), ordinary_old_job.as_path());
    assert!(!ordinary_socket.requires_reserved_directory());

    // `serve --socket`, `ottto --socket` and `OTTTO_SERVICE_SOCKET` all reach
    // resolve_in as the explicit address, so they share one decision.
    let long = Path::new("/Users").join("ü".repeat(60));
    let support = Path::new("/fixture/support");
    let default = LocalSocketPath::resolve_in(Some(&long), Some(support), None);
    assert!(matches!(default.reserved, Reserved::Root(_)));
    let explicit_legacy =
        LocalSocketPath::resolve_in(Some(&long), Some(support), Some(legacy_socket_path(&long)));
    assert_eq!(explicit_legacy.as_ref(), default.as_ref());
    assert_eq!(explicit_legacy.reserved, default.reserved);
    assert_ne!(default.as_ref(), legacy_socket_path(&long).as_path());

    let custom = long.join("custom.sock");
    let custom_socket =
        LocalSocketPath::resolve_in(Some(&long), Some(support), Some(custom.clone()));
    assert_eq!(custom_socket.as_ref(), custom.as_path());
    assert_eq!(custom_socket.reserved, Reserved::No);
}

#[test]
fn a_failed_darwin_lookup_refuses_instead_of_using_the_legacy_branch() {
    let fixture = Fixture::new();
    let support = fixture.root.join("a".repeat(100));
    fs::create_dir(&support).unwrap();
    let legacy = support.join("ottto-service.sock");
    fs::write(&legacy, b"stale entry").unwrap();
    let (path, reserved) = select_in(&legacy, None, None).unwrap();
    assert_eq!(
        (path.as_path(), &reserved),
        (legacy.as_path(), &Reserved::Unavailable)
    );
    let socket = LocalSocketPath { path, reserved };
    assert!(socket.requires_reserved_directory());

    let error = socket.bind_reserved().unwrap().unwrap_err();
    assert!(error.to_string().contains("unavailable"));
    assert_eq!(fs::read(&legacy).unwrap(), b"stale entry");
    let error = socket
        .probe_until(&status_request(), Instant::now() + Duration::from_secs(2))
        .unwrap_err();
    assert!(matches!(error, LocalRequestError::UnsafeSocketPath(_)));
}

#[test]
fn support_scopes_that_name_the_same_directory_select_the_same_address() {
    let fixture = Fixture::new();
    let real = fixture.root.join("real");
    fs::create_dir_all(real.join("existing")).unwrap();
    let alias = fixture.root.join("alias");
    symlink(&real, &alias).unwrap();
    let legacy = PathBuf::from("/")
        .join("a".repeat(120))
        .join("ottto-service.sock");
    let root = Some(PathBuf::from("/fixture/darwin"));
    let address = |scope: &Path| select_in(&legacy, Some(scope), root.clone()).unwrap().0;
    let expected = address(&real);
    assert_eq!(address(&alias), expected);
    assert_eq!(address(&real.join("existing/..")), expected);
    assert_eq!(address(&alias.join("existing/../.")), expected);
    assert_eq!(
        address(&alias.join("missing/state")),
        address(&real.join("missing/state"))
    );
    // `..` after a missing component stays literal rather than collapsing.
    assert_ne!(address(&real.join("missing/..")), expected);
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
        classify(&root.join(RESERVED).join("fixture")),
        Reserved::Root(root.clone())
    );
    assert_eq!(
        classify(&alias.join(RESERVED).join("fixture")),
        Reserved::Root(root.clone())
    );
    assert_eq!(
        classify(&root.join("NET.Ottto").join("fixture")),
        Reserved::Root(root)
    );
    assert_eq!(
        classify(Path::new("/tmp/unrelated/net.ottto/fixture")),
        Reserved::No
    );
}

/// The reserved name is recognized before resolving it, so on a
/// case-insensitive volume a case variant that is a dangling or redirected
/// link is refused rather than treated as an ordinary path.
#[test]
fn a_case_variant_of_the_reserved_parent_gets_the_reserved_checks() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("probe"), b"").unwrap();
    if !fixture.root.join("PROBE").exists() {
        return; // A case-sensitive volume: the variant is a different entry.
    }
    let variant = fixture.root.join("NET.OTTTO").join("sock");
    let reserved = Reserved::Root(fixture.root.clone());
    assert_eq!(
        reserved_root_in(&variant, &fixture.root),
        Some(fixture.root.clone())
    );
    let elsewhere = fixture.root.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
    let _listener = UnixListener::bind(elsewhere.join("sock")).unwrap();
    fs::set_permissions(elsewhere.join("sock"), fs::Permissions::from_mode(0o600)).unwrap();
    for target in [fixture.root.join("missing"), elsewhere] {
        symlink(&target, &fixture.dir).unwrap();
        assert_eq!(
            reserved_root_in(&variant, &fixture.root),
            Some(fixture.root.clone())
        );
        let socket = LocalSocketPath {
            path: variant.clone(),
            reserved: reserved.clone(),
        };
        let error = socket
            .probe_until(&status_request(), Instant::now() + Duration::from_secs(2))
            .unwrap_err();
        assert!(matches!(error, LocalRequestError::UnsafeSocketPath(_)));
        fs::remove_file(&fixture.dir).unwrap();
    }
}

/// Exact BSD modes are not enough: an extended ACL can still grant another
/// account access. Grants to other accounts refuse; deny entries and grants
/// naming this user are accepted.
#[test]
fn an_acl_grant_to_another_account_refuses_despite_owner_only_modes() {
    let fixture = Fixture::new();
    fixture.private_dir();
    let listener = UnixListener::bind(&fixture.socket).unwrap();
    fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(snapshot(&fixture.root, &fixture.socket).unwrap().is_some());
    let user = String::from_utf8(
        Command::new("/usr/bin/id")
            .arg("-un")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    chmod(&["+a", "everyone deny delete"], &fixture.dir);
    chmod(
        &["+a", &format!("{} allow list,search", user.trim())],
        &fixture.dir,
    );
    assert!(snapshot(&fixture.root, &fixture.socket).unwrap().is_some());
    chmod(&["-N"], &fixture.dir);

    let socket = LocalSocketPath {
        path: fixture.socket.clone(),
        reserved: Reserved::Root(fixture.root.clone()),
    };
    for (rule, path) in [
        ("everyone allow list,search", &fixture.dir),
        ("everyone allow read,write", &fixture.socket),
        (
            "everyone allow list,search,add_file,file_inherit,directory_inherit,only_inherit",
            &fixture.root,
        ),
    ] {
        chmod(&["+a", rule], path);
        assert_eq!(
            fs::symlink_metadata(&fixture.dir).unwrap().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&fixture.socket).unwrap().mode() & 0o7777,
            0o600
        );
        let error = socket
            .request_with_timeout(&status_request(), Duration::from_secs(2))
            .unwrap_err();
        assert!(
            matches!(error, LocalRequestError::UnsafeSocketPath(_)),
            "{rule}"
        );
        assert!(error.to_string().contains("ACL"), "{rule}: {error}");
        chmod(&["-N"], path);
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn missing_socket_can_start_service_but_unsafe_entries_refuse_before_connect() {
    let fixture = Fixture::new();
    let path = LocalSocketPath {
        path: fixture.socket.clone(),
        reserved: Reserved::Root(fixture.root.clone()),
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
    let mut accepted = None;
    let error = connect_checked(&fixture.root, &fixture.socket, || {
        let stream = UnixStream::connect(&fixture.socket).unwrap();
        // Darwin rejects setsockopt once connect_checked drops the client stream.
        let (server_stream, _) = listener.accept().unwrap();
        server_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        accepted = Some(server_stream);
        fs::rename(&fixture.socket, fixture.dir.join("old")).unwrap();
        let _replacement = UnixListener::bind(&fixture.socket).unwrap();
        fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o600)).unwrap();
        Ok(stream)
    })
    .unwrap_err();
    assert!(error.to_string().contains("changed while connecting"));
    let mut accepted = accepted.unwrap();
    assert_eq!(accepted.read(&mut [0; 1]).unwrap(), 0);
}
