use super::*;
use crate::local_client::darwin_socket_path::tests::Fixture;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::process::Command;

#[test]
fn publication_uses_the_held_parent_and_refuses_a_replacement() {
    let fixture = Fixture::new();
    let detached = fixture.root.join("detached");
    let result = bind_with(&fixture.root, &fixture.socket, |path| {
        fs::rename(&fixture.dir, &detached)?;
        fs::create_dir(&fixture.dir)?;
        fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o700))?;
        fs::write(path, b"replacement")?;
        Ok(())
    });
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("directory changed"));
    assert_eq!(fs::read(&fixture.socket).unwrap(), b"replacement");
    assert_eq!(fs::read_dir(&detached).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 2);
}

#[test]
fn existing_unsafe_directories_and_entries_are_left_untouched() {
    let fixture = Fixture::new();
    symlink(&fixture.root, &fixture.dir).unwrap();
    assert!(bind_reserved(&fixture.root, &fixture.socket).is_err());
    assert!(fs::symlink_metadata(&fixture.dir).unwrap().is_symlink());
    fs::remove_file(&fixture.dir).unwrap();

    fs::create_dir(&fixture.dir).unwrap();
    fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(bind_reserved(&fixture.root, &fixture.socket).is_err());
    assert_eq!(fs::metadata(&fixture.dir).unwrap().mode() & 0o777, 0o755);
    fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(fixture.dir.join("missing"), &fixture.socket).unwrap();
    assert!(bind_reserved(&fixture.root, &fixture.socket).is_err());
    assert!(fs::symlink_metadata(&fixture.socket).unwrap().is_symlink());
}

#[test]
fn restrictive_umask_still_publishes_exact_private_modes() {
    const CHILD: &str = "OTTTO_SHORT_SOCKET_UMASK_TEST";
    if std::env::var_os(CHILD).is_none() {
        let name = std::thread::current().name().unwrap().to_owned();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([&name, "--exact", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let fixture = Fixture::new();
    // SAFETY: this child runs only this test with a dedicated process umask.
    let old = unsafe { libc::umask(0o777) };
    let listener = bind_reserved(&fixture.root, &fixture.socket);
    // SAFETY: this restores the child's previous umask.
    unsafe { libc::umask(old) };
    let listener = listener.unwrap();
    assert_eq!(fs::metadata(&fixture.dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&fixture.socket).unwrap().mode() & 0o777, 0o600);
    let _client = UnixStream::connect(&fixture.socket).unwrap();
    let _connection = listener.accept().unwrap();
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 1);
}
