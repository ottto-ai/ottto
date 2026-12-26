//! One provider read per Codex home at a time.

use super::*;
use std::sync::mpsc;

/// [regress] A read holds its home's lock until it ends, because the child may
/// be refreshing that login. A read of another home runs meanwhile.
#[test]
fn a_read_holds_the_lock_of_its_own_home_only() {
    let root = scratch("home-lock");
    let homes = ["one", "two"].map(|name| root.join(name));
    for home in &homes {
        crate::test_scratch::create_private_dir(home).unwrap();
    }
    let read = |home: &Path, during: &dyn Fn()| {
        read_and_save_at(
            &root,
            home,
            CodexHomeTrust::Managed,
            current_unix_seconds(),
            |_, _| true,
            || {
                during();
                Err("synthetic failure".to_string())
            },
        )
    };
    let free = |home: &Path| home_lock(home).try_lock().is_ok();
    let wait = Duration::from_secs(10);
    let (started, has_started) = mpsc::channel();
    let (finish, may_finish) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            read(&homes[0], &move || {
                started.send(()).unwrap();
                may_finish.recv_timeout(wait).unwrap();
            })
        });
        has_started.recv_timeout(wait).unwrap();
        assert!(!free(&homes[0]), "held while the read runs");
        assert!(free(&homes[1]));
        assert!(read(&homes[1], &|| ()).is_some(), "another home is read");
        finish.send(()).unwrap();
        assert!(first.join().unwrap().is_some());
    });
    assert!(free(&homes[0]), "free after the read");
}
