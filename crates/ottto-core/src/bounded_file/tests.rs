use super::*;
use std::io::Cursor;

#[test]
fn a_read_that_grows_stops_after_the_first_excess_byte() {
    let mut body = Cursor::new(b"0123456789");
    assert_eq!(read_bytes(&mut body, 1, 4), Err(Refusal::Oversized));
    assert_eq!(body.position(), 5);
}

#[cfg(unix)]
#[test]
fn a_nonregular_open_descriptor_is_refused_before_reading() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let (socket, _open_peer) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    assert_eq!(
        read_opened(&File::from(OwnedFd::from(socket)), 4),
        Err(Refusal::NotRegular)
    );
}

#[test]
fn timeout_does_not_release_a_slot_before_the_worker_returns() {
    let pool = ReadPool::new(1);
    let (started, did_start) = mpsc::channel();
    let (release, held) = mpsc::channel();
    let result = pool.run(Instant::now() + Duration::from_secs(1), move || {
        started.send(()).unwrap();
        held.recv().unwrap();
        Ok(Vec::new())
    });
    assert_eq!(result, Err(Refusal::TimedOut));
    did_start.try_recv().unwrap();
    assert_eq!(
        pool.run(Instant::now() + READ_TIMEOUT, || panic!(
            "worker is occupied"
        )),
        Err(Refusal::Busy)
    );

    release.send(()).unwrap();
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        match pool.run(deadline, || Ok(vec![1])) {
            Err(Refusal::Busy) if Instant::now() < deadline => std::thread::yield_now(),
            result => {
                assert_eq!(result, Ok(vec![1]));
                break;
            }
        }
    }
}

#[test]
fn a_full_pool_waits_for_a_healthy_read_to_finish() {
    let pool = ReadPool::new(1);
    let (started, did_start) = mpsc::channel();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            pool.run(Instant::now() + READ_TIMEOUT, move || {
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                Ok(vec![1])
            })
        });
        did_start.recv().unwrap();
        assert_eq!(
            pool.run(Instant::now() + READ_TIMEOUT, || Ok(vec![2])),
            Ok(vec![2])
        );
        assert_eq!(first.join().unwrap(), Ok(vec![1]));
    });
}

/// Each owner has two workers of its own: with both workspace workers held,
/// a workspace read is refused once its deadline passes, while the user's own
/// settings file is still read.
#[test]
fn user_settings_stay_readable_while_workspace_workers_are_held() {
    let workspace = pool(Owner::Workspace);
    assert_eq!(workspace.workers, 2);
    assert_eq!(pool(Owner::User).workers, 2);
    assert!(!std::ptr::eq(workspace, pool(Owner::User)));
    let file = std::env::temp_dir().join(format!("ottto-bounded-user-{}", std::process::id()));
    fs::write(&file, b"{}").unwrap();
    let (started, did_start) = mpsc::channel();
    std::thread::scope(|scope| {
        let mut holders = Vec::new();
        let mut releases = Vec::new();
        for _ in 0..2 {
            let (release, held) = mpsc::channel::<()>();
            releases.push(release);
            let started = started.clone();
            holders.push(scope.spawn(move || {
                workspace.run(Instant::now() + Duration::from_secs(30), move || {
                    started.send(()).unwrap();
                    let _ = held.recv_timeout(Duration::from_secs(30));
                    Ok(Vec::new())
                })
            }));
        }
        did_start.recv().unwrap();
        did_start.recv().unwrap();
        assert_eq!(
            workspace.run(Instant::now() + Duration::from_millis(100), || Ok(vec![1])),
            Err(Refusal::Busy)
        );
        assert_eq!(read(&file, 64, Owner::User), Ok(b"{}".to_vec()));
        for release in releases {
            release.send(()).unwrap();
        }
        for holder in holders {
            assert_eq!(holder.join().unwrap(), Ok(Vec::new()));
        }
    });
    fs::remove_file(&file).unwrap();
}
