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
        read_opened(File::from(OwnedFd::from(socket)), 4),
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
