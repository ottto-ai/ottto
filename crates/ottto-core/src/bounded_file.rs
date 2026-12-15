//! Regular-file reads with a byte cap, a deadline, and bounded worker ownership.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

// Leave room for the four parallel MCP account lookups and other config reads.
const WORKERS: usize = 8;
const READ_TIMEOUT: Duration = Duration::from_secs(2);
type ReadResult = Result<Vec<u8>, Refusal>;
type Job = Box<dyn FnOnce() + Send>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Missing,
    ParentNotFolder,
    NotRegular,
    Oversized,
    Io,
    Busy,
    TimedOut,
}

/// Follow symlinks and read a regular file of at most `limit` bytes. An open
/// racing a path change runs off the caller's thread. A timed-out read retains
/// its worker slot until the underlying operation returns.
pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>, Refusal> {
    static POOL: OnceLock<ReadPool> = OnceLock::new();
    let deadline = Instant::now() + READ_TIMEOUT;
    let pool = POOL.get_or_init(|| ReadPool::new(WORKERS));
    let path = path.to_path_buf();
    pool.run(deadline, move || read_file(&path, limit))
}

struct ReadPool {
    jobs: mpsc::SyncSender<Job>,
    in_flight: Arc<AtomicUsize>,
    workers: usize,
}

impl ReadPool {
    fn new(workers: usize) -> Self {
        let (jobs, receiver) = mpsc::sync_channel::<Job>(workers);
        let receiver = Arc::new(Mutex::new(receiver));
        let workers = (0..workers)
            .filter(|_| {
                let receiver = Arc::clone(&receiver);
                std::thread::Builder::new()
                    .name("ottto-config-read".to_string())
                    .spawn(move || loop {
                        let job = receiver.lock().expect("config read queue").recv();
                        let Ok(job) = job else { break };
                        job();
                    })
                    .is_ok()
            })
            .count();
        Self {
            jobs,
            in_flight: Arc::new(AtomicUsize::new(0)),
            workers,
        }
    }

    fn run(
        &self,
        deadline: Instant,
        read: impl FnOnce() -> ReadResult + Send + 'static,
    ) -> ReadResult {
        self.in_flight
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                (used < self.workers).then_some(used + 1)
            })
            .map_err(|_| Refusal::Busy)?;
        let slot = ReadSlot(Arc::clone(&self.in_flight));
        let (reply, result) = mpsc::sync_channel(1);
        self.jobs
            .try_send(Box::new(move || {
                let value = if Instant::now() < deadline {
                    read()
                } else {
                    Err(Refusal::TimedOut)
                };
                drop(slot);
                let _ = reply.send(value);
            }))
            .map_err(|_| Refusal::Io)?;
        let value = result
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => Refusal::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => Refusal::Io,
            })?;
        if Instant::now() >= deadline {
            return Err(Refusal::TimedOut);
        }
        value
    }
}

struct ReadSlot(Arc<AtomicUsize>);

impl Drop for ReadSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn read_file(path: &Path, limit: usize) -> ReadResult {
    checked_len(fs::metadata(path).map_err(path_error)?, limit)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    // Once the path was present, a failed open is an unknown config.
    read_opened(options.open(path).map_err(|_| Refusal::Io)?, limit)
}

fn path_error(error: io::Error) -> Refusal {
    match error.kind() {
        io::ErrorKind::NotFound => Refusal::Missing,
        io::ErrorKind::NotADirectory => Refusal::ParentNotFolder,
        _ => Refusal::Io,
    }
}

fn read_opened(file: File, limit: usize) -> ReadResult {
    let len = checked_len(file.metadata().map_err(|_| Refusal::Io)?, limit)?;
    read_bytes(file, len, limit)
}

fn checked_len(metadata: Metadata, limit: usize) -> Result<usize, Refusal> {
    if !metadata.is_file() {
        return Err(Refusal::NotRegular);
    }
    if metadata.len() > limit as u64 {
        return Err(Refusal::Oversized);
    }
    Ok(metadata.len() as usize)
}

fn read_bytes(reader: impl Read, len: usize, limit: usize) -> ReadResult {
    let mut bytes = Vec::with_capacity(len.saturating_add(1));
    reader
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::Io)?;
    if bytes.len() > limit {
        return Err(Refusal::Oversized);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
