//! Regular-file reads with a byte cap, a deadline, and bounded worker ownership.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

const WORKERS_PER_OWNER: usize = 2;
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

/// Who chose the path. Each owner has its own workers, so reads stalled on
/// paths a workspace supplies cannot take the capacity the user's own
/// settings (home and managed) are read with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Workspace,
    User,
}

/// Follow symlinks and read a regular file of at most `limit` bytes. The read
/// runs on `owner`'s workers within one two-second deadline, which includes
/// any wait for a free worker. A timed-out read retains its worker slot until
/// the underlying operation returns.
pub fn read(path: &Path, limit: usize, owner: Owner) -> Result<Vec<u8>, Refusal> {
    read_checked(path, limit, owner, false, |_, _| true)
}

/// Like [`read`], with a caller's ownership check on the same descriptor
/// after reading, inside the deadline. On Unix `no_follow` also refuses a
/// final symlink at open time.
pub fn read_checked(
    path: &Path,
    limit: usize,
    owner: Owner,
    no_follow: bool,
    accept: impl FnOnce(&Path, &File) -> bool + Send + 'static,
) -> Result<Vec<u8>, Refusal> {
    let deadline = Instant::now() + READ_TIMEOUT;
    let path = path.to_path_buf();
    pool(owner).run(deadline, move || {
        let file = open_file(&path, limit, no_follow)?;
        let bytes = read_opened(&file, limit)?;
        accept(&path, &file).then_some(bytes).ok_or(Refusal::Io)
    })
}

fn pool(owner: Owner) -> &'static ReadPool {
    static WORKSPACE: OnceLock<ReadPool> = OnceLock::new();
    static USER: OnceLock<ReadPool> = OnceLock::new();
    match owner {
        Owner::Workspace => &WORKSPACE,
        Owner::User => &USER,
    }
    .get_or_init(|| ReadPool::new(WORKERS_PER_OWNER))
}

struct ReadPool {
    jobs: mpsc::SyncSender<Job>,
    slots: Arc<Slots>,
    workers: usize,
}

/// Worker slots in use, and how many of those hold a read whose caller
/// already gave up on it.
#[derive(Default)]
struct Slots {
    state: Mutex<SlotState>,
    changed: Condvar,
}

#[derive(Default)]
struct SlotState {
    in_flight: usize,
    stalled: usize,
}

impl Slots {
    fn lock(&self) -> MutexGuard<'_, SlotState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One job's slot. Its flags change only under the slots lock.
struct ReadSlot {
    slots: Arc<Slots>,
    done: Arc<AtomicBool>,
    abandoned: Arc<AtomicBool>,
}

impl Drop for ReadSlot {
    fn drop(&mut self) {
        let mut state = self.slots.lock();
        state.in_flight -= 1;
        if self.abandoned.load(Ordering::Relaxed) {
            state.stalled -= 1;
        }
        self.done.store(true, Ordering::Relaxed);
        self.slots.changed.notify_all();
    }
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
            slots: Arc::default(),
            workers,
        }
    }

    /// Wait until `deadline` for a free worker, unless every worker holds a
    /// stalled read, then run `read` and wait for it until `deadline`.
    fn run(
        &self,
        deadline: Instant,
        read: impl FnOnce() -> ReadResult + Send + 'static,
    ) -> ReadResult {
        let mut state = self.slots.lock();
        while state.in_flight >= self.workers {
            let left = deadline.saturating_duration_since(Instant::now());
            if state.stalled >= state.in_flight || left.is_zero() {
                return Err(Refusal::Busy);
            }
            state = self
                .slots
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        state.in_flight += 1;
        drop(state);
        let done = Arc::new(AtomicBool::new(false));
        let abandoned = Arc::new(AtomicBool::new(false));
        let slot = ReadSlot {
            slots: Arc::clone(&self.slots),
            done: Arc::clone(&done),
            abandoned: Arc::clone(&abandoned),
        };
        let (reply, result) = mpsc::sync_channel(1);
        // A job that cannot be queued is dropped with its slot.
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
        let value = result.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        if value.is_err() || Instant::now() >= deadline {
            let mut state = self.slots.lock();
            if !done.load(Ordering::Relaxed) {
                abandoned.store(true, Ordering::Relaxed);
                state.stalled += 1;
                self.slots.changed.notify_all();
            }
        }
        let value = value.map_err(|error| match error {
            mpsc::RecvTimeoutError::Timeout => Refusal::TimedOut,
            mpsc::RecvTimeoutError::Disconnected => Refusal::Io,
        })?;
        if Instant::now() >= deadline {
            return Err(Refusal::TimedOut);
        }
        value
    }
}

fn open_file(path: &Path, limit: usize, no_follow: bool) -> Result<File, Refusal> {
    let metadata = if no_follow {
        fs::symlink_metadata(path)
    } else {
        fs::metadata(path)
    };
    checked_len(metadata.map_err(path_error)?, limit)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = if no_follow { libc::O_NOFOLLOW } else { 0 };
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | flags);
    }
    // Once the path was present, a failed open is an unknown config.
    options.open(path).map_err(|_| Refusal::Io)
}

fn path_error(error: io::Error) -> Refusal {
    match error.kind() {
        io::ErrorKind::NotFound => Refusal::Missing,
        io::ErrorKind::NotADirectory => Refusal::ParentNotFolder,
        _ => Refusal::Io,
    }
}

fn read_opened(file: &File, limit: usize) -> ReadResult {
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
