//! Deadlines for commands received on a short-lived app channel.
use super::LocalApiError;
use std::sync::{LockResult, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

pub(crate) trait AppWork {
    /// The transport owns cancellation and the current (admission or operation) deadline.
    fn live(&self) -> bool;
    /// Called with the operation mutex held, immediately before execution.
    fn begin(&self) -> bool;
}

pub(crate) fn check(work: Option<&dyn AppWork>) -> Result<(), LocalApiError> {
    if work.is_some_and(|work| !work.live()) {
        return Err(expired());
    }
    Ok(())
}

fn expired() -> LocalApiError {
    LocalApiError::TimedOut("the app operation is no longer available".into())
}

pub(crate) fn lock_before_work<'a, T>(
    mutex: &'a Mutex<T>,
    work: Option<&dyn AppWork>,
) -> Result<LockResult<MutexGuard<'a, T>>, LocalApiError> {
    let Some(work) = work else {
        return Ok(mutex.lock());
    };
    loop {
        check(Some(work))?;
        let lock = match mutex.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(error)) => Err(error),
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if !work.begin() {
            return Err(expired());
        }
        return Ok(lock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{mpsc, Arc};

    #[test]
    fn xpc_mach_lock_admission_rechecks_while_holding_mutex() {
        struct ExpiredAtAdmission<'a>(&'a Mutex<()>);
        impl AppWork for ExpiredAtAdmission<'_> {
            fn live(&self) -> bool {
                self.0.try_lock().is_ok()
            }
            fn begin(&self) -> bool {
                assert!(matches!(self.0.try_lock(), Err(TryLockError::WouldBlock)));
                false
            }
        }
        let mutex = Mutex::new(());
        assert!(matches!(
            lock_before_work(&mutex, Some(&ExpiredAtAdmission(&mutex))),
            Err(LocalApiError::TimedOut(_))
        ));
        assert!(mutex.try_lock().is_ok());
    }

    #[test]
    fn xpc_mach_queued_work_rechecks_expiry_and_cancellation_before_execution() {
        struct Budget {
            ticks: AtomicU64,
            cancelled: AtomicBool,
            waiting: mpsc::Sender<()>,
        }
        impl AppWork for Budget {
            fn live(&self) -> bool {
                self.waiting.send(()).unwrap();
                !self.cancelled.load(Ordering::SeqCst) && self.ticks.load(Ordering::SeqCst) < 5
            }
            fn begin(&self) -> bool {
                self.live()
            }
        }
        for cancel in [false, true] {
            let mutex = Arc::new(Mutex::new(()));
            let held = mutex.lock().unwrap();
            let (tx, rx) = mpsc::channel();
            let budget = Arc::new(Budget {
                ticks: AtomicU64::new(0),
                cancelled: AtomicBool::new(false),
                waiting: tx,
            });
            let queue = Arc::clone(&mutex);
            let worker_budget = Arc::clone(&budget);
            let worker = std::thread::spawn(move || {
                lock_before_work(&queue, Some(worker_budget.as_ref())).is_err()
            });
            rx.recv_timeout(Duration::from_secs(1)).unwrap();
            if cancel {
                budget.cancelled.store(true, Ordering::SeqCst);
            } else {
                budget.ticks.store(5, Ordering::SeqCst);
            }
            drop(held);
            assert!(worker.join().unwrap());
        }
    }
}
