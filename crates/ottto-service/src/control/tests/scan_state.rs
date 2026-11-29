//! Shared setup-scan state for the scan tests. Clears poison so one failed test
//! cannot fail every later one (the background reconcile's `try_lock` skips a
//! poisoned lock).

use super::*;

pub(super) fn setup_scan_state() -> std::sync::MutexGuard<'static, SetupScanReconcile> {
    SETUP_SCAN.clear_poison();
    SETUP_SCAN.lock().unwrap_or_else(|p| p.into_inner())
}
