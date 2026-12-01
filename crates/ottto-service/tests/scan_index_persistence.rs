//! Native publication and detached scan index boundaries.
use ottto_service::snapshots::ScanIndex;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};


struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        // Clock granularity can repeat nanos across tests in one process.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "scanindex-reader-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[path = "support/scan_index_v201.rs"]
mod v201;

/// [format] Detached bytes cannot provide native custody.
#[test]
fn unbound_load_ignores_existing_bytes_and_cannot_publish() {
    let scratch = Scratch::new();
    let path = scratch.0.join("unbound.json");
    let input = br#"{"files":{},"generation":17}"#;
    fs::write(&path, input).unwrap();
    let mut index = ScanIndex::load(&path).unwrap();
    assert_eq!(index.generation, 0);
    assert!(index.save(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), input);
    fs::write(&path, b"{truncated").unwrap();
    let index = ScanIndex::load(&path).unwrap();
    assert_eq!(index.generation, 0);
    assert_eq!(fs::read(&path).unwrap(), b"{truncated");
}
