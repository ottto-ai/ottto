//! State files that earlier versions wrote and nothing reads any more.

use ottto_core::default_support_dir;
use std::fs;
use std::path::Path;

/// The retired per-Mac grant (which held the old per-Mac task key), its
/// replay ledger and the pre-cache checkpoint. Removed once at startup.
const RETIRED_STATE_FILES: [&str; 5] = [
    "grant.json",
    "grant.lock",
    "control-token-uses.json",
    "control-token-uses.lock",
    "checkpoint.json",
];

/// Removes retired files under the support directory, once per daemon start.
pub fn remove_at_startup() {
    remove_retired_consent_state(&default_support_dir());
}

/// The per-Mac grant, its replay ledger and the pre-cache checkpoint are no
/// longer used. Remove them at start; touch nothing else
/// (the daily reference keeps its own ledger in its own directory).
fn remove_retired_consent_state(support_dir: &Path) {
    let directory = support_dir.join("cloud_sessions");
    for name in RETIRED_STATE_FILES {
        match fs::remove_file(directory.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => eprintln!(
                "codex_cloud_tasks retired_state_not_removed file={name} kind={:?}",
                error.kind()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [behaviour] Startup removes the retired per-Mac consent files and nothing
    /// else; a missing file is fine.
    #[test]
    fn startup_removes_only_the_retired_consent_files() {
        let root = crate::test_scratch::unique_path("retired-consent-files");
        let directory = root.join("cloud_sessions");
        fs::create_dir_all(&directory).unwrap();
        for name in RETIRED_STATE_FILES {
            fs::write(directory.join(name), b"{}").unwrap();
        }
        fs::write(directory.join("unrelated.json"), b"{}").unwrap();
        let daily_reference = root.join("codex-daily-aggregates");
        fs::create_dir_all(&daily_reference).unwrap();
        fs::write(daily_reference.join("control-token-uses.json"), b"{}").unwrap();

        remove_retired_consent_state(&root);
        for name in RETIRED_STATE_FILES {
            assert!(!directory.join(name).exists(), "{name}");
        }
        assert!(directory.join("unrelated.json").exists());
        assert!(daily_reference.join("control-token-uses.json").exists());
        remove_retired_consent_state(&root);
        remove_retired_consent_state(&root.join("absent"));
        assert_eq!(
            RETIRED_STATE_FILES,
            [
                "grant.json",
                "grant.lock",
                "control-token-uses.json",
                "control-token-uses.lock",
                "checkpoint.json"
            ]
        );
    }
}
