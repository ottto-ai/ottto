//! One startup prune of the stderr log family no running service writes.
//!
//! Two stderr log names live side by side in the service log directory:
//! `ottto-service.err.log` (the app's and the developer LaunchAgent) and
//! `ottto-service.error.log` (the Homebrew service). Rotation prunes only
//! the family fd 2 writes to and always keeps its newest archives, so a
//! family no service writes any more keeps its live file and newest
//! archives forever.
//!
//! At startup, after rotation, the other family is removed when its live
//! `<stem>.log` is missing or was last modified more than [`KEEP_FOR`] ago;
//! only that live file decides, so a newer archive does not keep the family.
//! The family fd 2 writes to is never a candidate, by construction. Only entries of fd 2's own directory are
//! read, without recursion, and only regular files named exactly
//! `<stem>.log` or `<stem>.<YYYYMMDDTHHMMSSZ>.log` are removed; symlinks are
//! neither followed nor removed (another process renaming entries in that
//! directory during the prune is out of scope). A failed removal is counted, never fatal.
//! One content-free row reports the outcome.
use super::{archive_end, KEEP_FOR};
use serde::Serialize;
use std::path::Path;
use std::time::SystemTime;

/// The two stderr log stems; each is the other's candidate.
const FAMILIES: [&str; 2] = ["ottto-service.err", "ottto-service.error"];

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
struct Counts {
    /// `pruned`, `fresh` (the other family's live file is recent),
    /// `live_not_file` (its live name is not a regular file), `unreadable`
    /// (its live file or the directory could not be read) or `own_unknown`
    /// (fd 2 writes to neither family).
    outcome: &'static str,
    deleted_files: u64,
    deleted_bytes: u64,
    failed: u64,
    /// Matching names that were not regular files, left in place.
    kept_not_file: u64,
}

/// Prunes the other family beside `live` (the path fd 2 writes to) and
/// reports the outcome on one row.
pub(super) fn prune_at_startup(live: &Path, now: SystemTime) {
    let counts = prune(live, now);
    crate::local_resource_diagnostics::traversal_point(
        "stale_log_family_prune",
        "unknown",
        &counts,
    );
}

fn prune(live: &Path, now: SystemTime) -> Counts {
    let mut counts = Counts::default();
    let own = live
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".log"));
    let (Some(dir), Some(own)) = (live.parent(), own.filter(|own| FAMILIES.contains(own))) else {
        counts.outcome = "own_unknown";
        return counts;
    };
    let Some(other) = FAMILIES.into_iter().find(|stem| *stem != own) else {
        counts.outcome = "own_unknown";
        return counts;
    };
    counts.outcome = match std::fs::symlink_metadata(dir.join(format!("{other}.log"))) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "pruned",
        Err(_) => "unreadable",
        Ok(metadata) if !metadata.is_file() => "live_not_file",
        Ok(metadata) => match metadata.modified() {
            // A modification time in the future reads as fresh.
            Ok(modified) => match now.duration_since(modified) {
                Ok(age) if age > KEEP_FOR.unsigned_abs() => "pruned",
                _ => "fresh",
            },
            Err(_) => "unreadable",
        },
    };
    if counts.outcome != "pruned" {
        return counts;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        counts.outcome = "unreadable";
        return counts;
    };
    let live_name = format!("{other}.log");
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name != live_name && archive_end(other, name).is_none() {
            continue;
        }
        // Neither the entry type nor this metadata follows a symlink.
        let path = entry.path();
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => match std::fs::remove_file(&path) {
                Ok(()) => {
                    counts.deleted_files += 1;
                    counts.deleted_bytes = counts.deleted_bytes.saturating_add(metadata.len());
                }
                Err(_) => counts.failed += 1,
            },
            Ok(_) => counts.kept_not_file += 1,
            Err(_) => counts.failed += 1,
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    const DAY: Duration = Duration::from_secs(86_400);

    fn write(dir: &Path, name: &str, bytes: usize, age: Duration, now: SystemTime) {
        let file = std::fs::File::create(dir.join(name)).unwrap();
        file.set_len(bytes as u64).unwrap();
        file.set_modified(now - age).unwrap();
    }
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// [behaviour] A stale other family goes; the own family, symlinks, a
    /// directory, look-alikes and unrelated files in the same directory stay,
    /// and the one row counts what went.
    #[test]
    fn a_stale_other_family_is_removed_and_nothing_else() {
        let scratch = crate::test_scratch::ScratchDir::new("stale-log-family");
        let dir = scratch.join("logs");
        let outside = scratch.join("outside");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let now = SystemTime::now();
        // The stale Homebrew family.
        write(&dir, "ottto-service.error.log", 10, 8 * DAY, now);
        write(
            &dir,
            "ottto-service.error.20261118T000000Z.log",
            20,
            20 * DAY,
            now,
        );
        // An archive newer than the live file still belongs to the family.
        write(
            &dir,
            "ottto-service.error.20261124T000000Z.log",
            30,
            DAY,
            now,
        );
        // Survivors: the own family (old or not), look-alikes, unrelated files.
        for name in [
            "ottto-service.err.log",
            "ottto-service.err.20261001T000000Z.log",
            "ottto-service.error.20261118T000000Z.log.gz",
            "ottto-service.error.20261118T000000.log",
            "ottto-service.error.old.log",
            "ottto-service.log",
            "ottto-service.out.log",
            "notes.txt",
        ] {
            write(&dir, name, 5, 30 * DAY, now);
        }
        // A symlink with an archive's exact name, to a file outside.
        write(&outside, "target.log", 5, 30 * DAY, now);
        std::os::unix::fs::symlink(
            outside.join("target.log"),
            dir.join("ottto-service.error.20261119T000000Z.log"),
        )
        .unwrap();
        // A directory with an archive's exact name is not entered.
        let nested = dir.join("ottto-service.error.20261120T000000Z.log");
        std::fs::create_dir(&nested).unwrap();
        write(&nested, "ottto-service.error.log", 5, 30 * DAY, now);

        let (_, rows) = crate::local_resource_diagnostics::capture(|| {
            prune_at_startup(&dir.join("ottto-service.err.log"), now)
        });

        assert_eq!(
            names(&dir),
            [
                "notes.txt",
                "ottto-service.err.20261001T000000Z.log",
                "ottto-service.err.log",
                "ottto-service.error.20261118T000000.log",
                "ottto-service.error.20261118T000000Z.log.gz",
                "ottto-service.error.20261119T000000Z.log",
                "ottto-service.error.20261120T000000Z.log",
                "ottto-service.error.old.log",
                "ottto-service.log",
                "ottto-service.out.log",
            ]
        );
        assert!(
            std::fs::symlink_metadata(dir.join("ottto-service.error.20261119T000000Z.log"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(names(&outside), ["target.log"]);
        assert_eq!(names(&nested), ["ottto-service.error.log"]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["stage"], "stale_log_family_prune");
        assert_eq!(rows[0]["source"], "unknown");
        assert_eq!(
            rows[0]["counts"],
            serde_json::json!({
                "outcome": "pruned",
                "deleted_files": 3,
                "deleted_bytes": 60,
                "failed": 0,
                "kept_not_file": 2,
            })
        );
    }

    /// [behaviour] The other family is kept while its live file is recent,
    /// or when its live name is not a regular file.
    #[test]
    fn a_live_or_odd_other_family_is_kept() {
        let scratch = crate::test_scratch::ScratchDir::new("stale-log-family-kept");
        let now = SystemTime::now();
        let archive = "ottto-service.error.20261118T000000Z.log";
        write(&scratch, "ottto-service.err.log", 5, DAY, now);
        write(&scratch, archive, 5, 20 * DAY, now);

        // Written within seven days: a running service's family.
        write(
            &scratch,
            "ottto-service.error.log",
            5,
            7 * DAY - Duration::from_secs(60),
            now,
        );
        assert_eq!(
            prune(&scratch.join("ottto-service.err.log"), now).outcome,
            "fresh"
        );
        // A future modification time reads as fresh.
        write(
            &scratch,
            "ottto-service.error.log",
            5,
            Duration::ZERO,
            now + DAY,
        );
        assert_eq!(
            prune(&scratch.join("ottto-service.err.log"), now).outcome,
            "fresh"
        );
        // A symlinked live name holds the whole family back.
        std::fs::remove_file(scratch.join("ottto-service.error.log")).unwrap();
        std::os::unix::fs::symlink(
            scratch.join(archive),
            scratch.join("ottto-service.error.log"),
        )
        .unwrap();
        assert_eq!(
            prune(&scratch.join("ottto-service.err.log"), now).outcome,
            "live_not_file"
        );
        assert_eq!(
            names(&scratch),
            ["ottto-service.err.log", archive, "ottto-service.error.log"]
        );
    }

    /// [behaviour] The rule is symmetric, a missing live file counts as
    /// stale, and fd 2 outside both families prunes nothing.
    #[test]
    fn either_family_prunes_the_other_and_an_unknown_one_prunes_nothing() {
        let scratch = crate::test_scratch::ScratchDir::new("stale-log-family-symmetric");
        let now = SystemTime::now();
        write(&scratch, "ottto-service.error.log", 5, Duration::ZERO, now);
        write(
            &scratch,
            "ottto-service.err.20261118T000000Z.log",
            7,
            20 * DAY,
            now,
        );
        write(&scratch, "svc.err.20261118T000000Z.log", 5, 20 * DAY, now);

        assert_eq!(
            prune(&scratch.join("svc.err.log"), now).outcome,
            "own_unknown"
        );
        assert_eq!(names(&scratch).len(), 3);

        let counts = prune(&scratch.join("ottto-service.error.log"), now);
        assert_eq!(
            (counts.outcome, counts.deleted_files, counts.deleted_bytes),
            ("pruned", 1, 7)
        );
        assert_eq!(
            names(&scratch),
            ["ottto-service.error.log", "svc.err.20261118T000000Z.log"]
        );
    }

    /// [behaviour] A removal the directory refuses is counted, never fatal.
    #[test]
    fn a_refused_removal_is_counted() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // root may remove from a read-only directory
        }
        let scratch = crate::test_scratch::ScratchDir::new("stale-log-family-refused");
        let now = SystemTime::now();
        write(&scratch, "ottto-service.err.log", 5, DAY, now);
        write(
            &scratch,
            "ottto-service.error.20261118T000000Z.log",
            5,
            20 * DAY,
            now,
        );
        let mode = |bits| std::fs::Permissions::from_mode(bits);
        std::fs::set_permissions(&*scratch, mode(0o500)).unwrap();
        let counts = prune(&scratch.join("ottto-service.err.log"), now);
        std::fs::set_permissions(&*scratch, mode(0o700)).unwrap();
        assert_eq!(
            (counts.outcome, counts.deleted_files, counts.failed),
            ("pruned", 0, 1)
        );
        assert_eq!(names(&scratch).len(), 2);
    }
}
