//! Transcript roots are registration metadata, never account evidence.
pub(crate) mod folders;
use crate::snapshots::SnapshotSource;
use anyhow::{Context, Result};
use ottto_core::{FileClaudeConfigSlotSettingsStore, FileCodexAccountSlotSettingsStore};
use std::path::{Path, PathBuf};

pub(crate) fn scan_roots(
    source: SnapshotSource,
    home: &Path,
    codex_homes: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    if matches!(source, SnapshotSource::ClaudeCode) {
        return Ok(claude_roots(home, &Default::default())?.0);
    }
    Ok(compose_roots(source, home, codex_homes, &[]))
}

fn claude_roots(
    home: &Path,
    store: &FileClaudeConfigSlotSettingsStore,
) -> Result<(Vec<PathBuf>, folders::Admitted)> {
    let registered =
        folders::claude(home, store).context("read registered Claude transcript roots")?;
    let homes = registered
        .iter()
        .map(|folder| folder.dir.clone())
        .collect::<Vec<_>>();
    Ok((
        compose_roots(SnapshotSource::ClaudeCode, home, &[], &homes),
        folders::Admitted::new(registered),
    ))
}

/// Status still controls which Codex homes to scan, including process
/// sightings. Failure to read optional labels cannot remove those homes.
pub(crate) fn prepare_roots(
    source: SnapshotSource,
    home: &Path,
    codex_homes: &[PathBuf],
) -> Result<(Vec<PathBuf>, Option<folders::Admitted>)> {
    match source {
        SnapshotSource::ClaudeCode => {
            let (roots, registered) = claude_roots(home, &Default::default())?;
            Ok((roots, Some(registered)))
        }
        SnapshotSource::Codex => Ok((
            scan_roots(source, home, codex_homes)?,
            folders::Admitted::codex(home).ok(),
        )),
        SnapshotSource::Pi => Ok((scan_roots(source, home, codex_homes)?, None)),
    }
}

/// Roots for collectors that run without an agent-status collection, such as
/// context composition. Codex slot homes come from accepted registrations,
/// the homes the status collection hands the session sink; running-process
/// homes are not probed. Registrations are read without credentials.
///
/// Unlike the status collection, an unreadable registration or slot home is an
/// error: a collector that replaces whole aggregates must not mistake a
/// missing root for removed transcripts.
pub(crate) fn registered_scan_roots(source: SnapshotSource, home: &Path) -> Result<Vec<PathBuf>> {
    let codex_homes = if source == SnapshotSource::Codex {
        registered_codex_homes(home, &FileCodexAccountSlotSettingsStore::default())?
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    scan_roots(source, home, &codex_homes)
}

/// Each accepted registration's slot home, resolved one by one so a caller
/// can refuse on the first failure or skip it.
fn registered_codex_homes<'a>(
    home: &Path,
    store: &'a FileCodexAccountSlotSettingsStore,
) -> Result<impl Iterator<Item = Result<PathBuf>> + use<'a>> {
    Ok(folders::codex(home, store)?.map(|entry| entry.map(|folder| folder.dir)))
}

fn compose_roots(
    source: SnapshotSource,
    home: &Path,
    codex_homes: &[PathBuf],
    claude_homes: &[PathBuf],
) -> Vec<PathBuf> {
    let mut roots = source.default_roots(home);
    let extras = match source {
        SnapshotSource::Codex => codex_homes
            .iter()
            .flat_map(|home| [home.join("sessions"), home.join("archived_sessions")])
            .collect::<Vec<_>>(),
        SnapshotSource::ClaudeCode => claude_homes
            .iter()
            .map(|home| home.join("projects"))
            .collect(),
        SnapshotSource::Pi => Vec::new(),
    };
    for root in extras {
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    // Registration order is not collection authority. A reordered registry
    // with the same paths must not restart a traversal or replace the watcher.
    if source == SnapshotSource::ClaudeCode {
        roots.sort();
    }
    roots
}

/// The watcher covers the Codex slot homes discovery scans; without them
/// growth in a slot home waits for the next census walk. A slot home that
/// cannot be resolved is skipped, as the status collection skips it. Sorted
/// so a reordered registry does not replace the watcher.
pub(crate) fn watcher_roots(
    home: &Path,
    prior: &[(SnapshotSource, PathBuf)],
) -> Result<Vec<(SnapshotSource, PathBuf)>> {
    let read = registered_codex_homes(home, &FileCodexAccountSlotSettingsStore::default())
        .map(|homes| homes.filter_map(Result::ok).collect());
    watcher_roots_with(home, read, prior)
}

/// An unreadable slot registry keeps the `prior` watcher's Codex roots (the
/// defaults at start); the other sources' roots are composed fresh.
fn watcher_roots_with(
    home: &Path,
    read: Result<Vec<PathBuf>>,
    prior: &[(SnapshotSource, PathBuf)],
) -> Result<Vec<(SnapshotSource, PathBuf)>> {
    let codex = SnapshotSource::Codex;
    let codex_roots = match read {
        Ok(mut homes) => {
            homes.sort();
            scan_roots(codex, home, &homes)?
        }
        Err(_) => {
            let kept = prior
                .iter()
                .filter(|(source, _)| *source == codex)
                .map(|(_, root)| root.clone())
                .collect::<Vec<_>>();
            if kept.is_empty() {
                scan_roots(codex, home, &[])?
            } else {
                kept
            }
        }
    };
    let mut roots = codex_roots
        .into_iter()
        .map(|root| (codex, root))
        .collect::<Vec<_>>();
    for source in [SnapshotSource::ClaudeCode, SnapshotSource::Pi] {
        let fresh = scan_roots(source, home, &[])?;
        roots.extend(fresh.into_iter().map(|root| (source, root)));
    }
    Ok(roots)
}

/// Fixed message `safe_error` prints when a scan's Claude roots moved under it.
pub(crate) const CLAUDE_ROOTS_CHANGED_DURING_SCAN: &str =
    "registered Claude transcript roots changed during scan";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshots::{scan_source_roots, ScanIndex};
    use crate::test_scratch::ScratchDir;
    use serde_json::json;
    use std::fs;

    fn registered_roots(store: &FileClaudeConfigSlotSettingsStore, home: &Path) -> Vec<PathBuf> {
        claude_roots(home, store).unwrap().0
    }

    fn write_session(root: &Path, id: &str, tokens: u64) {
        fs::create_dir_all(root.join("project")).unwrap();
        let record = json!({
            "type": "assistant", "sessionId": id,
            "uuid": format!("record-{id}"), "requestId": format!("req-{id}"),
            "timestamp": "2026-10-07T12:00:01Z",
            "message": {"id": format!("msg-{id}"), "model": "claude-sonnet-4-6",
                "usage": {"input_tokens": tokens, "output_tokens": 2}}
        });
        fs::write(
            root.join("project").join(format!("{id}.jsonl")),
            format!("{record}\n"),
        )
        .unwrap();
    }

    #[test]
    fn registered_claude_folders_include_default_once_without_account_inputs() {
        let home = Path::new("/synthetic/user");
        let slots = [
            home.join(".claude"),
            home.join("slot-a"),
            home.join("slot-a"),
            home.join("slot-b"),
        ];
        assert_eq!(
            compose_roots(SnapshotSource::ClaudeCode, home, &[], &slots),
            [
                home.join(".claude/projects"),
                home.join("slot-a/projects"),
                home.join("slot-b/projects")
            ]
        );
        assert_eq!(
            compose_roots(SnapshotSource::Codex, home, &[], &slots),
            SnapshotSource::Codex.default_roots(home)
        );
    }

    #[test]
    fn registered_roots_use_normal_import_and_restart_without_account_assignment() {
        let scratch = ScratchDir::new("claude-registered-import");
        let home = scratch.join("home");
        let store = FileClaudeConfigSlotSettingsStore::new(scratch.join("slots.json"));
        store
            .register_path(1, home.join("slot-a").to_string_lossy().into_owned())
            .unwrap();
        store
            .register_path(1, home.join("slot-b").to_string_lossy().into_owned())
            .unwrap();
        let roots = registered_roots(&store, &home);
        for (i, root) in roots.iter().enumerate() {
            write_session(root, &format!("session-{i}"), 10 * (i as u64 + 1));
        }
        let mut index = ScanIndex::default();
        let imported = scan_source_roots(
            SnapshotSource::ClaudeCode,
            &roots,
            &mut index,
            "2026-10-07T12:01:00Z",
            30,
        )
        .unwrap();
        assert!(imported.census_complete);
        assert_eq!(imported.snapshots.len(), 3);
        assert_eq!(
            imported
                .snapshots
                .iter()
                .map(|item| item.input_tokens)
                .sum::<u64>(),
            60
        );
        assert!(imported
            .snapshots
            .iter()
            .flat_map(|item| &item.model_usage)
            .all(|row| row.account_identifier_hash.is_none()));
        // Restart uses the ordinary persisted index, not a folder-specific cursor.
        let index_path = scratch.join("index.json");
        index.save_fixture(&index_path).unwrap();
        let mut restarted = ScanIndex::load(&index_path).unwrap();
        let repeated = scan_source_roots(
            SnapshotSource::ClaudeCode,
            &roots,
            &mut restarted,
            "2026-10-07T12:02:00Z",
            30,
        )
        .unwrap();
        assert!(repeated.census_complete);
        assert!(repeated.snapshots.is_empty());
        let first = &roots[0];
        write_session(first, "session-0", 15);
        let changed = scan_source_roots(
            SnapshotSource::ClaudeCode,
            &roots,
            &mut restarted,
            "2026-10-07T12:03:00Z",
            30,
        )
        .unwrap();
        assert_eq!(changed.snapshots.len(), 1);
        assert_eq!(changed.snapshots[0].input_tokens, 15);
    }

    #[test]
    fn registration_add_remove_repoint_and_order_change_update_shared_roots() {
        let scratch = ScratchDir::new("claude-registration-lifecycle");
        let home = scratch.join("home");
        let path = scratch.join("slots.json");
        let store = FileClaudeConfigSlotSettingsStore::new(&path);
        store
            .register_path(1, home.join("slot-a").to_string_lossy().into_owned())
            .unwrap();
        let (before, initial) = claude_roots(&home, &store).unwrap();
        let check = |expected: &folders::Admitted| {
            expected.compare(SnapshotSource::ClaudeCode, &claude_roots(&home, &store)?.1)
        };
        assert!(check(&initial).unwrap());
        store
            .register_path(1, home.join("slot-b").to_string_lossy().into_owned())
            .unwrap();
        let (added, second) = claude_roots(&home, &store).unwrap();
        assert!(check(&initial).is_err());
        assert_eq!(added.len(), before.len() + 1);
        let mut registry: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        registry["registered_slots"]
            .as_array_mut()
            .unwrap()
            .reverse();
        fs::write(&path, serde_json::to_vec(&registry).unwrap()).unwrap();
        assert_eq!(registered_roots(&store, &home), added);
        check(&second).unwrap();
        registry["registered_slots"].as_array_mut().unwrap().pop();
        registry["registered_slots"][0]["config_dir"] =
            json!(home.join("repointed").to_string_lossy());
        fs::write(&path, serde_json::to_vec(&registry).unwrap()).unwrap();
        let (current, last) = claude_roots(&home, &store).unwrap();
        assert_eq!(
            current,
            compose_roots(
                SnapshotSource::ClaudeCode,
                &home,
                &[],
                &[home.join("repointed")]
            )
        );
        assert_ne!(before, current);
        assert!(check(&second).is_err());
        assert!(!current.contains(&home.join("slot-b/projects")));
        fs::write(&path, b"invalid JSON").unwrap();
        assert!(store.registered_config_dirs().is_err());
        assert!(check(&last).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_registered_folder_does_not_hide_healthy_sessions_or_claim_complete() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = ScratchDir::new("claude-root-permissions");
        let home = scratch.join("home");
        let roots = compose_roots(
            SnapshotSource::ClaudeCode,
            &home,
            &[],
            &[home.join("blocked")],
        );
        for root in &roots {
            write_session(
                root,
                if root.starts_with(home.join("blocked")) {
                    "blocked"
                } else {
                    "healthy"
                },
                9,
            );
        }
        let blocked = home.join("blocked/projects");
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let scanned = scan_source_roots(
            SnapshotSource::ClaudeCode,
            &roots,
            &mut ScanIndex::default(),
            "2026-10-07T12:01:00Z",
            30,
        );
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        let scanned = scanned.unwrap();
        assert!(!scanned.census_complete);
        assert!(scanned.unreadable_path_count > 0);
        assert_eq!(scanned.snapshots.len(), 1);
        assert_eq!(scanned.snapshots[0].source_session_id, "healthy");
    }

    /// [behaviour] A write under a registered Codex slot home's `sessions/`
    /// reaches the watcher queue; a transcript-shaped file elsewhere in that
    /// home does not.
    #[test]
    fn watcher_queues_codex_slot_home_session_writes_only() {
        crate::snapshot_watcher::with_own_pending(|| {
            let scratch = ScratchDir::new("codex-slot-watch");
            // FSEvents reports canonical paths (/private for the temp alias).
            let base = fs::canonicalize(&scratch).unwrap();
            let slot_home = base.join("codex-accounts/slot/home");
            let day = slot_home.join("sessions/2026/10/31");
            fs::create_dir_all(&day).unwrap();
            let user = base.join("user");
            let roots = watcher_roots_with(&user, Ok(vec![slot_home.clone()]), &[]).unwrap();
            assert!(roots.contains(&(SnapshotSource::Codex, slot_home.join("sessions"))));
            // An unreadable registry keeps the prior watcher's slot roots, and
            // at start (no prior watcher) the default ones.
            let unreadable = || -> Result<Vec<PathBuf>> { Err(anyhow::anyhow!("unreadable")) };
            assert_eq!(
                watcher_roots_with(&user, unreadable(), &roots).unwrap(),
                roots
            );
            let start = watcher_roots_with(&user, unreadable(), &[]).unwrap();
            assert_eq!(start, watcher_roots_with(&user, Ok(vec![]), &[]).unwrap());
            let watcher = crate::snapshot_watcher::watch_snapshot_roots(roots).unwrap();
            let session = day.join("rollout-2026-10-31T10-00-00-slot.jsonl");
            let unrelated = slot_home.join("history.jsonl");
            // Native watcher startup is asynchronous, so keep writing until the
            // session write is seen; every queued batch must exclude `unrelated`.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
            loop {
                assert!(
                    std::time::Instant::now() < deadline,
                    "no slot session event"
                );
                fs::write(&unrelated, "{}\n").unwrap();
                fs::write(&session, "{}\n").unwrap();
                match watcher
                    .events
                    .recv_timeout(std::time::Duration::from_millis(250))
                {
                    Ok(event) if event.source == SnapshotSource::Codex => {
                        assert!(!event.paths.contains(&unrelated));
                        if event.paths.contains(&session) {
                            break;
                        }
                    }
                    Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(error) => panic!("watch event channel: {error}"),
                }
            }
            // The hints went to this test's own queue, never other tests' scans.
            let pending =
                crate::snapshot_watcher::take_pending_snapshot_paths(SnapshotSource::Codex);
            assert!(pending.paths.contains(&session));
        });
    }

    #[test]
    fn duplicate_root_keeps_existing_native_entity_and_ack_identity() {
        let scratch = ScratchDir::new("claude-root-alias");
        let home = scratch.join("home");
        let root = home.join(".claude/projects");
        write_session(&root, "same-session", 7);
        let roots = compose_roots(
            SnapshotSource::ClaudeCode,
            &home,
            &[],
            &[home.join(".claude"), home.join(".claude")],
        );
        let mut index = ScanIndex::default();
        let imported = scan_source_roots(
            SnapshotSource::ClaudeCode,
            &roots,
            &mut index,
            "2026-10-07T12:01:00Z",
            30,
        )
        .unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(imported.snapshots.len(), 1);
        assert_eq!(imported.snapshots[0].source_session_id, "same-session");
        assert_eq!(imported.snapshots[0].input_tokens, 7);
    }

    #[test]
    fn same_id_files_keep_existing_logical_identity_without_summing_or_selecting() {
        let scratch = ScratchDir::new("claude-existing-copy-boundary");
        let home = scratch.join("home");
        let roots = compose_roots(SnapshotSource::ClaudeCode, &home, &[], &[home.join("slot")]);
        // This test preserves the existing whole-body wire boundary. It does
        // not introduce copied-history reconciliation or a folder winner.
        write_session(&roots[0], "same-session", 7);
        write_session(&roots[1], "same-session", 11);
        let imported = scan_source_roots(
            SnapshotSource::ClaudeCode,
            &roots,
            &mut ScanIndex::default(),
            "2026-10-07T12:01:00Z",
            30,
        )
        .unwrap();
        assert_eq!(imported.snapshots.len(), 2);
        assert!(imported
            .snapshots
            .iter()
            .all(|item| item.source_session_id == "same-session"));
        assert_eq!(
            imported
                .snapshots
                .iter()
                .map(|item| item.input_tokens)
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([7, 11])
        );
        // The accepted entity remains (source, Mac, session ID); existing
        // duplicate-body conflicts/CAS/ACK decide these unchanged wire shapes.
        assert!(imported
            .snapshots
            .iter()
            .all(|item| item.input_tokens != 18));
    }
}
