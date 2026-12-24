//! Launch demand: which launcher workers a scan candidate or parsed file
//! asks launch facts for.

use crate::snapshots::sources::with_codec;
use crate::snapshots::*;

pub(in crate::snapshots) fn launch_workers_for_candidate(
    source: SnapshotSource,
    candidate: &CandidateFile,
    inventory: Option<&codex_file_join::HeaderInventory>,
) -> Vec<String> {
    // Only a Codex scan constructs a header inventory.
    if let Some(owner) = inventory.and_then(|inventory| inventory.owner_for_path(&candidate.path)) {
        return vec![owner.to_owned()];
    }
    launch_workers_for_path(source, &candidate.path)
}

// Path hints authorize only lookup demand, never transcript ownership or facts.
pub(in crate::snapshots) fn launch_workers_for_path(
    source: SnapshotSource,
    path: &Path,
) -> Vec<String> {
    if with_codec!(source, S => S::skips_launch_lookup(path)) {
        return Vec::new();
    }
    match source {
        SnapshotSource::Codex => codex_session_id_candidates_from_path(path),
        SnapshotSource::ClaudeCode | SnapshotSource::Pi => path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(|stem| vec![stem.to_string()])
            .unwrap_or_default(),
    }
}

// Finish-time demand for the parsed file.
pub(in crate::snapshots) fn launch_workers_for_parsed(
    source: SnapshotSource,
    parsed_session_id: Option<&str>,
    path: &Path,
) -> Vec<String> {
    match parsed_session_id {
        _ if with_codec!(source, S => S::skips_launch_lookup(path)) => Vec::new(),
        Some(id) => with_codec!(source, S => vec![S::launch_worker_id(id)]),
        None => launch_workers_for_path(source, path),
    }
}
