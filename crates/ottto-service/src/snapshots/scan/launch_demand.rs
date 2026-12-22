//! Launch demand: which launcher workers a scan candidate or parsed file
//! asks launch facts for, and the held Claude family launch-context check.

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

pub(in crate::snapshots) fn claude_held_family_matches_launch_context(
    index: &ScanIndex,
    root: &str,
    current: &CandidateFile,
    remaining: &VecDeque<CandidateFile>,
    events: &crate::launch_events::LaunchEventInventory,
) -> bool {
    let Some(record) = index.claude_usage_authority_quarantine.get(root) else {
        return false;
    };
    let mut members = BTreeSet::new();
    for member in std::iter::once(current).chain(remaining.iter()) {
        let Some((family, id)) = claude_index_path_family_member(&member.path) else {
            continue;
        };
        if family != root {
            continue;
        }
        members.insert(id);
        let mut semantic = member.clone();
        if member.path != current.path {
            let workers = launch_workers_for_path(SnapshotSource::ClaudeCode, &member.path);
            if !events.prepared(&workers) {
                return false;
            }
            if let Some(witness) = events.witness(&workers) {
                semantic.source_file_fingerprint = sha256_hex(&[
                    "launcher_worker_context:v1",
                    &semantic.source_file_fingerprint,
                    &witness,
                ]);
            }
        }
        if index
            .claude_usage_authority_candidate_requires_family_reparse(&semantic)
            .is_some()
        {
            return false;
        }
    }
    members
        == record
            .member_source_file_fingerprints
            .keys()
            .cloned()
            .collect()
}
