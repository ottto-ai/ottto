//! Count held Claude API and trace side files from metadata. Side-file deletion
//! is paused until exact delivery can be proven.
//!
//! Runs after a successful selected save whose upload completed and fully
//! settled, with a complete root walk that began in this process. Candidates
//! come from removed index keys plus all stored pairs once per complete walk.
use super::money_freshness::index_current_since_start;
use super::{claude_index_path_member_ref, ScanIndex, SnapshotSource};
use crate::claude_local_otel::{telemetry_pair_bytes, telemetry_stem, telemetry_stems};
use crate::local_resource_diagnostics::{
    claude_telemetry_retention, ClaudeTelemetryRetention as Counts,
};
use std::collections::BTreeSet;
use std::path::Path;

/// Index keys this pass removed, for the held telemetry sweep.
pub(crate) fn removed_index_keys(before: &ScanIndex, after: &ScanIndex) -> BTreeSet<String> {
    before
        .files
        .keys()
        .filter(|key| !after.files.contains_key(*key))
        .cloned()
        .collect()
}

fn root_of(key: &str) -> Option<&str> {
    claude_index_path_member_ref(Path::new(key)).map(|member| member.root)
}

/// Count pairs for removed keys and claim the backlog sweep once per walk.
pub(crate) fn count_held_telemetry(support_dir: &Path, removed: &BTreeSet<String>) {
    #[cfg(test)]
    RUNS.with(|runs| runs.set(runs.get() + 1));
    let Some((roster, backlog)) = index_current_since_start(SnapshotSource::ClaudeCode) else {
        return;
    };
    let mut held = Counts::default();
    let mut stems = removed
        .iter()
        .filter_map(|key| root_of(key))
        .map(telemetry_stem)
        .collect::<BTreeSet<_>>();
    if backlog {
        match telemetry_stems(support_dir) {
            Ok(all) => stems.extend(all),
            Err(_) => held.read_fault += 1,
        }
    }
    // A listed family member proves a current transcript for these counts.
    let listed = roster
        .iter()
        .filter(|key| !removed.contains(*key))
        .filter_map(|key| root_of(key))
        .map(telemetry_stem)
        .collect::<BTreeSet<_>>();
    for stem in &stems {
        let no_transcript = !listed.contains(stem);
        match telemetry_pair_bytes(support_dir, stem) {
            Ok(None) => continue,
            Ok(Some(bytes)) if no_transcript => held.held_no_transcript_bytes += bytes,
            Ok(Some(_)) => {}
            Err(()) => {
                held.read_fault += 1;
                continue;
            }
        }
        held.held_roots += 1;
        held.held_no_transcript_roots += u64::from(no_transcript);
    }
    if held != Counts::default() {
        claude_telemetry_retention(held);
    }
}

#[cfg(test)]
thread_local! {
    static RUNS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Test seam: how many times the sync loop reached the sweep on this thread
/// since the last call.
#[cfg(test)]
pub(crate) fn take_runs_for_test() -> u32 {
    RUNS.with(|runs| runs.replace(0))
}
