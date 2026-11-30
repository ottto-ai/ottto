use super::{
    claude_index_path_family_member, decode_fingerprint, rfc3339_unix_seconds, ClaudeRequestCensus,
    ClaudeRequestCensusRecord, ClaudeRequestCensusShape, ScanIndex,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Per-key census verdict for a synthetic test fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaudeCensusMemberStatus {
    /// The predicate holds, the own record is Exact or Empty from a verified
    /// parse, the own family is not census-unknown, and no hash of the record
    /// appears under any other key.
    Disjoint,
    /// Some hash also appears under another key (a twin included).
    SharesHash,
    /// The own family is census-unknown.
    FamilyUnknown,
    /// Covered, but by a record that may not back a positive verdict.
    Unverified,
    /// The predicate is false, or the own record is missing or inert.
    Unobserved,
}

// Each record's hashes are unique. Even a stale or unindexed record counts
// as another owner of a shared hash.
pub(crate) fn request_hash_counts(census: &ClaudeRequestCensus) -> BTreeMap<u64, usize> {
    let mut counts = BTreeMap::new();
    for (_, record) in census.storage_records() {
        for &hash in record.request_hashes() {
            *counts.entry(hash).or_default() += 1;
        }
    }
    counts
}

fn indexed_member(index: &ScanIndex, key: &str) -> bool {
    index.files.contains_key(key) && !index.confirmed_empty_files.contains(key)
}

fn covering_record<'a>(
    index: &'a ScanIndex,
    key: &str,
    window: u64,
) -> Option<&'a ClaudeRequestCensusRecord> {
    let entry = index.files.get(key)?;
    index.claude_request_census.get(key).filter(|record| {
        record.current_derivation()
            && record.shape != ClaudeRequestCensusShape::OverBudget
            && (decode_fingerprint(&entry.source_file_fingerprint)
                == Some(record.source_file_fingerprint)
                || (window != 0 && record.window == window))
    })
}

fn complete(index: &ScanIndex, window: u64, terminal: bool, hashes: &BTreeMap<u64, usize>) -> bool {
    terminal
        && index.persistence_available()
        && index.files.keys().all(|key| {
            !indexed_member(index, key)
                || claude_index_path_family_member(Path::new(key)).is_none()
                || covering_record(index, key, window).is_some()
        })
        && hashes.values().filter(|&&count| count > 1).sum::<usize>() <= 250_000
}

pub(crate) fn claude_census_disjointness_complete(
    index: &ScanIndex,
    census_window_end: &str,
    terminal: bool,
) -> bool {
    let window = rfc3339_unix_seconds(census_window_end).unwrap_or_default();
    complete(
        index,
        window,
        terminal,
        &request_hash_counts(&index.claude_request_census),
    )
}

pub(crate) fn claude_census_member_status(
    index: &ScanIndex,
    key: &str,
    census_window_end: &str,
    terminal: bool,
) -> ClaudeCensusMemberStatus {
    use ClaudeCensusMemberStatus::{Disjoint, FamilyUnknown, SharesHash, Unobserved, Unverified};
    let window = rfc3339_unix_seconds(census_window_end).unwrap_or_default();
    let hashes = request_hash_counts(&index.claude_request_census);
    if !indexed_member(index, key) || !complete(index, window, terminal, &hashes) {
        return Unobserved;
    }
    let (Some(record), Some((root, _))) = (
        covering_record(index, key, window),
        claude_index_path_family_member(Path::new(key)),
    ) else {
        return Unobserved;
    };
    if record.request_hashes().iter().any(|hash| hashes[hash] > 1) {
        return SharesHash;
    }
    let mut members = BTreeSet::new();
    let duplicate_path = index
        .files
        .keys()
        .filter(|key| indexed_member(index, key))
        .filter_map(|key| claude_index_path_family_member(Path::new(key)))
        .any(|(family, member)| family == root && !members.insert(member));
    let unknown_record = index.claude_request_census.records().any(|(key, record)| {
        record.current_derivation()
            && (record.twin
                || matches!(
                    record.shape,
                    ClaudeRequestCensusShape::IdentityIncomplete | ClaudeRequestCensusShape::Lossy
                ))
            && claude_index_path_family_member(Path::new(key))
                .is_some_and(|(family, _)| family == root)
    });
    if duplicate_path || unknown_record {
        FamilyUnknown
    } else if record.unverified {
        Unverified
    } else {
        Disjoint
    }
}
