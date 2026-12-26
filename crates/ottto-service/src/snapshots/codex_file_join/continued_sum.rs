//! A session summed from several compressed files that went on afterwards:
//! what keeps a new sum from replacing a larger one, and a file left of the
//! session from being counted alone.
use super::*;

/// What the last sum sent for a session counted. It is saved with every file
/// of that sum before the send, so it is never less than what the server has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentCounts {
    requests: u64,
    input: u64,
    cached_input: u64,
    output: u64,
}
crate::heap_layout_bound::fields!(SentCounts; requests, input, cached_input, output);

impl SentCounts {
    pub(in crate::snapshots) fn of(sum: &SnapshotItem) -> Self {
        Self {
            requests: sum.request_count,
            input: sum.input_tokens,
            cached_input: sum.cache_read_tokens,
            output: sum.output_tokens,
        }
    }

    /// No count is lower, and neither is the input that was not cached.
    fn covers(&self, sent: &Self) -> bool {
        let fresh = |counts: &Self| counts.input.saturating_sub(counts.cached_input);
        self.requests >= sent.requests
            && self.input >= sent.input
            && self.cached_input >= sent.cached_input
            && self.output >= sent.output
            && fresh(self) >= fresh(sent)
    }
}

fn entries<'a>(
    index: &'a ScanIndex,
    members: &'a [CandidateFile],
) -> impl Iterator<Item = &'a ScanIndexEntry> {
    members
        .iter()
        .filter_map(|member| index.files.get(&local_index_key(&member.path)))
}

/// A finished sum of `members`, `None` when no file has usage: refused when
/// it counts less than the last sum sent for the session, whose body then
/// stays. A sum of an earlier version saved no counts: any usage passes.
pub(in crate::snapshots) fn admit_sum(
    index: &ScanIndex,
    members: &[CandidateFile],
    sum: Option<&SnapshotItem>,
) -> Result<()> {
    let counts = sum.map(SentCounts::of);
    let lower = entries(index, members).any(|entry| match (&counts, &entry.codex_sent_counts) {
        (Some(counts), Some(sent)) => !counts.covers(sent),
        (None, sent) => sent.is_some() || entry.last_snapshot_fingerprint.is_some(),
        (Some(_), None) => false,
    });
    let label = if lower {
        "lower_sum_held"
    } else if entries(index, members).any(|entry| entry.codex_joined_member_set.is_some()) {
        "summed_again"
    } else {
        "first_sum"
    };
    tail_source::counters::bump(SnapshotSource::Codex, "codex_joined_session", label);
    anyhow::ensure!(!lower, "folded session counts less than its last sum");
    Ok(())
}

/// The sessions summed from several files, by their saved owner. A file left
/// of one is never counted as a session of its own.
pub(in crate::snapshots) fn summed_owners(index: &ScanIndex) -> BTreeSet<&str> {
    let summed = |(key, entry): &(&String, &ScanIndexEntry)| {
        entry.codex_sent_counts.is_some()
            || (entry.codex_joined_member_set.is_some()
                || entry.codex_captured_joined_member_set.is_some())
                && filename_owner(Path::new(key)).is_some_and(|(_, revert)| revert)
    };
    index
        .files
        .iter()
        .filter(summed)
        .filter_map(|(_, entry)| entry.codex_protected_owner.as_deref())
        .collect()
}
