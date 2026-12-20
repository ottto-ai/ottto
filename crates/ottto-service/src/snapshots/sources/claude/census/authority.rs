//! Claude usage authority covers the fold's quarantined and account-deferred
//! sessions and accepted-body checks.

#[cfg(test)]
use serde::{Deserialize, Serialize};
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[cfg(test)]
use crate::snapshots::scan_index::file_set_digest::update_length_prefixed;
#[cfg(test)]
use crate::snapshots::sources::claude::context_file_birth::ClaudeFileBirthVerdict;
use crate::snapshots::wire::SnapshotItem;
use crate::snapshots::{
    claude_request_accounts, claude_request_identity, usage_totals_from_item,
    ClaudeContextFileBirthCounts, ScanIndex, ScanIndexEntry,
};
#[cfg(test)]
use crate::snapshots::{
    ClaudeTranscriptUsageOccurrence, ClaudeUsageAuthorityQuarantineDisposition,
    ClaudeUsageFamilyWitness,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaudeUsageAuthorityDisposition {
    /// Exact late Task-member discoveries, queued by source finish before upload.
    pub(crate) side_call_hints: Vec<PathBuf>,
    /// Local counters for how this fold's Claude scalars were decided.
    pub(crate) context_file_birth: ClaudeContextFileBirthCounts,
    pub(in crate::snapshots) quarantined_source_session_ids: BTreeSet<String>,
    /// The account-deferred subset of `quarantined_source_session_ids`. Upload
    /// retention still uses the union; this only classifies settlement.
    pub(in crate::snapshots) account_deferred_source_session_ids: BTreeSet<String>,
    /// Fixed-label `e2` emission veto counts for this page. Diagnostic only;
    /// never serialized, persisted, or used to decide upload eligibility.
    pub(crate) request_owned_hold_reasons: BTreeMap<&'static str, u64>,
    pub(crate) mixed_uploads: claude_request_accounts::MixedUploads,
    /// Copy-derived rows: the accepted rows this
    /// pass's bodies treat as never accepted. The sync loop tombstones them
    /// through `AcceptedBuckets` and saves before any upload.
    pub(crate) copy_invalidated: Vec<claude_request_identity::CopyInvalidation>,
    /// Why each folded item kept or lost its Claude posture scalars. Kept for
    /// tests only: never built in a release fold, never serialized, and never
    /// an index, account, identity, audit or upload input.
    #[cfg(test)]
    pub(crate) posture_admissions: BTreeMap<String, ClaudePostureAdmission>,
}

#[cfg(test)]
pub(in crate::snapshots) fn claude_usage_family_witness_fingerprint(
    witness: &ClaudeUsageFamilyWitness,
) -> String {
    let mut digest = Sha256::new();
    update_length_prefixed(&mut digest, b"ottto:claude-usage-family-durable-witness:v1");
    update_length_prefixed(&mut digest, witness.evidence_fingerprint.as_bytes());
    update_length_prefixed(&mut digest, b"member_request_id_fingerprints");
    for (member, fingerprint) in &witness.member_request_id_fingerprints {
        update_length_prefixed(&mut digest, member.as_bytes());
        update_length_prefixed(&mut digest, fingerprint.as_bytes());
    }
    update_length_prefixed(&mut digest, b"member_occurrence_fingerprints");
    for (member, fingerprint) in &witness.member_occurrence_fingerprints {
        update_length_prefixed(&mut digest, member.as_bytes());
        update_length_prefixed(&mut digest, fingerprint.as_bytes());
    }
    update_length_prefixed(&mut digest, b"assigned_request_id_fingerprints");
    for (member, fingerprint) in &witness.assigned_request_id_fingerprints {
        update_length_prefixed(&mut digest, member.as_bytes());
        update_length_prefixed(&mut digest, fingerprint.as_bytes());
    }
    update_length_prefixed(&mut digest, b"legacy_excluded_request_id_hashes");
    for (member, excluded) in &witness.legacy_excluded_request_id_hashes {
        update_length_prefixed(&mut digest, member.as_bytes());
        for request_hash in excluded {
            update_length_prefixed(&mut digest, request_hash.as_bytes());
        }
    }
    update_length_prefixed(&mut digest, b"legacy_exclusion_evidence_fingerprint");
    update_length_prefixed(
        &mut digest,
        witness
            .legacy_exclusion_evidence_fingerprint
            .as_deref()
            .unwrap_or("none")
            .as_bytes(),
    );
    update_length_prefixed(&mut digest, b"legacy_owner_roots");
    for root in &witness.legacy_owner_roots {
        update_length_prefixed(&mut digest, root.as_bytes());
    }
    format!("{:x}", digest.finalize())
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::snapshots) struct ClaudeTranscriptUsageOccurrenceWitness {
    #[serde(default)]
    pub(in crate::snapshots) sequence: u64,
    pub(in crate::snapshots) input_tokens: u64,
    pub(in crate::snapshots) output_tokens: u64,
    pub(in crate::snapshots) cache_read_tokens: u64,
    pub(in crate::snapshots) cache_creation_5m_tokens: u64,
    pub(in crate::snapshots) cache_creation_1h_tokens: u64,
    pub(in crate::snapshots) reasoning_output_tokens: u64,
    pub(in crate::snapshots) model: Option<String>,
    pub(in crate::snapshots) speed_mode: Option<String>,
    pub(in crate::snapshots) reasoning_effort: Option<String>,
}

#[cfg(test)]
impl From<&ClaudeTranscriptUsageOccurrence> for ClaudeTranscriptUsageOccurrenceWitness {
    fn from(occurrence: &ClaudeTranscriptUsageOccurrence) -> Self {
        Self {
            sequence: occurrence.sequence,
            input_tokens: occurrence.usage.input_tokens,
            output_tokens: occurrence.usage.output_tokens,
            cache_read_tokens: occurrence.usage.cache_read_tokens,
            cache_creation_5m_tokens: occurrence.usage.cache_creation_5m_tokens,
            cache_creation_1h_tokens: occurrence.usage.cache_creation_1h_tokens,
            reasoning_output_tokens: occurrence.usage.reasoning_output_tokens,
            model: occurrence.model.clone(),
            speed_mode: occurrence.selector.context.get("speed_mode").cloned(),
            reasoning_effort: occurrence.reasoning_effort.clone(),
        }
    }
}

/// The rule that admitted or withheld one Claude item's first/peak/last
/// context and compaction scalars in the ownership fold. Recorded by tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaudePostureAdmission {
    /// The file birth rule decided.
    FileBirth(ClaudeFileBirthVerdict),
}

#[cfg(test)]
impl ClaudePostureAdmission {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::FileBirth(ClaudeFileBirthVerdict::Admitted) => "file_birth_rule",
            Self::FileBirth(ClaudeFileBirthVerdict::UnknownBirth) => "withheld_unknown_birth",
            Self::FileBirth(ClaudeFileBirthVerdict::UntimedRecord) => "withheld_untimed_record",
            Self::FileBirth(ClaudeFileBirthVerdict::AllCopied) => "withheld_all_copied",
            Self::FileBirth(ClaudeFileBirthVerdict::MultiFile) => "withheld_multi_file",
            Self::FileBirth(ClaudeFileBirthVerdict::Tripwire) => "withheld_tripwire",
            Self::FileBirth(ClaudeFileBirthVerdict::EvidenceBound) => "withheld_evidence_bound",
        }
    }
}

#[cfg(test)]
impl ClaudeUsageAuthorityDisposition {
    pub(crate) fn posture_admission(&self, source_session_id: &str) -> Option<&'static str> {
        self.posture_admissions
            .get(source_session_id)
            .map(|admission| admission.as_str())
    }
}

impl ClaudeUsageAuthorityDisposition {
    /// `e2` (gate on): request-owned entities `e2::finish_page` withheld (held
    /// twin, uncertified body, unread telemetry). Their items stay on the
    /// page but never upload; the hold is not bound to an authority record,
    /// so it blocks progress and the files are read again: delayed, never
    /// settled without their body. Not an account deferral.
    pub(crate) fn hold_request_owned(&mut self, session_ids: BTreeSet<String>) {
        self.quarantined_source_session_ids.extend(session_ids);
    }

    /// Adds one evidence chunk's disposition to its page's. Chunks hold whole,
    /// disjoint families: session sets and maps union, counts add. The caller
    /// puts `copy_invalidated` back in page order.
    pub(crate) fn absorb(&mut self, chunk: Self) {
        let Self {
            side_call_hints,
            context_file_birth,
            quarantined_source_session_ids,
            account_deferred_source_session_ids,
            request_owned_hold_reasons,
            mixed_uploads,
            copy_invalidated,
            #[cfg(test)]
            posture_admissions,
        } = chunk;
        self.side_call_hints.extend(side_call_hints);
        self.context_file_birth.absorb(context_file_birth);
        self.quarantined_source_session_ids
            .extend(quarantined_source_session_ids);
        self.account_deferred_source_session_ids
            .extend(account_deferred_source_session_ids);
        for (reason, count) in request_owned_hold_reasons {
            *self.request_owned_hold_reasons.entry(reason).or_default() += count;
        }
        self.mixed_uploads.absorb(mixed_uploads);
        self.copy_invalidated.extend(copy_invalidated);
        #[cfg(test)]
        self.posture_admissions.extend(posture_admissions);
    }

    pub(crate) fn defer_sessions(&mut self, session_ids: BTreeSet<String>) {
        self.account_deferred_source_session_ids
            .extend(session_ids.iter().cloned());
        self.quarantined_source_session_ids.extend(session_ids);
    }

    /// Withheld tokens of each account-deferred snapshot, by fingerprint.
    pub(crate) fn account_deferred_tokens(
        &self,
        snapshots: &[SnapshotItem],
    ) -> BTreeMap<String, u64> {
        let deferred = self.account_deferred_fingerprints(snapshots);
        (snapshots.iter())
            .filter(|snapshot| deferred.contains(&snapshot.snapshot_fingerprint))
            .map(|item| {
                (
                    item.snapshot_fingerprint.clone(),
                    usage_totals_from_item(item).total_tokens(),
                )
            })
            .collect()
    }

    pub(crate) fn account_deferred_fingerprints(
        &self,
        snapshots: &[SnapshotItem],
    ) -> BTreeSet<String> {
        snapshots
            .iter()
            .filter(|snapshot| {
                self.account_deferred_source_session_ids
                    .contains(&snapshot.source_session_id)
            })
            .map(|snapshot| snapshot.snapshot_fingerprint.clone())
            .collect()
    }

    /// Held revisions that require another traversal. Only a recorded
    /// account deferral can wait for a change in content or account evidence.
    pub(crate) fn progress_blocking_held_fingerprints(
        &self,
        snapshots: &[SnapshotItem],
        account_holds_recorded: bool,
    ) -> BTreeSet<String> {
        snapshots
            .iter()
            .filter(|snapshot| {
                self.quarantined_source_session_ids
                    .contains(&snapshot.source_session_id)
            })
            .filter(|snapshot| {
                if self
                    .account_deferred_source_session_ids
                    .contains(&snapshot.source_session_id)
                {
                    if !account_holds_recorded {
                        crate::local_resource_diagnostics::claude_reread::held_reason(
                            crate::local_resource_diagnostics::claude_reread::HeldReason::AccountHoldUnrecorded,
                        );
                    }
                    return !account_holds_recorded;
                }
                crate::local_resource_diagnostics::claude_reread::held_reason(
                    crate::local_resource_diagnostics::claude_reread::HeldReason::AuthorityUnboundRevision,
                );
                true
            })
            .map(|snapshot| snapshot.snapshot_fingerprint.clone())
            .collect()
    }

    pub(crate) fn quarantined_fingerprints(&self, snapshots: &[SnapshotItem]) -> BTreeSet<String> {
        snapshots
            .iter()
            .filter(|snapshot| {
                self.quarantined_source_session_ids
                    .contains(&snapshot.source_session_id)
            })
            .map(|snapshot| snapshot.snapshot_fingerprint.clone())
            .collect()
    }

    pub(crate) fn retain_uploadable(&self, snapshots: &mut Vec<SnapshotItem>) {
        snapshots.retain(|snapshot| {
            !self
                .quarantined_source_session_ids
                .contains(&snapshot.source_session_id)
        });
    }

    pub(crate) fn quarantined_entity_count(&self) -> usize {
        self.quarantined_source_session_ids.len()
    }
}

/// Whether an indexed file's committed body is server-accepted: it has a
/// committed snapshot, and every current entity fingerprint is in the
/// persisted accepted ledger and not snapshot-quarantined. A settled
/// permanent refusal is not acceptance.
pub(in crate::snapshots) fn claude_index_file_body_accepted(
    index: &ScanIndex,
    index_key: &str,
    entry: &ScanIndexEntry,
) -> bool {
    !index.decode_holds_file(index_key)
        && entry.last_snapshot_fingerprint.is_some()
        && index
            .file_snapshot_fingerprints
            .get(index_key)
            .is_some_and(|fingerprints| {
                !fingerprints.is_empty()
                    && fingerprints.iter().all(|fingerprint| {
                        !index.decode_holds_indexed_entity(index_key, fingerprint)
                            && index.accepted_snapshot_fingerprints.contains(fingerprint)
                            && !index
                                .quarantined_snapshot_fingerprints
                                .contains_key(fingerprint)
                    })
            })
}

// Account-deferred holds are disclosed from a durable map. A cycle that cannot
// record one keeps every account deferral progress-blocking: overflow costs a
// clean follow-up generation and never settles a traversal undisclosed.
pub(in crate::snapshots) const MAX_CLAUDE_ACCOUNT_DEFERRED_HOLDS: usize = 4_096;

#[cfg(test)]
impl ScanIndex {
    pub(crate) fn claude_usage_authority_pending_count(&self) -> usize {
        self.claude_usage_authority_quarantine
            .values()
            .filter(|record| {
                record.disposition == ClaudeUsageAuthorityQuarantineDisposition::RetryPending
            })
            .count()
    }

    pub(crate) fn claude_usage_authority_terminal_entity_count(&self) -> usize {
        self.claude_usage_authority_quarantine
            .values()
            .filter(|record| {
                record.disposition == ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal
            })
            .map(|record| record.member_source_file_fingerprints.len())
            .fold(0_usize, usize::saturating_add)
    }
}

#[cfg(test)]
crate::heap_layout_bound::fields!(ClaudeTranscriptUsageOccurrenceWitness; sequence, input_tokens, output_tokens, cache_read_tokens, cache_creation_5m_tokens, cache_creation_1h_tokens, reasoning_output_tokens, model, speed_mode, reasoning_effort);
