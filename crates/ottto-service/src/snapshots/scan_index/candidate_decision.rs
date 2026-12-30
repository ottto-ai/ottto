//! Scan-index candidate decisions and recorded parse outcomes.

use crate::snapshots::*;

impl ScanIndex {
    pub(in crate::snapshots) fn candidate_decision(
        &self,
        candidate: &CandidateFile,
    ) -> CandidateDecision {
        self.candidate_decision_with_reason(candidate).0
    }

    pub(in crate::snapshots) fn candidate_decision_with_reason(
        &self,
        candidate: &CandidateFile,
    ) -> (CandidateDecision, Option<CandidateParseReason>) {
        self.candidate_decision_with_reason_gated(candidate, true)
    }

    /// The gated decision, naming the `SourceChanged` arm that selected the
    /// file in `source_change`.
    pub(in crate::snapshots) fn candidate_decision_in_window(
        &self,
        candidate: &CandidateFile,
        source_change: &mut Option<scan::read_cause::SourceChange>,
    ) -> (CandidateDecision, Option<CandidateParseReason>) {
        self.candidate_decision_refined(candidate, true, source_change)
    }

    /// True when only the body-witness revision selects this candidate: the
    /// same decision without that gate skips the file.
    pub(in crate::snapshots) fn candidate_requires_only_body_witness_adoption(
        &self,
        candidate: &CandidateFile,
    ) -> bool {
        self.effective_upload_body_witness_revision_requires_adoption(&local_index_key(
            &candidate.path,
        )) && self
            .candidate_decision_with_reason_gated(candidate, false)
            .0
            == CandidateDecision::Skip
    }

    /// The candidate decision plus, for `Parse`, the first gate that selected
    /// the file. The reason is a count-only diagnostic; only the adoption
    /// page budget reads it. `body_witness_adoption: false` evaluates the
    /// same gates without the body-witness revision.
    ///
    /// Scoped history admission can ignore revision and proven mode-context
    /// debt while checking every independent local refresh reason.
    pub(in crate::snapshots) fn candidate_decision_with_reason_gated(
        &self,
        candidate: &CandidateFile,
        body_witness_adoption: bool,
    ) -> (CandidateDecision, Option<CandidateParseReason>) {
        self.candidate_decision_refined(candidate, body_witness_adoption, &mut None)
    }

    /// The gated decision; `source_change` names the `SourceChanged` arm that
    /// selected the file, for the change-reason counts only.
    fn candidate_decision_refined(
        &self,
        candidate: &CandidateFile,
        body_witness_adoption: bool,
        source_change: &mut Option<scan::read_cause::SourceChange>,
    ) -> (CandidateDecision, Option<CandidateParseReason>) {
        let key = local_index_key(&candidate.path);
        if self.decode_holds_file(&key) {
            return (CandidateDecision::Skip, None);
        }
        if self.stale_refusal_holds_unchanged_input(candidate) {
            return (CandidateDecision::Skip, None);
        }
        if self
            .terminal_jsonl_dispositions
            .get(&key)
            .is_some_and(|disposition| {
                disposition.source_file_fingerprint != candidate.source_file_fingerprint
                    || disposition.parser_generation != JSONL_TERMINAL_DISPOSITION_GENERATION
            })
        {
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::TerminalDisposition),
            );
        }
        let Some(entry) = self.files.get(&key) else {
            if self.withheld_account_unchanged(&key, candidate) {
                return (CandidateDecision::Skip, None);
            }
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::NewFile),
            );
        };
        let withheld_unchanged = !entry.source_file_fingerprint.is_empty()
            && self.withheld_account_unchanged(&key, candidate);
        // A committed ownership change selects one finished copy read.
        if self
            .claude_copy_removals
            .pending(claude_money_birth_store::location_key(&key))
        {
            *source_change = Some(scan::read_cause::SourceChange::CopyRemoval);
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::SourceChanged),
            );
        }
        // A file read in full while its folder is stopped, unchanged since,
        // owes no delivery-only work until a folder sends.
        if entry.withheld
            && self.folder_stopped(&candidate.path)
            && entry.size_bytes == candidate.size_bytes
            && entry.source_file_fingerprint == candidate.source_file_fingerprint
        {
            return (CandidateDecision::Skip, None);
        }
        // A locally held Claude family above keeps its existing bounded retry
        // gate. Otherwise a projection change selects even an unchanged v2
        // file under an already admitted context, independently of parser age.
        // Completed restores the old revision while account-held. Its memo is
        // scoped to the active revision/context, so repeating that adoption
        // cannot settle it; a new activation still selects a counted parse.
        if body_witness_adoption
            && !withheld_unchanged
            && self.effective_upload_body_witness_revision_requires_adoption(&key)
        {
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::BodyWitnessAdoption),
            );
        }
        // A settings or capability change never selects a read: it applies
        // from the file's next ordinary read on, for every source.
        if self
            .file_snapshot_fingerprints
            .get(&key)
            .is_some_and(|fingerprints| {
                fingerprints.iter().any(|fingerprint| {
                    // Missing activity on the restored tuple cannot settle an
                    // account hold either. An actual quarantine retry remains
                    // independent authority to re-read, even with CONTENT.
                    (!withheld_unchanged
                        && !self
                            .snapshot_activity_at
                            .get(fingerprint)
                            .is_some_and(valid_snapshot_activity))
                        || self.quarantine_retry_selects_file(fingerprint, &key)
                })
            })
        {
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::ActivityOrQuarantineRetry),
            );
        }
        // A withheld key keeps its old committed revision; unless re-armed it
        // re-parses only once per process or on a stamp/evidence change.
        if withheld_unchanged {
            return (CandidateDecision::Skip, None);
        }
        let known_fragment = entry.codex_fragment.as_ref().is_some_and(|fragment| {
            fragment.matches(
                entry.size_bytes,
                candidate.size_bytes,
                sources::codex::eof_fragment::Stamp::candidate(candidate),
            ) && entry.source_file_fingerprint == candidate.source_file_fingerprint
        });
        let transcript_changed = !known_fragment
            && (entry.size_bytes != candidate.size_bytes
                || entry.modified_unix_seconds != candidate.modified_unix_seconds
                || entry
                    .modified_unix_nanos
                    .is_some_and(|value| value != candidate.modified_unix_nanos));
        // A queued verifying re-read stays one when the file has grown since:
        // only a Full verifies it. Once that read has started, whatever became
        // of it, growth is read as usual.
        let verifies = || {
            candidate.size_bytes > entry.size_bytes
                && entry.source_file_fingerprint.is_empty()
                && claude_request_census::holds_for_verifying_read(self, &key)
                && claude_request_census::verifying_attempt_open(&key)
        };
        if transcript_changed && !verifies() {
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::TranscriptChanged),
            );
        }
        if entry.codex_captured_uncommitted
            || entry.codex_captured_tier_receipt_required
            || entry.codex_captured_joined_member_set.is_some()
        {
            // The independent native quarantine owns its existing retry gate;
            // selector capture never constitutes acceptance or creates a skip.
            let quarantine_holds = entry.source_file_fingerprint
                == candidate.source_file_fingerprint
                && self
                    .file_snapshot_fingerprints
                    .get(&key)
                    .is_some_and(|fingerprints| {
                        !fingerprints.is_empty()
                            && fingerprints.iter().all(|fingerprint| {
                                self.quarantined_snapshot_fingerprints
                                    .get(fingerprint)
                                    .is_some_and(|record| {
                                        self.active_quarantine_witness.as_ref().is_some_and(
                                            |active| {
                                                record
                                                    .witness
                                                    .same_retry_contract_any_context(active)
                                            },
                                        ) && !self.quarantine_retry_selects_file(fingerprint, &key)
                                    })
                            })
                    });
            return if quarantine_holds {
                (CandidateDecision::Skip, None)
            } else {
                (
                    CandidateDecision::Parse,
                    Some(CandidateParseReason::CodexCapture),
                )
            };
        }
        if entry.last_snapshot_fingerprint.is_none() && !self.confirmed_empty_files.contains(&key) {
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::UnknownOutcome),
            );
        }
        if !self.file_snapshot_fingerprints.contains_key(&key)
            && entry
                .last_snapshot_fingerprint
                .as_ref()
                .is_some_and(|fingerprint| {
                    !self
                        .snapshot_activity_at
                        .get(fingerprint)
                        .is_some_and(valid_snapshot_activity)
                })
        {
            return (
                CandidateDecision::Parse,
                Some(CandidateParseReason::LegacyActivity),
            );
        }
        // A sampled tag (a sealed prefix, or an older build's tag a load did
        // not strip yet) is no owed revision.
        if entry.scan_identity_version.as_deref() != Some(LOCAL_SCAN_INDEX_IDENTITY_VERSION)
            && !entry.has_sampled_tag()
        {
            // An owed revision is not observed: it parses, never migrates.
            return if entry.source_file_fingerprint.as_str()
                == candidate.legacy_source_file_fingerprint
            {
                if candidate.legacy_config_reconciliation_required {
                    (CandidateDecision::ReconcileLegacy, None)
                } else {
                    (CandidateDecision::Migrate, None)
                }
            } else {
                // The legacy source-wide sidecar identity changed while this
                // entry was not observed. We cannot prove which session was
                // affected from the irreversible old digest, so correctness
                // requires a one-time parse instead of silently absorbing it.
                (
                    CandidateDecision::Parse,
                    Some(CandidateParseReason::LegacyIdentity),
                )
            };
        }
        if entry.source_file_fingerprint != candidate.source_file_fingerprint {
            let reason = if entry.source_file_fingerprint.is_empty() {
                CandidateParseReason::Rearmed
            } else {
                *source_change = Some(scan::read_cause::SourceChange::Fingerprint);
                CandidateParseReason::SourceChanged
            };
            (CandidateDecision::Parse, Some(reason))
        } else if self.claude_account_deferred_holds.contains_key(&key) {
            // Equality of the committed fingerprint cannot settle an account
            // retry. Only the validated CONTENT memo above grants that Skip;
            // missing/refused/poisoned/unstamped advisory state must recover
            // through the existing counted parse, without clearing the tuple.
            // Memo-miss recovery, NOT a source change: SourceChanged is the
            // legacy selector bucket; withheld_reparse{start} names this read.
            (
                CandidateDecision::Parse,
                Some(CandidateParseReason::SourceChanged),
            )
        } else if self.resume_due(&candidate.path) {
            // Its session is owed once a folder sends.
            (
                CandidateDecision::Parse,
                Some(CandidateParseReason::Rearmed),
            )
        } else {
            (CandidateDecision::Skip, None)
        }
    }

    pub(in crate::snapshots) fn last_snapshot_fingerprint(
        &self,
        candidate: &CandidateFile,
    ) -> Option<String> {
        self.files
            .get(&local_index_key(&candidate.path))
            .and_then(|entry| entry.last_snapshot_fingerprint.clone())
    }

    pub(in crate::snapshots) fn last_upload_body_witness(
        &self,
        candidate: &CandidateFile,
    ) -> Option<String> {
        self.files
            .get(&local_index_key(&candidate.path))
            .and_then(|entry| entry.last_upload_body_witness.clone())
    }

    /// A fresh entry for `candidate` that carries `key`'s upload witness,
    /// counting state and upload-context receipt from the entry it replaces.
    /// Callers decide the snapshot fingerprint and identity version.
    fn carried(
        &self,
        key: &str,
        candidate: CandidateFile,
        last_snapshot_fingerprint: Option<String>,
        scan_identity_version: String,
    ) -> ScanIndexEntry {
        let old = self.files.get(key);
        ScanIndexEntry {
            codex_fragment: None,
            size_bytes: candidate.size_bytes,
            modified_unix_seconds: candidate.modified_unix_seconds,
            modified_unix_nanos: Some(candidate.modified_unix_nanos),
            source_file_fingerprint: candidate.source_file_fingerprint,
            last_snapshot_fingerprint,
            last_upload_body_witness: old.and_then(|entry| entry.last_upload_body_witness.clone()),
            effective_upload_body_witness_revision: old
                .map_or(0, |entry| entry.effective_upload_body_witness_revision),
            scan_identity_version: Some(scan_identity_version),
            codex_joined_member_set: None,
            codex_captured_joined_member_set: None,
            codex_protected_owner: None,
            codex_applied_tier_receipt: None,
            codex_applied_tier_receipt_required: false,
            codex_captured_tier_receipt: None,
            codex_captured_tier_receipt_required: false,
            codex_captured_uncommitted: false,
            codex_counting_v2: old.is_some_and(|entry| entry.codex_counting_v2),
            codex_counting_owner: old.and_then(|entry| entry.codex_counting_owner.clone()),
            opened_changed_nanos: candidate.fingerprint_changed_nanos,
            opened_birth_nanos: candidate.fingerprint_birth_nanos,
            codex_sent_counts: old.and_then(|entry| entry.codex_sent_counts.clone()),
            upload_context_receipt: old.and_then(|entry| entry.upload_context_receipt.clone()),
            withheld: old.is_some_and(|entry| entry.withheld),
        }
    }

    pub(in crate::snapshots) fn migrate(&mut self, candidate: CandidateFile) {
        let key = local_index_key(&candidate.path);
        let old = self.files.get(&key);
        let last_snapshot_fingerprint =
            old.and_then(|entry| entry.last_snapshot_fingerprint.clone());
        let entry = self.carried(
            &key,
            candidate,
            last_snapshot_fingerprint,
            LOCAL_SCAN_INDEX_IDENTITY_VERSION.to_string(),
        );
        self.files.insert(key, entry);
    }

    pub(in crate::snapshots) fn record(
        &mut self,
        candidate: CandidateFile,
        last_snapshot_fingerprint: Option<String>,
        parse_outcome: ScanParseOutcome,
    ) {
        let key = local_index_key(&candidate.path);
        let scan_identity_version = self
            .files
            .get(&key)
            .map(ScanIndexEntry::carried_identity_version)
            .unwrap_or_else(|| LOCAL_SCAN_INDEX_IDENTITY_VERSION.into());
        // The body witness and `codex_counting_v2` are carried; a configured
        // singleton parse then sets the latter to that parse's decided version.
        let entry = self.carried(
            &key,
            candidate,
            last_snapshot_fingerprint,
            scan_identity_version,
        );
        self.files.insert(key.clone(), entry);
        self.claude_copy_removals
            .clear_hold(claude_money_birth_store::location_key(&key));
        match parse_outcome {
            ScanParseOutcome::ConfirmedEmpty | ScanParseOutcome::PolicySuppressed => {
                self.note_empty_file_upload_context(&key);
                self.confirmed_empty_files.insert(key);
            }
            ScanParseOutcome::Snapshot | ScanParseOutcome::Unknown => {
                self.clear_empty_file_upload_context(&key);
                self.confirmed_empty_files.remove(&key);
            }
        }
    }

    pub(in crate::snapshots) fn record_terminal_jsonl_disposition(
        &mut self,
        candidate: &CandidateFile,
        loss: Option<TerminalJsonlLoss>,
    ) {
        let key = local_index_key(&candidate.path);
        match loss {
            Some(loss) => {
                self.terminal_jsonl_dispositions.insert(
                    key,
                    TerminalJsonlDisposition {
                        source_file_fingerprint: candidate.source_file_fingerprint.clone(),
                        parser_generation: JSONL_TERMINAL_DISPOSITION_GENERATION.to_string(),
                        loss,
                    },
                );
            }
            None => {
                self.terminal_jsonl_dispositions.remove(&key);
            }
        }
    }

    pub(in crate::snapshots) fn terminal_jsonl_loss(
        &self,
        candidate: &CandidateFile,
    ) -> Option<&TerminalJsonlLoss> {
        self.terminal_jsonl_dispositions
            .get(&local_index_key(&candidate.path))
            .filter(|disposition| {
                disposition.source_file_fingerprint == candidate.source_file_fingerprint
                    && disposition.parser_generation == JSONL_TERMINAL_DISPOSITION_GENERATION
            })
            .map(|disposition| &disposition.loss)
    }
}

#[cfg(test)]
mod copy_mark_tests {
    use super::*;

    /// [behaviour] Every finished read consumes the mark, including a held
    /// unknown read and outcomes with no emitted body. It cannot cause ten
    /// unchanged held passes to read the same file again.
    #[test]
    fn finished_held_empty_and_suppressed_reads_consume_copy_mark() {
        for outcome in [
            ScanParseOutcome::Snapshot,
            ScanParseOutcome::Unknown,
            ScanParseOutcome::ConfirmedEmpty,
            ScanParseOutcome::PolicySuppressed,
        ] {
            let candidate = CandidateFile {
                physical_identity: Some([1, 2]),
                scan_root: PathBuf::from("/synthetic"),
                path: PathBuf::from("/synthetic/1338a80a-f36e-4cbc-a5bb-50fc66430ba5.jsonl"),
                size_bytes: 8,
                modified_unix_seconds: 1,
                modified_unix_nanos: 0,
                source_file_fingerprint: "a".repeat(64),
                legacy_source_file_fingerprint: String::new(),
                legacy_config_reconciliation_required: false,
                opened_object_identity: String::new(),
                fingerprint_changed_nanos: 0,
                fingerprint_birth_nanos: 1,
                withheld_content_stamp: Some("content-and-evidence".into()),
            };
            let mut index = ScanIndex::default();
            let key = local_index_key(&candidate.path);
            let location = claude_money_birth_store::location_key(&key);
            index.record(candidate.clone(), None, ScanParseOutcome::Snapshot);
            index
                .claude_account_deferred_holds
                .insert(key.clone(), "held".into());
            index.withheld_memo.hold_tokens(&key, 3);
            index
                .withheld_memo
                .retain_held(&index.claude_account_deferred_holds);
            let seen = index.withheld_completed_seen(&candidate).unwrap();
            index.remember_withheld_content(&key, seen);
            index.claude_copy_removals.mark(location);
            assert_eq!(
                index.candidate_decision_with_reason(&candidate).1,
                Some(CandidateParseReason::SourceChanged)
            );
            index.record(candidate.clone(), None, outcome);
            for _ in 0..10 {
                assert!(!index.claude_copy_removals.pending(location));
                assert_eq!(
                    index.candidate_decision(&candidate),
                    CandidateDecision::Skip
                );
            }
        }
    }
}
