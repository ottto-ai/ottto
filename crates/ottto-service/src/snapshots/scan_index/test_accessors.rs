//! Scan-index inspection and retained-authority fixture accessors.

use crate::snapshots::*;

impl ScanIndex {
    #[cfg(test)]
    pub(crate) fn start_identity_custody_walk_for_test(&mut self, roots: &[PathBuf], at: &str) {
        ensure_bounded_traversal(SnapshotSource::Pi, roots, self, at, BACKFILL_WINDOW_DAYS);
    }

    #[cfg(test)]
    pub(crate) fn bounded_sweep_had_unsettled_upload(&self) -> bool {
        self.bounded_sweep_had_unsettled_upload
    }

    #[cfg(test)]
    pub(crate) fn bounded_sweep_unsettled_cause_names(&self) -> Vec<&'static str> {
        UnsettledUploadCause::names(self.unsettled_cause_bits())
    }

    #[cfg(test)]
    pub(crate) fn accepted_snapshot_fingerprints_for_test(&self) -> &BTreeSet<String> {
        &self.accepted_snapshot_fingerprints
    }

    pub(crate) fn accepted_snapshot_fingerprint_recorded(&self, fingerprint: &str) -> bool {
        !self.decode_holds_entity(fingerprint)
            && self.accepted_snapshot_fingerprints.contains(fingerprint)
    }

    /// A well-formed RetryPending family quarantine bound to a retained
    /// synthetic witness whose only member is the root itself.
    #[cfg(test)]
    pub(crate) fn insert_retry_pending_claude_authority_for_test(&mut self, root_session_id: &str) {
        self.insert_claude_authority_for_test(
            root_session_id,
            &"1".repeat(64),
            ClaudeUsageAuthorityQuarantineDisposition::RetryPending,
        );
    }

    /// A well-formed UnprovenTerminal family quarantine bound to a retained
    /// synthetic witness whose only member is the root itself, recording
    /// `revision` as that member's held source revision.
    #[cfg(test)]
    pub(crate) fn insert_unproven_terminal_claude_authority_for_test(
        &mut self,
        root_session_id: &str,
        revision: &str,
    ) {
        self.insert_claude_authority_for_test(
            root_session_id,
            revision,
            ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal,
        );
    }

    /// The content-free digest of the family's retained usage witness.
    #[cfg(test)]
    pub(crate) fn claude_usage_family_witness_digest_for_test(
        &self,
        root_session_id: &str,
    ) -> Option<String> {
        self.claude_usage_family_witnesses
            .get(root_session_id)
            .map(claude_usage_family_witness_fingerprint)
    }

    /// Whether a bounded traversal is still in progress.
    #[cfg(test)]
    pub(crate) fn scan_traversal_in_progress_for_test(&self) -> bool {
        self.traversal.is_some()
    }

    #[cfg(test)]
    pub(crate) fn initialize_current_claude_contract_for_test(&mut self) {
        assert!(self.files.is_empty() && self.traversal.is_none());
        assert!(self.claude_request_identity_contract.is_none());
        // Controlled already-current reader INPUT, not clearing real upgrade
        // debt. Use before the fixture's first transcript is indexed only.
        self.claude_request_identity_contract =
            Some(claude_request_identity::cycle_contract(true).into());
    }

    #[cfg(test)]
    pub(crate) fn claude_request_identity_contract_for_test(&self) -> Option<&str> {
        self.claude_request_identity_contract.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn has_claude_authority_for_test(&self, root: &str) -> bool {
        self.claude_usage_authority_quarantine.contains_key(root)
    }

    #[cfg(test)]
    fn insert_claude_authority_for_test(
        &mut self,
        root_session_id: &str,
        revision: &str,
        disposition: ClaudeUsageAuthorityQuarantineDisposition,
    ) {
        let witness = ClaudeUsageFamilyWitness {
            evidence_fingerprint: "e".repeat(64),
            member_request_id_fingerprints: BTreeMap::from([(
                root_session_id.to_string(),
                "f".repeat(64),
            )]),
            member_occurrence_fingerprints: BTreeMap::new(),
            assigned_request_id_fingerprints: BTreeMap::new(),
            legacy_excluded_request_id_hashes: BTreeMap::new(),
            legacy_exclusion_evidence_fingerprint: None,
            legacy_owner_roots: BTreeSet::new(),
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        let failed_reconstruction_count = match disposition {
            ClaudeUsageAuthorityQuarantineDisposition::RetryPending => 1,
            ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal => {
                MAX_CLAUDE_USAGE_AUTHORITY_FAILURES
            }
        };
        let record = ClaudeUsageAuthorityQuarantineRecord {
            proof_correction: None,
            contract: CLAUDE_USAGE_AUTHORITY_QUARANTINE_CONTRACT_VERSION.to_string(),
            proven_witness_fingerprint: claude_usage_family_witness_fingerprint(&witness),
            member_source_file_fingerprints: BTreeMap::from([(
                root_session_id.to_string(),
                revision.to_string(),
            )]),
            failed_reconstruction_count,
            disposition,
            retry_after_unix_seconds: now.saturating_add(CLAUDE_USAGE_AUTHORITY_RETRY_SECONDS),
        };
        self.claude_usage_family_witnesses
            .insert(root_session_id.to_string(), witness);
        self.claude_usage_authority_quarantine
            .insert(root_session_id.to_string(), record);
    }
}
