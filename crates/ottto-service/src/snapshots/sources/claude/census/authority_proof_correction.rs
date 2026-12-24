//! Representation of a historical Claude usage authority correction.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::snapshots) struct ClaudeAuthorityProofCorrection {
    pub(in crate::snapshots) proof_witness_fingerprint: String,
    pub(in crate::snapshots) owed_member_ids: BTreeSet<String>,
}

crate::heap_layout_bound::fields!(ClaudeAuthorityProofCorrection; proof_witness_fingerprint, owed_member_ids);
