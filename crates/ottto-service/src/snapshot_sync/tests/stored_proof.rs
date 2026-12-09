use super::{test_agent_account, test_agent_status, AgentStatusCollection, SourceKind};
use crate::local_resource_diagnostics::{capture, source_finish, source_prepare, stored_proof};
use crate::snapshot_sync::status::agent_status_upload_rows;
use serde_json::{json, Value};
use std::path::Path;

pub(super) use stored_proof::tests::{isolate_for_test, observe};

// Both pipeline fixtures use typed records. Measure one evidence page before
// account holds, upload policy and settlement can change the bodies or index.
pub(super) fn counted_evidence(
    support: &Path,
    scan: &mut crate::snapshots::SourceScanResult,
    index: &mut crate::snapshots::ScanIndex,
) -> (crate::snapshots::ClaudeUsageAuthorityDisposition, bool) {
    let ((disposition, withheld, stats), counts) =
        observe(|| super::apply_claude_local_evidence_to_scan(support, scan, index));
    assert_eq!(
        counts["placements"],
        stats.session_exclusive_reported_usage_count
    );
    assert_eq!(
        counts["holds"],
        disposition
            .context_file_birth
            .demotion_quarantined_session_count
            + index.claude_usage_authority_pending_count()
            + index.claude_usage_authority_terminal_entity_count()
    );
    (disposition, withheld)
}

pub(super) fn diagnostic() -> Option<Value> {
    let rows = agent_status_upload_rows(&[test_agent_status(SourceKind::ClaudeCode)]);
    assert!(rows[0].diagnostics.len() <= 1);
    rows[0].diagnostics.first().map(|d| json!(d))
}

#[test]
fn hits_wait_for_coverage_and_survive_later_censuses() {
    let _flags = isolate_for_test();
    let (result, rows) = capture(|| {
        source_prepare("claude_code", || (), |_| false);
        source_finish("claude_code", false, || -> anyhow::Result<()> {
            stored_proof::holds(1);
            anyhow::bail!("synthetic failure before census")
        })
    });
    assert!(result.is_err());
    assert_eq!(
        rows.last().unwrap()["counts"]["pass"]["stored_proof"],
        json!({"placements": 0, "scope_roots": 0, "holds": 1, "witness_families": null})
    );
    assert_eq!(diagnostic(), None);
    stored_proof::census(0, 0);
    assert_eq!(
        diagnostic().unwrap()["message"],
        "coverage=1 placements=0 holds=1"
    );
    stored_proof::scope_roots(1);
    stored_proof::census(0, 0);
    assert_eq!(
        diagnostic().unwrap()["message"],
        "coverage=1 placements=1 holds=1"
    );
}

#[test]
fn covered_status_follows_each_surviving_claude_row_only_on_upload() {
    let _flags = isolate_for_test();
    stored_proof::census(0, 1);
    let mut a = test_agent_status(SourceKind::ClaudeCode);
    a.account = Some(test_agent_account("account-a", "org-a"));
    let mut b = test_agent_status(SourceKind::ClaudeCode);
    b.account = Some(test_agent_account("account-b", "org-b"));
    let mut filtered = test_agent_status(SourceKind::ClaudeCode);
    let mut account = test_agent_account("account-c", "org-c");
    account.claude_quota_access_state = Some(ottto_protocol::ClaudeQuotaAccessState::Paused);
    account.account_id = Some("unsafe/id".into());
    account.organization_id = Some("org-c".into());
    filtered.account = Some(account);
    let batch = [
        filtered,
        a,
        test_agent_status(SourceKind::Codex),
        b.clone(),
        test_agent_status(SourceKind::Pi),
    ];
    let only_b = std::slice::from_ref(&b);
    let expected = json!([{
        "code": "stored_proof_seen", "severity": "info", "message": "coverage=1 placements=0 holds=0"
    }]);
    for (input, survivors) in [
        (batch.as_slice(), &batch[1..]),
        (only_b, only_b),
        (batch.as_slice(), &batch[1..]),
    ] {
        let rows = agent_status_upload_rows(input);
        assert_eq!(rows.len(), survivors.len());
        for (mut row, original) in rows.into_iter().zip(survivors) {
            assert_eq!(row.source, original.source);
            if original.source == SourceKind::ClaudeCode {
                assert_eq!(json!(std::mem::take(&mut row.diagnostics)), expected);
            }
            assert_eq!(row, original.clone().redacted_for_backend());
        }
    }
    let setup = crate::agent_status_refresh::with_test_collection(
        AgentStatusCollection {
            snapshots: vec![b.clone()],
            source_health_snapshot: b.clone(),
            setup_snapshot_index: Some(0),
            codex_scan_homes: vec![],
            codex_home_bindings: vec![],
            codex_status_counts: None,
        },
        || {
            crate::agent_status_refresh::setup_snapshot(
                &b.source,
                b.captured_at.clone(),
                b.expires_at.clone(),
            )
            .unwrap()
        },
    );
    assert_eq!(setup, b.redacted_for_backend());
    assert!(setup.diagnostics.is_empty());
}
