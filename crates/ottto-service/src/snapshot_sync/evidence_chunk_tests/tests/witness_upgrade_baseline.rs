//! Verify that the saved-row fixtures exercise the old reader and evidence fold.
use super::super::super::money_equivalence_tests::witness_upgrade_fixtures::{
    growth_store, legacy_store, listed_corpus, GROWTH_ROWS, LEGACY_OWNER, LEGACY_ROWS, LISTED_ROWS,
};
use super::super::super::*;
use crate::claude_local_otel::{
    load_claude_api_request_evidence_report, load_claude_trace_ownership_evidence,
};
use crate::snapshots::claude_cross_root_evidence::{CrossRootEvidence, EvidenceScope};
use serde_json::Value;

fn assert_hydrated_witnesses(index: &ScanIndex, rows: &[(&str, &str)]) {
    let encoded = serde_json::to_value(index).unwrap();
    let witnesses = encoded["claude_usage_family_witnesses"]
        .as_object()
        .unwrap();
    assert_eq!(witnesses.len(), rows.len());
    for &(root, json) in rows {
        // The serializer also carries raw holds. Require a typed witness.
        assert!(index
            .claude_usage_family_witness_digest_for_test(root)
            .is_some());
        assert_eq!(
            witnesses[root],
            serde_json::from_str::<Value>(json).unwrap()
        );
    }
}

#[test]
fn listed_witness_matches_transcript_and_sidecars() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    with_e2(|| {
        let c = listed_corpus("listed-witness-baseline");
        let page = c.raw(
            &E2ScanFixture::default(),
            ScanIndex::default(),
            100,
            false,
            &[],
        );
        assert!(!e2::family_applies(&page.index, ROOT, None));
        let mut computed = ScanIndex::default();
        assert!(
            computed.install_stored_claude_family_witness_from_support_for_test(
                ROOT,
                &page.scan.snapshots,
                &c.support,
            )
        );
        assert_hydrated_witnesses(&computed, LISTED_ROWS);
    });
}

#[test]
fn old_claude_usage_witnesses_hydrate_and_feed_the_page() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    with_e2(|| {
        let (c, path, _, restart, prior) = growth_store("witness-growth-baseline");
        assert_hydrated_witnesses(&prior, GROWTH_ROWS);

        let first = c.raw(
            &E2ScanFixture::default(),
            ScanIndex::default(),
            100,
            false,
            &[],
        );
        let mut computed = ScanIndex::default();
        assert!(
            computed.install_stored_claude_family_witness_from_support_for_test(
                ROOT,
                &first.scan.snapshots,
                &c.support,
            )
        );
        let mut encoded = serde_json::to_value(&computed).unwrap();
        let witness = encoded["claude_usage_family_witnesses"][ROOT]
            .as_object_mut()
            .unwrap();
        // The stored shape predates occurrence fingerprints.
        assert!(witness.remove("member_occurrence_fingerprints").is_some());
        assert_eq!(
            encoded["claude_usage_family_witnesses"][ROOT],
            serde_json::from_str::<Value>(GROWTH_ROWS[0].1).unwrap(),
        );

        money_equivalence_tests::grow(&path, "r2", 20);
        let mut grown = c.raw(&restart, prior, 100, true, &[]);
        assert_eq!(restart.paths(), [path]);
        grown.enrich(&c);
        grown.finish();
        assert_eq!(grown.stats.candidate_root_count, 1);
        assert_eq!(grown.stats.api_evidence_row_count, 1);
        assert_eq!(grown.scan.snapshots.len(), 1);
        let item = &grown.scan.snapshots[0];
        assert_eq!(
            (item.source_session_id.as_str(), item.request_count),
            (ROOT, 2)
        );
        assert!(crate::snapshots::claude_request_money::is_request_owned_literal(item));
        assert_ne!(
            item.usage_accounting_contract.as_deref(),
            Some("session_exclusive_reported_usage:v1"),
        );

        let (c, restart, prior) = legacy_store("witness-legacy-owner-baseline");
        assert_hydrated_witnesses(&prior, LEGACY_ROWS);
        let mut page = c.raw(&restart, prior, 100, true, &[]);
        let items = &page.scan.snapshots;
        let kept = crate::snapshot_sync::telemetry_only::claude_evidence_root_session_ids(items)
            .into_iter()
            .collect::<BTreeSet<_>>();
        assert_eq!(kept, BTreeSet::from([ROOT.to_owned()]));
        let parents = EvidenceScope::fork_parents(items);
        assert!(parents.is_empty());
        let own = load_claude_api_request_evidence_report(&c.support, kept.iter().cloned());
        let (scope, counts) =
            crate::local_resource_diagnostics::stored_proof::tests::observe(|| {
                EvidenceScope::of_page(items, &page.index, &kept, parents, &own.evidence)
            });
        assert_eq!(counts["scope_roots"], 1);
        let (_, overlap) = crate::local_resource_diagnostics::stored_proof::tests::observe(|| {
            EvidenceScope::of_page(
                items,
                &page.index,
                &kept,
                vec![(ROOT.into(), LEGACY_OWNER.into())],
                &own.evidence,
            )
        });
        assert!(overlap.is_null());
        let roots = scope.roots().cloned().collect::<Vec<_>>();
        assert_eq!(roots, [ROOT, LEGACY_OWNER]);

        let mut cross = CrossRootEvidence::new(items, scope);
        assert!(!cross.named_owners(ROOT, "r1").any(|id| id == LEGACY_OWNER));
        assert_eq!(cross.request_roots.get("r1"), None);
        let api = load_claude_api_request_evidence_report(&c.support, roots.iter().cloned());
        let trace = load_claude_trace_ownership_evidence(&c.support, roots.iter().cloned());
        assert!(api.health.is_complete() && trace.is_complete());
        for root in &roots {
            let api_rows = &api.evidence[root];
            let trace_rows = &trace.evidence[root];
            let api_ids = api_rows.iter().map(|row| row.request_id.as_str()).collect();
            let trace_ids = trace_rows
                .iter()
                .map(|row| row.request_id.as_str())
                .collect();
            cross.add_root(root, Some(api_rows), Some(trace_rows), &api_ids, &trace_ids);
        }
        assert_eq!(api.evidence[LEGACY_OWNER][0].request_id, "r1");
        assert_eq!(cross.request_roots.get("r1"), Some(Some(1)));

        page.enrich(&c);
        page.finish();
        assert_eq!(page.stats.candidate_root_count, 2);
        assert_eq!(page.stats.complete_sidecar_root_count, 2);
        assert_eq!(page.stats.api_evidence_row_count, 2);
    });
}
