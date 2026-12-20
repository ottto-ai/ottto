//! Cold-open checks for the saved-row fixtures and their live evidence scope.
use super::super::super::money_equivalence_tests::witness_upgrade_fixtures::{
    cold_store, growth_store, legacy_store, listed_corpus, GROWTH_ROWS, LEGACY_OWNER, LEGACY_ROWS,
    LISTED_ROWS,
};
use super::super::super::*;
use crate::claude_local_otel::load_claude_api_request_evidence_report;
use crate::snapshots::claude_cross_root_evidence::EvidenceScope;

fn assert_no_hydrated_witnesses(index: &ScanIndex, rows: &[(&str, &str)]) {
    let encoded = serde_json::to_value(index).unwrap();
    assert!(encoded.get("claude_usage_family_witnesses").is_none());
    assert!(encoded.get("claude_usage_authority_quarantine").is_none());
    for &(root, _) in rows {
        assert!(index
            .claude_usage_family_witness_digest_for_test(root)
            .is_none());
        assert!(!index.has_claude_authority_for_test(root));
    }
}

#[test]
fn listed_family_reopens_without_saved_usage() {
    use crate::snapshots::e2_pipeline_scan_fixture::route_of;
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    with_e2(|| {
        let (c, _restart, mut prior) =
            cold_store(listed_corpus("listed-witness-baseline"), LISTED_ROWS);
        let check_listing = |index: &mut ScanIndex| {
            assert_no_hydrated_witnesses(index, LISTED_ROWS);
            // Claude preparation reads the local list on every cycle.
            let source = SnapshotSource::ClaudeCode;
            let revision = crate::snapshot_sync::cycle_body_witness_revision(source);
            index.activate_effective_upload_body_witness_revision(revision);
            source
                .claude_prepare()
                .unwrap()
                .apply_witness_rules(index, &c.support);
            assert!(!e2::family_applies(index, ROOT, None));
            assert!(e2::family_applies(index, COPY, None));
        };
        check_listing(&mut prior);
        let route = route_of(&prior).unwrap();
        prior.save(&route).unwrap();
        // Avoid cold_restart's in-memory copy of the previous cycle's exclusions.
        drop(prior);
        crate::snapshots::state_v2::cold_close_for_test(&route).unwrap();
        let mut reopened = ScanIndex::load(&route).unwrap();
        check_listing(&mut reopened);
    });
}

#[test]
fn old_claude_usage_rows_leave_only_live_evidence_in_scope() {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    with_e2(|| {
        let (c, path, _, restart, prior) = growth_store("witness-growth-upgrade");
        assert_no_hydrated_witnesses(&prior, GROWTH_ROWS);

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

        let (c, restart, prior) = legacy_store("witness-legacy-owner-upgrade");
        assert_no_hydrated_witnesses(&prior, LEGACY_ROWS);
        let mut page = c.raw(&restart, prior, 100, true, &[]);
        let items = &page.scan.snapshots;
        let kept = crate::snapshot_sync::telemetry_only::claude_evidence_root_session_ids(items)
            .into_iter()
            .collect::<BTreeSet<_>>();
        assert_eq!(kept, BTreeSet::from([ROOT.to_owned()]));
        let parents = EvidenceScope::fork_parents(items);
        assert!(parents.is_empty());
        let own = load_claude_api_request_evidence_report(&c.support, kept.iter().cloned());
        let scope = EvidenceScope::of_page(items, &page.index, &kept, parents, &own.evidence);
        assert_eq!(
            scope.roots().map(String::as_str).collect::<Vec<_>>(),
            [ROOT]
        );
        assert!(!scope.roots().any(|root| root == LEGACY_OWNER));

        page.enrich(&c);
        page.finish();
        assert_eq!(page.stats.candidate_root_count, 1);
        assert_eq!(page.stats.complete_sidecar_root_count, 1);
        assert_eq!(page.stats.api_evidence_row_count, 1);
    });
}

#[test]
fn two_passes_leave_the_unchanged_accepted_file_unread() {
    use crate::snapshots::e2_pipeline_scan_fixture::route_of;
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    with_e2(|| {
        let (c, path, _, restart, mut prior) = growth_store("witness-unchanged-control");
        let route = route_of(&prior).unwrap();
        let key = path.to_string_lossy().into_owned();
        let stamp = prior.files[&key].source_file_fingerprint.clone();
        assert!(!stamp.is_empty());
        let accepted = prior.accepted_snapshot_fingerprints_for_test().clone();
        for _ in 0..2 {
            let mut page = c.raw(&restart, prior, 100, true, &[]);
            assert_eq!(page.modes, (0, 0, 0));
            assert!(restart.paths().is_empty());
            page.enrich(&c);
            page.finish();
            assert!(page.scan.snapshots.is_empty());
            let (result, wire, _) = upload(&page.scan.snapshots, &mut e2_progress(), ack);
            assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
            assert!(wire.is_empty());
            assert_eq!(page.index.files[&key].source_file_fingerprint, stamp);
            assert_eq!(
                page.index.accepted_snapshot_fingerprints_for_test(),
                &accepted
            );
            page.index.save(&route).unwrap();
            drop(page);
            crate::snapshots::state_v2::cold_close_for_test(&route).unwrap();
            prior = ScanIndex::load(&route).unwrap();
            assert_eq!(prior.files[&key].source_file_fingerprint, stamp);
            assert_eq!(prior.accepted_snapshot_fingerprints_for_test(), &accepted);
        }
    });
}
