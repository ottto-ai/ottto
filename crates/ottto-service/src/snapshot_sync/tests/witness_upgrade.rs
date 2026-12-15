//! Cold open of saved Claude usage evidence.
use super::super::*;
use crate::snapshots::state_v2::seed_published_rows_for_test;

pub(in super::super::super) const LEGACY_OWNER: &str = "3338a80a-f36e-4cbc-a5bb-50fc66430ba5";

// Stored evidence from one root response and its paired API and trace rows.
pub(in super::super::super) const GROWTH_ROWS: &[(&str, &str)] = &[
    (
        ROOT,
        r#"{
            "evidence_fingerprint": "f907f9a3f9b6cd520a18276277cc836a9053ce50f10b99b80238e73c621cb594",
            "member_request_id_fingerprints": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": "5f7bb1c960ae51a50e8c5355a0941f130386339dc9cf9d4685d6405a0af53a1d"},
            "assigned_request_id_fingerprints": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": "5f7bb1c960ae51a50e8c5355a0941f130386339dc9cf9d4685d6405a0af53a1d"}
        }"#,
    ),
    (
        COPY,
        r#"{
            "evidence_fingerprint": "b9ba0ae3ed56345b4b85486b75b968c8f1741db23e4a7ecd6ac6e46c0bde4aca",
            "member_request_id_fingerprints": {"2338a80a-f36e-4cbc-a5bb-50fc66430ba5": "8b3abcb633861a6074d74bed66ac7f53608e1897467f862c589b15f6dcb2f471"},
            "assigned_request_id_fingerprints": {"2338a80a-f36e-4cbc-a5bb-50fc66430ba5": "8b3abcb633861a6074d74bed66ac7f53608e1897467f862c589b15f6dcb2f471"}
        }"#,
    ),
];

// The same r1 evidence, with the native occurrence pinned for exclusive placement.
pub(in super::super::super) const LISTED_ROWS: &[(&str, &str)] = &[(
    ROOT,
    r#"{
        "evidence_fingerprint": "f907f9a3f9b6cd520a18276277cc836a9053ce50f10b99b80238e73c621cb594",
        "member_request_id_fingerprints": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": "5f7bb1c960ae51a50e8c5355a0941f130386339dc9cf9d4685d6405a0af53a1d"},
        "member_occurrence_fingerprints": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": "d6b1e53de24584a130a443976299214cdced2a1b31c1803f8584d615335f5aa7"},
        "assigned_request_id_fingerprints": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": "5f7bb1c960ae51a50e8c5355a0941f130386339dc9cf9d4685d6405a0af53a1d"}
    }"#,
)];

// The root kept r2 for itself and excluded r1, which the sidecar-only
// owner assigned to its own root. The mapper interns the excluded hash set.
pub(in super::super::super) const LEGACY_ROWS: &[(&str, &str)] = &[(
    ROOT,
    r#"{
        "evidence_fingerprint": "da04bcd440793c292261c24f052134efc4a2ad19ae0fcc29a15d3c0a22315cb4",
        "member_request_id_fingerprints": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": "d8a8f5f4e05be54994e080327a4c81a0e6bb00c9b1215cfb4c88b652c5d9d277"},
        "assigned_request_id_fingerprints": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": "d8a8f5f4e05be54994e080327a4c81a0e6bb00c9b1215cfb4c88b652c5d9d277"},
        "legacy_excluded_request_id_hashes": {"1338a80a-f36e-4cbc-a5bb-50fc66430ba5": ["82f3e9c695dc6b8d1b11818d5701919e286de8d47f7c3eb3100c485f79e57828"]},
        "legacy_exclusion_evidence_fingerprint": "637e828918c8cf956883b788776b05c493c11053acba6147eecf2ea1ba5a6dea",
        "legacy_owner_roots": ["3338a80a-f36e-4cbc-a5bb-50fc66430ba5"]
    }"#,
)];

pub(in super::super::super) fn growth_store(
    name: &str,
) -> (Corpus, PathBuf, E2ScanFixture, E2ScanFixture, ScanIndex) {
    let (c, path) = claude_corpus(name);
    c.evidence(&[api("r1", 10, 100)], &[trace("r1", "")]);
    c.evidence_for(
        COPY,
        &[api_for(COPY, "absent", 10, 100)],
        &[trace_for(COPY, "absent", "")],
    );
    let mut disk = Disk::new(&c);
    let (retained, prior) = warm_claude(&c, &disk);
    assert_eq!(prior.accepted_snapshot_fingerprints_for_test().len(), 1);
    seed_published_rows_for_test(&prior, "proof.usage", GROWTH_ROWS);
    let prior = cold_restart(prior);
    let restart = disk.owner(SnapshotSource::ClaudeCode);
    (c, path, retained, restart, prior)
}

pub(in super::super::super) fn legacy_store(name: &str) -> (Corpus, E2ScanFixture, ScanIndex) {
    let (c, path) = claude_corpus(name);
    grow(&path, "r2", 20);
    c.evidence(&[api("r2", 20, 200)], &[trace("r2", "")]);
    c.evidence_for(
        LEGACY_OWNER,
        &[api_for(LEGACY_OWNER, "r1", 10, 100)],
        &[trace_for(LEGACY_OWNER, "r1", "")],
    );
    cold_store(c, LEGACY_ROWS)
}

pub(in super::super::super) fn listed_corpus(name: &str) -> Corpus {
    let (c, _) = claude_corpus(name);
    crate::snapshots::e2_pipeline_scan_fixture::write_exclusions(&c.support, &[ROOT]);
    c.evidence(&[api("r1", 10, 100)], &[trace("r1", "")]);
    c
}

fn cold_store(c: Corpus, rows: &[(&str, &str)]) -> (Corpus, E2ScanFixture, ScanIndex) {
    let mut disk = Disk::new(&c);
    let prior = ScanIndex::load(disk.path(SnapshotSource::ClaudeCode)).unwrap();
    seed_published_rows_for_test(&prior, "proof.usage", rows);
    let prior = cold_restart(prior);
    let restart = disk.owner(SnapshotSource::ClaudeCode);
    (c, restart, prior)
}

fn single_page_upload(c: &Corpus, restart: &E2ScanFixture, prior: ScanIndex) -> ReceiptBody {
    save_inputs(c);
    let mut page = c.raw(restart, prior, 100, true, &[]);
    page.enrich(c);
    page.finish();
    let items = page.scan.snapshots;
    let (result, wire, _) = upload(&items, &mut e2_progress(), ack);
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    assert!(!wire.is_empty());
    ReceiptBody::new(canonical(&wire), SnapshotSource::ClaudeCode, items)
}

#[test]
fn claude_witnessed_family_growth() {
    let name = "claude_witnessed_family_growth";
    if !supported(name) {
        return;
    }
    with_e2(|| {
        let (c, path, retained, restart, prior) = growth_store(name);
        grow(&path, "r2", 20);
        let mut pages = claude_pages(
            &c,
            &retained,
            &restart,
            [prior.clone(), prior.clone(), prior],
            (0, 1, 0),
        );
        finish_claude_pages(&c, &mut pages);
        for page in &pages {
            assert_eq!(page.scan.snapshots.len(), 1);
            let item = &page.scan.snapshots[0];
            assert_eq!(item.source_session_id, ROOT);
            assert_eq!((item.request_count, item.input_tokens), (2, 30));
        }
        receipt(name, &[compare_claude_uploads(&pages)]);
    });
}

#[test]
fn claude_witness_legacy_owner_root() {
    let name = "claude_witness_legacy_owner_root";
    if !supported(name) {
        return;
    }
    with_e2(|| {
        let (c, restart, prior) = legacy_store(name);
        let body = single_page_upload(&c, &restart, prior);
        assert!(body.items.iter().any(|item| {
            item.source_session_id == ROOT && item.request_count > 0 && item.input_tokens > 0
        }));
        receipt(name, &[body]);
    });
}

#[test]
fn claude_listed_witness_placement() {
    let name = "claude_listed_witness_placement";
    if !supported(name) {
        return;
    }
    with_e2(|| {
        let (c, restart, prior) = cold_store(listed_corpus(name), LISTED_ROWS);
        let body = single_page_upload(&c, &restart, prior);
        let [item] = body.items.as_slice() else {
            panic!("expected exactly one ROOT snapshot");
        };
        assert_eq!(item.source_session_id, ROOT);
        assert_eq!(
            item.usage_accounting_contract.as_deref(),
            Some("session_exclusive_reported_usage:v1")
        );
        assert_eq!(
            item.cost
                .as_ref()
                .and_then(|cost| cost.total_cost_usd.as_deref()),
            Some("0.0001")
        );
        assert_eq!(
            (item.request_count, item.input_tokens, item.output_tokens),
            (1, 10, 10)
        );
        assert_eq!(
            (
                item.cache_read_tokens,
                item.cache_creation_5m_tokens,
                item.cache_creation_1h_tokens
            ),
            (3, 5, 2)
        );
        receipt(name, &[body]);
    });
}
