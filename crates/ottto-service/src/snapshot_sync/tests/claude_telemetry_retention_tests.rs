// Claude telemetry metadata sweeps and money comparisons through the e2 pipeline.
use super::state_v2_money_tests::{routed, tagged_api};
use super::*;
use crate::snapshots::claude_telemetry_retention::count_held_telemetry;
use crate::snapshots::sampled_scan::transition_fixture::money_oracle::assert_equivalent;
use std::collections::BTreeSet;

const GONE: &str = "6338a80a-f36e-4cbc-a5bb-50fc66430ba5";
const COPIED: &str = "7338a80a-f36e-4cbc-a5bb-50fc66430ba5";
const HALF: &str = "8338a80a-f36e-4cbc-a5bb-50fc66430ba5";
const NAMED: &str = "9338a80a-f36e-4cbc-a5bb-50fc66430ba5";

fn member(c: &Corpus, dir: &str, session: &str) -> PathBuf {
    c.support
        .join("local-otel")
        .join(dir)
        .join(format!("{:x}.jsonl", Sha256::digest(session.as_bytes())))
}

/// Which of a session's (API, trace) members exist.
fn members(c: &Corpus, session: &str) -> (bool, bool) {
    (
        member(c, "claude-code-effort", session).exists(),
        member(c, "claude-code-trace-ownership", session).exists(),
    )
}

fn key(c: &Corpus, session: &str) -> String {
    c.root
        .join(format!("{session}.jsonl"))
        .to_string_lossy()
        .into_owned()
}

/// List the corpus transcripts as a complete walk would.
fn listing(c: &Corpus) -> BTreeSet<String> {
    fn list(dir: &Path, listed: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                list(&path, listed);
            } else if path.extension().is_some_and(|ext| ext == "jsonl") {
                listed.insert(path.to_string_lossy().into_owned());
            }
        }
    }
    let mut listed = BTreeSet::new();
    list(&c.root, &mut listed);
    listed
}

fn walked(c: &Corpus) {
    crate::snapshots::money_freshness::walk_ended_for_test(
        SnapshotSource::ClaudeCode,
        Some(listing(c)),
    );
}

fn sweep(c: &Corpus) {
    count_held_telemetry(&c.support, &BTreeSet::new());
}

/// One sweep's page counters, with any earlier reads cleared.
fn counted(run: impl FnOnce()) -> serde_json::Value {
    crate::local_resource_diagnostics::take_claude_sidecar_reparse_for_test();
    run();
    crate::local_resource_diagnostics::take_claude_sidecar_reparse_for_test()
}

/// ROOT and COPY have transcripts; COPY copied request g1 of COPIED. GONE,
/// COPIED, NAMED and HALF (API member only) have none.
fn corpus(name: &str) -> (Corpus, Page) {
    let mut c = Corpus::new(name);
    c.root(
        ROOT,
        &(line(ROOT, "r0", AT, 11) + &line(ROOT, "r1", AT, 12)),
    );
    c.root(COPY, &line(COPY, "g1", AT, 13));
    c.evidence(
        &[api("r0", 11, 100), api("r1", 12, 200)],
        &[trace("r0", ""), trace("r1", "")],
    );
    for (session, request, tokens) in [(COPIED, "g1", 13), (GONE, "g2", 14), (NAMED, "g3", 15)] {
        c.evidence_for(
            session,
            &[api_for(session, request, tokens, tokens * 100)],
            &[trace_for(session, request, "")],
        );
    }
    c.evidence_for(HALF, &[api_for(HALF, "g4", 16, 1600)], &[]);
    std::fs::remove_file(member(&c, "claude-code-trace-ownership", HALF)).unwrap();
    let scanner = E2ScanFixture::capturing_identity();
    let mut warm = ready(&c, &scanner, ScanIndex::default(), 100, true);
    warm.finish();
    (c, warm)
}

fn cold(c: &Corpus) -> Page {
    let mut page = c.raw(
        &E2ScanFixture::capturing_identity(),
        ScanIndex::default(),
        100,
        true,
        &[],
    );
    page.enrich(c);
    page.finish();
    page
}

/// [money] The held sweep preserves every pair, including the half pair.
/// Routed bodies from a cold read are identical before and after the sweep.
#[test]
fn telemetry_retention_equality_oracle() {
    with_e2(|| {
        let (c, _) = corpus("telemetry-retention-oracle");
        let before = cold(&c);
        walked(&c);
        sweep(&c);
        assert_eq!(
            [ROOT, COPIED, NAMED, GONE, HALF].map(|session| members(&c, session)),
            [
                (true, true),
                (true, true),
                (true, true),
                (true, true),
                (true, false)
            ],
        );
        let after = cold(&c);
        assert_equivalent(
            &routed(&before, before.upload_policy),
            &routed(&after, after.upload_policy),
        );
    });
}

/// [money] Positive control: identity-tagged rows for two accounts in one
/// session. The sweep keeps both pairs. With the unread pair present or absent,
/// cold reads, restarts and rereads after survivor growth produce equal bodies.
#[test]
fn telemetry_retention_positive_control_cold_restart_and_append() {
    with_e2(|| {
        let mut c = Corpus::new("telemetry-retention-positive");
        let marker = serde_json::json!({"type":"attachment", "sessionId":ROOT,
            "attachment":{"type":"credential_org",
                "organizationUuid":"11111111-1111-4111-8111-111111111111"}});
        let path = c.root(
            ROOT,
            &(marker.to_string()
                + "\n"
                + &line(ROOT, "r1", AT, 10)
                + &line(ROOT, "r2", "2026-08-02T07:01:00Z", 20)),
        );
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        c.evidence(
            &[
                tagged_api("r1", 10, Some(&a)),
                tagged_api("r2", 20, Some(&b)),
            ],
            &[trace("r1", ""), trace("r2", "")],
        );
        c.evidence_for(
            GONE,
            &[api_for(GONE, "g0", 14, 140)],
            &[trace_for(GONE, "g0", "")],
        );
        let read = |prior: ScanIndex| {
            let mut page = c.raw(&E2ScanFixture::capturing_identity(), prior, 100, true, &[]);
            page.enrich(&c);
            page.finish();
            routed(&page, page.upload_policy)
        };
        let mut warm = c.raw(
            &E2ScanFixture::capturing_identity(),
            ScanIndex::default(),
            100,
            true,
            &[],
        );
        warm.enrich(&c);
        warm.finish();
        assert!(
            warm.scan
                .snapshots
                .iter()
                .any(|item| !item.request_evidence.is_empty()),
            "the fixture carries identity-tagged rows"
        );
        // Both accounts' requests survive qualification: one request each.
        let mut placed = BTreeMap::<String, u64>::new();
        for row in warm
            .scan
            .snapshots
            .iter()
            .flat_map(|item| &item.usage_buckets)
            .flat_map(|bucket| &bucket.model_usage)
        {
            let shares = match &row.identity_parts {
                Some(parts) => parts
                    .iter()
                    .map(|part| (&part.account_identifier_hash, part.request_count))
                    .collect(),
                None => vec![(&row.account_identifier_hash, row.request_count)],
            };
            for (account, requests) in shares {
                if let Some(account) = account {
                    *placed.entry(account.clone()).or_default() += requests;
                }
            }
        }
        assert_eq!(
            placed.into_values().collect::<Vec<_>>(),
            [1, 1],
            "each account keeps its own request"
        );
        let gone = ["claude-code-effort", "claude-code-trace-ownership"].map(|dir| {
            let path = member(&c, dir, GONE);
            let bytes = std::fs::read(&path).unwrap();
            (path, bytes)
        });
        let restore = || {
            for (path, bytes) in &gone {
                std::fs::write(path, bytes).unwrap();
            }
        };
        let unlink = || {
            for (path, _) in &gone {
                std::fs::remove_file(path).unwrap();
            }
        };

        let before = read(ScanIndex::default());
        walked(&c);
        sweep(&c);
        assert_eq!(
            [members(&c, ROOT), members(&c, GONE)],
            [(true, true), (true, true)]
        );
        unlink();
        assert_equivalent(&before, &read(ScanIndex::default()));

        // A restart rereads the survivor once its telemetry changes (a side
        // call with no transcript line); an unchanged survivor emits nothing.
        let prior = c.reload(&mut warm.index);
        c.evidence(
            &[
                tagged_api("r1", 10, Some(&a)),
                tagged_api("r2", 20, Some(&b)),
                tagged_api("side", 4, Some(&b)),
            ],
            &[trace("r1", ""), trace("r2", ""), trace("side", "")],
        );
        let restarted = read(prior.clone());
        restore();
        assert_equivalent(&read(prior.clone()), &restarted);
        unlink();

        append(&path, &line(ROOT, "r3", "2026-08-02T07:02:00Z", 30));
        c.evidence(
            &[
                tagged_api("r1", 10, Some(&a)),
                tagged_api("r2", 20, Some(&b)),
                tagged_api("side", 4, Some(&b)),
                tagged_api("r3", 30, Some(&a)),
            ],
            &[
                trace("r1", ""),
                trace("r2", ""),
                trace("side", ""),
                trace("r3", ""),
            ],
        );
        let appended = read(prior.clone());
        restore();
        assert_equivalent(&read(prior), &appended);
    });
}

/// [money] Cold reads route and place the same usage with an unread pair
/// present, partially present, or absent. The sweep keeps a half pair.
#[test]
fn telemetry_retention_half_pair_preserves_money_and_placement() {
    with_e2(|| {
        let (c, _) = corpus("telemetry-retention-half");
        std::fs::remove_file(member(&c, "claude-code-effort", HALF)).unwrap();
        let before = cold(&c);
        let before = routed(&before, before.upload_policy);

        std::fs::remove_file(member(&c, "claude-code-effort", GONE)).unwrap();
        walked(&c);
        sweep(&c);
        assert_eq!(members(&c, GONE), (false, true));
        let half = cold(&c);
        assert_equivalent(&before, &routed(&half, half.upload_policy));

        std::fs::remove_file(member(&c, "claude-code-trace-ownership", GONE)).unwrap();
        assert_eq!(members(&c, GONE), (false, false));
        assert_eq!(members(&c, ROOT), (true, true));
        let absent = cold(&c);
        assert_equivalent(&before, &routed(&absent, absent.upload_policy));
    });
}

/// [behaviour] Count held pairs from metadata once per complete walk and for
/// removed keys on later passes. Skip the sweep until a walk after restart.
#[test]
fn telemetry_retention_counts_held_pairs_without_reading_bodies() {
    with_e2(|| {
        let (c, mut warm) = corpus("telemetry-retention-hold");
        // A malformed regular file still counts. A non-file member is a fault.
        std::fs::write(member(&c, "claude-code-effort", GONE), "{not json\n").unwrap();
        let fault = member(&c, "claude-code-effort", "fault");
        std::fs::create_dir(&fault).unwrap();

        // (session, members, has a listed transcript)
        let kinds = [
            (ROOT, (true, true), true),
            (GONE, (true, true), false),
            (HALF, (true, false), false),
            (COPIED, (true, true), false),
            (NAMED, (true, true), false),
        ];
        let pair_bytes = |session| {
            ["claude-code-effort", "claude-code-trace-ownership"]
                .map(|dir| member(&c, dir, session))
                .iter()
                .filter_map(|path| std::fs::metadata(path).ok())
                .map(|metadata| metadata.len())
                .sum::<u64>()
        };
        let no_transcript_bytes = kinds
            .iter()
            .filter(|(_, _, listed)| !listed)
            .map(|(session, _, _)| pair_bytes(*session))
            .sum::<u64>();
        let empty = serde_json::json!({});
        let expected = serde_json::json!({
            "claude_telemetry_held_roots": kinds.len(),
            "claude_telemetry_held_no_transcript_roots": 4,
            "claude_telemetry_held_no_transcript_bytes": no_transcript_bytes,
            "claude_telemetry_read_fault": 1,
        });
        for run in ["walk 1", "walk 2", "restart"] {
            if run == "restart" {
                crate::snapshots::money_freshness::walk_ended_for_test(
                    SnapshotSource::ClaudeCode,
                    None,
                );
                let _reloaded = c.reload(&mut warm.index);
                assert_eq!(counted(|| sweep(&c)), empty, "no walk since start");
            }
            walked(&c);
            // Exact counts exclude side-file body reads. The fault is metadata only.
            assert_eq!(counted(|| sweep(&c)), expected, "{run}");
            assert_eq!(counted(|| sweep(&c)), empty, "{run}: backlog already swept");
            for (session, members_before, _) in kinds {
                assert_eq!(members(&c, session), members_before, "{run}: {session}");
            }
        }

        let removed = BTreeSet::from([key(&c, ROOT), key(&c, GONE)]);
        let sweep_removed = || count_held_telemetry(&c.support, &removed);
        assert_eq!(
            counted(sweep_removed),
            serde_json::json!({
                "claude_telemetry_held_roots": 2,
                "claude_telemetry_held_no_transcript_roots": 2,
                "claude_telemetry_held_no_transcript_bytes": pair_bytes(ROOT) + pair_bytes(GONE),
            }),
            "removed keys still count, outside the roster and without another backlog"
        );

        let api_dir = fault.parent().unwrap();
        std::fs::rename(api_dir, api_dir.with_extension("saved")).unwrap();
        std::fs::write(api_dir, "").unwrap();
        walked(&c);
        assert_eq!(
            counted(sweep_removed),
            serde_json::json!({"claude_telemetry_read_fault": 3}),
            "one backlog listing fault and two metadata faults"
        );
        assert_eq!(
            counted(|| sweep(&c)),
            empty,
            "failed backlog already claimed"
        );
    });
}
