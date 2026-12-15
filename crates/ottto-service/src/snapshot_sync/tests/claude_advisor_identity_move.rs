//! An advisor-bearing request's identity move across a whole two-account
//! scan, on the warm Tail, a cold Full and a restarted Tail, under the
//! accepted-share ledger the sync loop keeps in its upload progress.

use super::super::super::accepted_identity_cap_tests::Route;
use super::super::super::claude_login_only_org_tests::{parts_conserve, Placement};
use super::super::super::state_v2_money_tests::routed;
use super::super::*;
use crate::snapshots::claude_request_identity::{take_identity_counts, TELEMETRY};
use crate::snapshots::sampled_scan::transition_fixture::money_oracle::assert_equivalent;

const EXECUTOR: &str = "claude-haiku-4-5";
const ADVISOR: &str = "claude-opus-4-8";
/// (login, org) characters: A is the session's first account, B the move's.
const A: (char, char) = ('a', 'b');
const B: (char, char) = ('9', '8');

fn at(time: &str) -> String {
    format!("2026-08-02T{time}Z")
}

/// ROOT's advisor-bearing response at 08:00:10, in its own hour: the top level and the
/// `message` iteration state the executor's own call (10 input, 10 output);
/// the `advisor_message` iteration adds 3 input on `ADVISOR`.
fn advised_line() -> String {
    let mut value: Value =
        serde_json::from_str(line(ROOT, "adv", &at("08:00:10"), 10).trim()).unwrap();
    value["message"]["usage"]["iterations"] = json!([
        {"type":"message","input_tokens":10,"output_tokens":10,
            "cache_read_input_tokens":3,"cache_creation_input_tokens":7,
            "cache_creation":{"ephemeral_5m_input_tokens":5,"ephemeral_1h_input_tokens":2}},
        {"type":"advisor_message","model":ADVISOR,"input_tokens":3,"output_tokens":0,
            "cache_read_input_tokens":0,"cache_creation_input_tokens":0}
    ]);
    value.to_string() + "\n"
}

/// `who`'s complete telemetry for `request` at `time`, with `cost` micros
/// (None: costless).
fn told(
    request: &str,
    tokens: u64,
    (login, org): (char, char),
    time: &str,
    cost: Option<u64>,
) -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    let mut row = api_login(ROOT, request, tokens, login, Some(org));
    row.observed_at = at(time);
    row.cost_usd_micros = cost;
    row.fingerprint.clear();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&row).unwrap())
    );
    row
}

fn r0() -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    told("r0", 11, A, "07:00:10", Some(110))
}
fn adv(who: (char, char), cost: Option<u64>) -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    told("adv", 10, who, "08:00:10", cost)
}
fn r2() -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    told("r2", 12, B, "09:00:10", Some(120))
}

fn publish(c: &Corpus, rows: &[crate::claude_local_otel::ClaudeLocalOtelEvidence]) {
    let traces = rows
        .iter()
        .map(|row| trace_for(ROOT, &row.request_id, ""))
        .collect::<Vec<_>>();
    c.evidence(rows, &traces);
}

fn own((login, org): (char, char)) -> Placement {
    (
        TELEMETRY.to_owned(),
        Some(login.to_string().repeat(64)),
        Some(org.to_string().repeat(64)),
        None,
    )
}
fn carried(who: (char, char)) -> Placement {
    let mut placement = own(who);
    placement.3 = Some(crate::snapshots::AccountSource::CarriedForward);
    placement
}
fn untagged() -> Placement {
    (String::new(), None, None, None)
}

/// (input, output, requests, cost) of one share.
type Share = (u64, u64, u64, Option<String>);
type Shares = BTreeMap<(String, String, Placement), Share>;

/// Every share of `item` by (bucket start, model, placement), split by
/// identity part.
fn shares(item: &SnapshotItem) -> Shares {
    let mut placed = BTreeMap::new();
    for bucket in &item.usage_buckets {
        for row in &bucket.model_usage {
            let parts: Vec<_> = match &row.identity_parts {
                Some(parts) => parts
                    .iter()
                    .map(|part| {
                        let share = (
                            part.input_tokens,
                            part.output_tokens,
                            part.request_count,
                            part.cost_usd.clone(),
                        );
                        (&part.account_identifier_hash, part.evidence_ref, share)
                    })
                    .collect(),
                None => {
                    let share = (
                        row.input_tokens,
                        row.output_tokens,
                        row.request_count,
                        row.cost_usd.clone(),
                    );
                    vec![(&row.account_identifier_hash, row.evidence_ref, share)]
                }
            };
            for (login, at, share) in parts {
                let placement = at.map_or_else(untagged, |at| {
                    let evidence = &item.request_evidence[usize::from(at)];
                    (
                        evidence.identity_basis.clone(),
                        login.clone(),
                        evidence.provider_workspace_hash.clone(),
                        evidence.account_source,
                    )
                });
                let key = (bucket.bucket_start.clone(), row.model.clone(), placement);
                assert!(
                    placed.insert(key, share).is_none(),
                    "one share per bucket, model and placement"
                );
            }
        }
    }
    placed
}

/// ROOT's shares: r0 (07:00 hour, A, 11 tokens, 110 micros), the
/// advisor-bearing request (08:00 hour) under `adv`, and with `with_r2` r2
/// (09:00 hour, B, 12 tokens, 120 micros). Priced, the request's reported
/// cost covers its advisor part: its executor share holds 13 input, 1
/// request and 7 micros. Costless, the executor keeps 10 input and its
/// request and the advisor model holds 3 input and no request, with no cost.
fn expected_shares(priced: bool, adv: Placement, with_r2: bool) -> Shares {
    let hour =
        |start: &str, model: &str, placement: Placement| (at(start), model.to_owned(), placement);
    let mut expected = BTreeMap::from([(
        hour("07:00:00", EXECUTOR, own(A)),
        (11, 11, 1, Some("0.00011".to_owned())),
    )]);
    if with_r2 {
        expected.insert(
            hour("09:00:00", EXECUTOR, own(B)),
            (12, 12, 1, Some("0.00012".to_owned())),
        );
    }
    if priced {
        expected.insert(
            hour("08:00:00", EXECUTOR, adv),
            (13, 10, 1, Some("0.000007".to_owned())),
        );
    } else {
        expected.insert(hour("08:00:00", EXECUTOR, adv.clone()), (10, 10, 1, None));
        expected.insert(hour("08:00:00", ADVISOR, adv), (3, 0, 0, None));
    }
    expected
}

/// The sync loop's tagging step: the page's sessions' accepted shares are
/// point-loaded from the route's progress, then enrichment reads them.
/// Returns the `accepted_share_changed` count of this page.
fn tag(c: &Corpus, page: &mut Page, route: &Route) -> u64 {
    let mut progress = route.load();
    let sessions = page.scan.snapshots.iter();
    progress
        .load_identity(sessions.map(|item| item.source_session_id.as_str()))
        .unwrap();
    take_identity_counts();
    page.enrich_with(c, Some(&mut progress.accepted_identity_buckets));
    let counts = serde_json::to_value(take_identity_counts()).unwrap();
    page.finish();
    counts["identity_cap"]["accepted_share_changed"]
        .as_u64()
        .unwrap_or_default()
}

/// ROOT's accepted shares as `progress` holds them, point-loaded.
fn ledger(progress: &mut SnapshotUploadProgress) -> Value {
    progress.load_identity([ROOT]).unwrap();
    serde_json::to_value(progress.accepted_identity_buckets.get(ROOT)).unwrap()
}

/// `items` exactly ACKed into `route`'s ledger, which is saved.
fn ack_into(route: &Route, items: &[SnapshotItem]) {
    let mut progress = route.load();
    let (result, _, _) = upload(items, &mut progress, ack);
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    progress.save_fixture(&route.progress_path()).unwrap();
}

/// The page's bodies exactly ACKed under the route's progress, their ACKs in
/// its index, committed on `disk`; the progress is saved and reloaded as the
/// next cycle does. Returns the next process's index.
fn commit_acked(disk: &Disk, route: &Route, page: &mut Page) -> ScanIndex {
    let mut progress = route.load();
    let (result, _, _) = upload(&page.scan.snapshots, &mut progress, ack);
    assert_eq!(result.unwrap(), ResumableUploadResult::Completed);
    page.index
        .record_accepted_snapshot_fingerprints(&progress.accepted_fingerprints);
    accept_upload_context_acks_for_test(
        &mut page.index,
        &page.scan.snapshots,
        &progress.fresh_context_body_acks,
    );
    progress.save_fixture(&route.progress_path()).unwrap();
    disk.commit(&page.cache, SnapshotSource::ClaudeCode, &mut page.index)
}

/// [money] Row 1. Page 0 reads r0 under A and the advisor-bearing request in
/// the next hour (a row r0 does not freeze), either with no telemetry yet (`tagged_first` false: it
/// carries A, placement that freezes nothing) or with A's own telemetry
/// (true: A freezes the request's rows); the page is ACKed into the ledger
/// and committed. Page 1: the request's telemetry names B and r2 under B is
/// appended. The warm Tail, a cold Full and a restarted Tail emit the same
/// account, organization, hour, model and origin per share and pass the
/// money oracle. Admissible move: every share of the request sits in B, none
/// in A, with no refusal; a `not_stored` reply keeps the ledger across a
/// reload; the exact ACK and a reload settle B (a quiet owner re-offers
/// nothing and a same-key B->A attempt is then refused). The two replies are
/// alternative answers to the same offer, each on its own copy of page 0's
/// ledger: a `not_stored` body is held from re-offer as it was sent.
/// Tagged first: the
/// same-key A->B attempt reports `accepted_share_changed` and sends the
/// share untagged with equal money.
fn advisor_move(cost: Option<u64>, tagged_first: bool) {
    let priced = cost.is_some();
    let name = format!("claude_advisor_identity_move_{tagged_first}_{priced}");
    if !supported(&name) {
        return;
    }
    with_e2(|| {
        let mut c = corpus(&name);
        let path = c.root(
            ROOT,
            &(line(ROOT, "r0", &at("07:00:10"), 11) + &advised_line()),
        );
        input_clock(&path);
        let mut rows = vec![r0()];
        if tagged_first {
            rows.push(adv(A, cost));
        }
        publish(&c, &rows);
        let route = Route::new();
        // The `not_stored` branch's own ledger, seeded with the same ACK.
        let unstored = Route::new();
        let disk = Disk::new(&c);
        let warm = E2ScanFixture::capturing_identity();
        disk.begin(&warm, SnapshotSource::ClaudeCode);
        let mut first = c.raw(&warm, ScanIndex::default(), 100, true, &[]);
        assert_eq!(tag(&c, &mut first, &route), 0);
        let page_zero = if tagged_first {
            expected_shares(priced, own(A), false)
        } else {
            expected_shares(false, carried(A), false)
        };
        let item = body(&first, ROOT).expect("ROOT publishes");
        assert_eq!(shares(item), page_zero, "page 0 placement and money");
        ack_into(&unstored, &first.scan.snapshots);
        let prior = commit_acked(&disk, &route, &mut first);

        append(&path, &line(ROOT, "r2", &at("09:00:10"), 12));
        input_clock(&path);
        publish(&c, &[r0(), adv(B, cost), r2()]);
        let restarted = E2ScanFixture::capturing_identity();
        disk.begin(&restarted, SnapshotSource::ClaudeCode);
        let mut pages = [
            c.raw(&warm, prior.clone(), 100, true, &[]),
            c.raw(
                &E2ScanFixture::capturing_identity(),
                prior.clone(),
                100,
                true,
                &[],
            ),
            c.raw(&restarted, prior.clone(), 100, true, &[]),
        ];
        assert_eq!(pages[0].modes, (0, 1, 0), "warm owner Tail");
        assert_eq!(
            pages[1].modes.1 + pages[1].modes.2,
            0,
            "cold arm reads Full"
        );
        assert_eq!(pages[2].modes, (0, 1, 0), "restarted owner Tail");
        let changed = pages.each_mut().map(|page| tag(&c, page, &route));
        let moved = if tagged_first { untagged() } else { own(B) };
        let expected = expected_shares(priced, moved, true);
        let routes = pages
            .each_ref()
            .map(|page| routed(page, page.upload_policy));
        for ((arm, page), changed) in ["warm Tail", "cold Full", "restarted Tail"]
            .into_iter()
            .zip(&pages)
            .zip(changed)
        {
            let item = body(page, ROOT).expect("ROOT publishes");
            assert!(parts_conserve(item), "{arm}: parts conserve");
            assert_eq!(shares(item), expected, "{arm}: placement and money");
            if tagged_first {
                assert!(changed >= 1, "{arm}: accepted_share_changed");
                assert!(item.request_identity_refusals > 0, "{arm}: refused");
            } else {
                assert_eq!(changed, 0, "{arm}: the move is admissible");
                assert_eq!(item.request_identity_refusals, 0, "{arm}: no refusal");
            }
        }
        assert_equivalent(&routes[1], &routes[0]);
        assert_equivalent(&routes[1], &routes[2]);
        if tagged_first {
            return;
        }

        // The restarted owner's offer answered `not_stored`: the ledger
        // stays as page 0 left it, also after a reload.
        let [_, _, mut offered] = pages;
        let mut progress = unstored.load();
        let before = ledger(&mut progress);
        assert!(!before.is_null(), "page 0 froze r0's A share");
        assert_eq!(
            ledger(&mut route.load()),
            before,
            "both branches start equal"
        );
        let fingerprints = progress.accepted_fingerprints.clone();
        let _result = upload(&offered.scan.snapshots, &mut progress, |batch| {
            ack_with_disposition(batch, "not_stored")
        });
        assert_eq!(
            progress.accepted_fingerprints, fingerprints,
            "no body stored"
        );
        assert_eq!(ledger(&mut progress), before, "not_stored keeps the ledger");
        progress.save_fixture(&unstored.progress_path()).unwrap();
        assert_eq!(ledger(&mut unstored.load()), before, "and across a reload");
        // The same offer exactly ACKed, then reloaded: B's shares settle.
        // The ledger then freezes r0's A, the request's B (one share per
        // row: the executor's, and costless also the advisor model's) and
        // r2's B, in three hours.
        let next = commit_acked(&disk, &route, &mut offered);
        let after = ledger(&mut route.load());
        assert_ne!(after, before, "the exact ACK records B");
        assert_eq!(after["starts"].as_array().map(Vec::len), Some(3));
        let frozen = if priced { 3 } else { 4 };
        assert_eq!(after["shares"].as_array().map(Vec::len), Some(frozen));
        let quiet_owner = E2ScanFixture::capturing_identity();
        disk.begin(&quiet_owner, SnapshotSource::ClaudeCode);
        let mut quiet = c.raw(&quiet_owner, next.clone(), 100, true, &[]);
        assert_eq!(
            quiet.modes.0 + quiet.modes.1,
            0,
            "a quiet owner reads nothing"
        );
        tag(&c, &mut quiet, &route);
        assert!(
            quiet.scan.snapshots.is_empty(),
            "settled: nothing re-offered"
        );
        // B is now frozen: a same-key B->A attempt is refused, money equal.
        publish(&c, &[r0(), adv(A, cost), r2()]);
        let mut back = c.raw(&E2ScanFixture::capturing_identity(), next, 100, true, &[]);
        assert!(
            tag(&c, &mut back, &route) >= 1,
            "B->A: accepted_share_changed"
        );
        assert_eq!(
            shares(body(&back, ROOT).expect("ROOT publishes")),
            expected_shares(priced, untagged(), true),
            "B->A: the share is sent untagged with equal money"
        );
    });
}

/// [money] Row 1, admissible: an advisor-bearing request moves from a
/// carried A to its own B, priced (13 input, 1 request, 7 micros once) and
/// costless (executor 10 input and 1 request, advisor 3 input and none).
#[test]
fn advisor_identity_move_to_a_second_account_settles() {
    for cost in [Some(7), None] {
        advisor_move(cost, false);
    }
}

/// [money] Row 1, refused: the same request first tagged A, then B, keeps
/// `accepted_share_changed` and sends the share untagged with equal money.
#[test]
fn advisor_tagged_same_key_move_reports_accepted_share_changed() {
    for cost in [Some(7), None] {
        advisor_move(cost, true);
    }
}
