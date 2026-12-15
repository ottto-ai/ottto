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
/// Emitted `request_usage_origin` values.
const MATCHED: Option<&str> = Some("telemetry_matched");
const UNPRICED: Option<&str> = Some("telemetry_unpriced");
const REPORTED: Option<&str> = Some("telemetry_reported");

fn at(time: &str) -> String {
    format!("2026-08-02T{time}Z")
}

/// ROOT's advisor-bearing response at 08:00:10, in its own hour: the top
/// level and the `message` iteration state the executor's own call (10
/// input, 10 output); the `advisor_message` iteration adds 3 input on
/// `ADVISOR`.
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
/// A side call under B: telemetry and a trace owner, no transcript line.
fn side() -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    told("side", 5, B, "09:00:20", Some(50))
}

/// The move page's telemetry: the request's own row under `who`, r2 and the
/// side call under B; the `gap` line has none.
fn move_page_rows(
    who: (char, char),
    cost: Option<u64>,
) -> [crate::claude_local_otel::ClaudeLocalOtelEvidence; 4] {
    [r0(), adv(who, cost), r2(), side()]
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

/// (bucket start, model, usage origin, placement) of one share.
type ShareKey = (String, String, Option<String>, Placement);
/// (input, output, requests, cost) of one share.
type Share = (u64, u64, u64, Option<String>);
type Shares = BTreeMap<ShareKey, Share>;

/// Every share of `item` by bucket, model, emitted usage origin and
/// placement, split by identity part.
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
            let origin = row.selector_context.get("request_usage_origin").cloned();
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
                let key = (
                    bucket.bucket_start.clone(),
                    row.model.clone(),
                    origin.clone(),
                    placement,
                );
                assert!(
                    placed.insert(key, share).is_none(),
                    "one share per bucket, model, origin and placement"
                );
            }
        }
    }
    placed
}

fn key(start: &str, model: &str, origin: Option<&str>, placement: Placement) -> ShareKey {
    (
        at(start),
        model.to_owned(),
        origin.map(str::to_owned),
        placement,
    )
}

/// ROOT's shares. r0: 07:00 hour, A, 11 tokens, 110 micros. The
/// advisor-bearing request in the 08:00 hour under `adv`: priced (`origin`
/// matched), the reported cost covers its advisor part and its executor
/// share holds 13 input, 1 request and 7 micros; costless, the executor
/// keeps 10 input and its request (`origin` unpriced, or none without
/// telemetry) and the advisor model holds 3 input and no request, with no
/// origin and no cost. With `move_page`, the 09:00 hour: r2 under B (12
/// tokens, 120 micros), the side call under B (5 tokens, 50 micros,
/// reported) and the evidence gap carrying r2's B (7 tokens, no cost).
fn expected_shares(priced: bool, origin: Option<&str>, adv: Placement, move_page: bool) -> Shares {
    let mut expected = BTreeMap::from([(
        key("07:00:00", EXECUTOR, MATCHED, own(A)),
        (11, 11, 1, Some("0.00011".to_owned())),
    )]);
    if move_page {
        expected.extend([
            (
                key("09:00:00", EXECUTOR, MATCHED, own(B)),
                (12, 12, 1, Some("0.00012".to_owned())),
            ),
            (
                key("09:00:00", EXECUTOR, REPORTED, own(B)),
                (5, 5, 1, Some("0.00005".to_owned())),
            ),
            (key("09:00:00", EXECUTOR, None, carried(B)), (7, 7, 1, None)),
        ]);
    }
    if priced {
        expected.insert(
            key("08:00:00", EXECUTOR, origin, adv),
            (13, 10, 1, Some("0.000007".to_owned())),
        );
    } else {
        expected.insert(
            key("08:00:00", EXECUTOR, origin, adv.clone()),
            (10, 10, 1, None),
        );
        expected.insert(key("08:00:00", ADVISOR, None, adv), (3, 0, 0, None));
    }
    expected
}

/// The sync loop's tagging step: the page's sessions' accepted shares are
/// point-loaded from the route's progress, then enrichment reads them.
/// Returns this page's `accepted_share_changed` count and its count of
/// frozen accepted rows no current row key matches (`accepted_row_vanished`).
fn tag(c: &Corpus, page: &mut Page, route: &Route) -> [u64; 2] {
    let mut progress = route.load();
    let sessions = page.scan.snapshots.iter();
    progress
        .load_identity(sessions.map(|item| item.source_session_id.as_str()))
        .unwrap();
    take_identity_counts();
    page.enrich_with(c, Some(&mut progress.accepted_identity_buckets));
    let counts = serde_json::to_value(take_identity_counts()).unwrap();
    page.finish();
    ["accepted_share_changed", "accepted_row_vanished"]
        .map(|name| counts["identity_cap"][name].as_u64().unwrap_or_default())
}

/// ROOT's accepted shares as `progress` holds them, point-loaded.
fn ledger(progress: &mut SnapshotUploadProgress) -> Value {
    progress.load_identity([ROOT]).unwrap();
    serde_json::to_value(progress.accepted_identity_buckets.get(ROOT)).unwrap()
}

/// The ledger's frozen shares by bucket start (unix seconds): the number of
/// frozen rows and their tagged authorities. Untagged entries are skipped.
fn frozen(ledger: &Value) -> BTreeMap<u64, (usize, BTreeSet<String>)> {
    let mut rows = BTreeMap::<u64, (BTreeSet<String>, BTreeSet<String>)>::new();
    for share in ledger["shares"].as_array().into_iter().flatten() {
        let Some(authority) = share["authority"].as_str() else {
            continue;
        };
        let entry = rows.entry(share["bucket"].as_u64().unwrap()).or_default();
        entry.0.insert(share["row"].as_str().unwrap().to_owned());
        entry.1.insert(authority.to_owned());
    }
    rows.into_iter()
        .map(|(bucket, (rows, authorities))| (bucket, (rows.len(), authorities)))
        .collect()
}

fn hour_start(time: &str) -> u64 {
    u64::try_from(nanos(&at(time)) / 1_000_000_000).unwrap()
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

/// A cold Full of the session from an empty index (the settled index has
/// nothing to re-read), tagged under `route`'s ledger: its
/// `accepted_share_changed` and `accepted_row_vanished` counts, and ROOT's
/// shares and refusal count.
fn cold_pass(c: &Corpus, route: &Route) -> ([u64; 2], Shares, u64) {
    let mut page = c.raw(
        &E2ScanFixture::capturing_identity(),
        ScanIndex::default(),
        100,
        true,
        &[],
    );
    assert_eq!(page.modes, (1, 0, 0), "cold Full");
    let changed = tag(c, &mut page, route);
    let item = body(&page, ROOT).expect("ROOT publishes");
    (changed, shares(item), item.request_identity_refusals)
}

/// `shares` with the share at `from` placed untagged instead.
fn refused_at(mut shares: Shares, from: ShareKey) -> Shares {
    let share = shares.remove(&from).expect("the share to refuse");
    let (start, model, origin, _) = from;
    assert!(shares
        .insert((start, model, origin, untagged()), share)
        .is_none());
    shares
}

/// [money] Row 1. Page 0 reads r0 under A and the advisor-bearing request in
/// the next hour (a row r0 does not freeze), either with no telemetry yet
/// (`tagged_first` false: it carries A, placement that freezes nothing) or
/// with A's own telemetry (true: A freezes the request's rows); the page is
/// ACKed into the ledger and committed. The move page: the request's
/// telemetry names B, and r2 under B, a side call under B and an evidence
/// gap after r2 are appended. The warm Tail, a cold Full and a restarted
/// Tail emit the same account, organization, hour, model, usage origin and
/// placement origin per share and pass the money oracle. Admissible move:
/// every share of the request sits in B, none in A, with no refusal; a
/// `not_stored` reply to the offer is applied (sent, held) and keeps the
/// ledger across a reload; the exact ACK and a reload freeze A's row at
/// 07:00 and B's rows at 08:00 and 09:00, and nothing else; then a quiet
/// owner re-offers nothing, the same B evidence passes with no refusal and
/// a same-key B->A attempt is refused. The two replies are alternative
/// answers to the same offer, each on its own copy of page 0's ledger: a
/// `not_stored` body is held from re-offer as it was sent. Tagged first:
/// the same-key A->B attempt reports `accepted_share_changed` and sends the
/// share untagged with equal money.
fn advisor_move(cost: Option<u64>, tagged_first: bool) {
    let priced = cost.is_some();
    let told_origin = if priced { MATCHED } else { UNPRICED };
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
        assert_eq!(tag(&c, &mut first, &route), [0, 0]);
        let page_zero = if tagged_first {
            expected_shares(priced, told_origin, own(A), false)
        } else {
            expected_shares(false, None, carried(A), false)
        };
        let item = body(&first, ROOT).expect("ROOT publishes");
        assert_eq!(shares(item), page_zero, "page 0 placement and money");
        ack_into(&unstored, &first.scan.snapshots);
        let prior = commit_acked(&disk, &route, &mut first);

        append(
            &path,
            &(line(ROOT, "r2", &at("09:00:10"), 12) + &line(ROOT, "gap", &at("09:00:30"), 7)),
        );
        input_clock(&path);
        publish(&c, &move_page_rows(B, cost));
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
        assert_eq!(pages[1].modes, (1, 0, 0), "cold Full");
        assert_eq!(pages[2].modes, (0, 1, 0), "restarted owner Tail");
        let changed = pages.each_mut().map(|page| tag(&c, page, &route));
        let moved = if tagged_first { untagged() } else { own(B) };
        let expected = expected_shares(priced, told_origin, moved, true);
        let routes = pages
            .each_ref()
            .map(|page| routed(page, page.upload_policy));
        for ((arm, page), [changed, vanished]) in ["warm Tail", "cold Full", "restarted Tail"]
            .into_iter()
            .zip(&pages)
            .zip(changed)
        {
            assert_eq!(vanished, 0, "{arm}: every frozen row is still present");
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

        // The restarted owner's offer answered `not_stored`: the reply is
        // applied to that exact body, and the ledger stays as page 0 left
        // it, also after a reload.
        let [_, _, mut offered] = pages;
        let item = body(&offered, ROOT).expect("ROOT publishes");
        let fingerprint = item.snapshot_fingerprint.clone();
        let witness = snapshot_upload_body_witness(item);
        let mut progress = unstored.load();
        let before = ledger(&mut progress);
        let page_zero_frozen = frozen(&before);
        assert_eq!(
            page_zero_frozen.keys().copied().collect::<Vec<_>>(),
            [hour_start("07:00:00")],
            "page 0 froze only r0's row"
        );
        let a_authority = page_zero_frozen[&hour_start("07:00:00")].1.clone();
        assert_eq!(a_authority.len(), 1, "r0's row is A's alone");
        assert_eq!(
            ledger(&mut route.load()),
            before,
            "both branches start equal"
        );
        let fingerprints = progress.accepted_fingerprints.clone();
        let (result, sent, _) = upload(&offered.scan.snapshots, &mut progress, |batch| {
            ack_with_disposition(batch, "not_stored")
        });
        assert!(result.is_ok(), "the not_stored reply is accepted");
        let sent = sent
            .iter()
            .flat_map(|wire| {
                let wire: Value = serde_json::from_slice(wire).unwrap();
                wire["snapshots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|body| body["snapshot_fingerprint"].as_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            sent,
            std::slice::from_ref(&fingerprint),
            "the offer was sent once"
        );
        assert!(
            progress.context_resend.not_stored.contains(&fingerprint),
            "the reply marks the offer not stored"
        );
        assert_eq!(
            progress.quarantined_fingerprints[&fingerprint]
                .upload_body_witness
                .as_deref(),
            Some(witness.as_str()),
            "the offered body is held"
        );
        assert_eq!(
            progress.accepted_fingerprints, fingerprints,
            "no body stored"
        );
        assert_eq!(ledger(&mut progress), before, "not_stored keeps the ledger");
        progress.save_fixture(&unstored.progress_path()).unwrap();
        assert_eq!(ledger(&mut unstored.load()), before, "and across a reload");

        // The same offer exactly ACKed, then reloaded: the ledger freezes
        // A's row at 07:00, the request's B rows at 08:00 (the executor's,
        // and costless also the advisor model's) and r2's and the side
        // call's B rows at 09:00. The carried gap freezes nothing.
        let next = commit_acked(&disk, &route, &mut offered);
        let after = frozen(&ledger(&mut route.load()));
        let b_authority = after[&hour_start("09:00:00")].1.clone();
        assert_eq!(b_authority.len(), 1, "one authority at 09:00");
        assert_ne!(b_authority, a_authority, "B is not A");
        let request_rows = if priced { 1 } else { 2 };
        assert_eq!(
            after,
            BTreeMap::from([
                (hour_start("07:00:00"), (1, a_authority)),
                (hour_start("08:00:00"), (request_rows, b_authority.clone())),
                (hour_start("09:00:00"), (2, b_authority)),
            ]),
            "the exact ACK freezes A at 07:00 and B at 08:00 and 09:00"
        );
        let quiet_owner = E2ScanFixture::capturing_identity();
        disk.begin(&quiet_owner, SnapshotSource::ClaudeCode);
        let mut quiet = c.raw(&quiet_owner, next, 100, true, &[]);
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
        // The reloaded ledger's keys and authorities, through its own lookup:
        // the same evidence again matches every frozen row key (none
        // vanished) with the same authority (no refusal), so the frozen rows
        // counted above are A's r0 row at 07:00, the request's B rows at
        // 08:00 and r2's and the side call's B rows at 09:00.
        assert_eq!(
            cold_pass(&c, &route),
            ([0, 0], expected.clone(), 0),
            "B's settled shares accept B's own evidence"
        );
        // Each frozen row refuses a same-key change, and only those: r0
        // A->B at 07:00, the request B->A at 08:00 (each of its rows), and
        // r2 and the side call B->A at 09:00. The gap's row was never frozen
        // (a carried share is placement, never proof): it follows r2's new
        // account as a carried A share with no refusal. Money is equal.
        publish(
            &c,
            &[
                told("r0", 11, B, "07:00:10", Some(110)),
                adv(A, cost),
                told("r2", 12, A, "09:00:10", Some(120)),
                told("side", 5, A, "09:00:20", Some(50)),
            ],
        );
        let ([changed, vanished], refused, refusals) = cold_pass(&c, &route);
        assert!(changed >= 3, "accepted_share_changed in all three hours");
        assert_eq!(vanished, 0, "every frozen row is still present");
        assert!(refusals > 0, "refused");
        let mut expected = expected_shares(priced, told_origin, untagged(), true);
        for refused in [
            key("07:00:00", EXECUTOR, MATCHED, own(A)),
            key("09:00:00", EXECUTOR, MATCHED, own(B)),
            key("09:00:00", EXECUTOR, REPORTED, own(B)),
        ] {
            expected = refused_at(expected, refused);
        }
        let gap = expected
            .remove(&key("09:00:00", EXECUTOR, None, carried(B)))
            .expect("the gap's share");
        expected.insert(key("09:00:00", EXECUTOR, None, carried(A)), gap);
        assert_eq!(
            refused, expected,
            "each frozen row's changed share is sent untagged, the gap follows r2"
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
