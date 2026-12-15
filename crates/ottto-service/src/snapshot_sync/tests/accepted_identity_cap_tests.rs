// Accepted identity hints for more sessions than one page holds, through the
// native scan, identity tagging, upload/ACK and progress restart adapters.
// The hints live in a published route's progress rows, one per session, and
// each page point-loads its own sessions. The revisited session is ACKed
// first; later sessions are ACKed one page at a time with a progress restart
// between pages, so every leg below reads the same seeded ACK history.
use super::claude_login_only_org_tests::{parts_conserve, placements, Placement};
use super::state_v2_money_tests::routed;
use super::*;
use crate::snapshots::claude_request_identity::{AcceptedBuckets, TELEMETRY};
use crate::snapshots::e2_pipeline_scan_fixture::route_of;
use crate::snapshots::sampled_scan::transition_fixture::{
    money_oracle::{assert_equivalent, assert_no_smaller_reemit, assert_quiet_restart_zero_bytes},
    observe_consumed, Mode, RouteResult,
};

/// (login, org) characters of the synthetic authorities. S starts the
/// session, A is the authority its first ACK froze, B re-tags A's request
/// later, C is a mid-session switch.
const S: (char, char) = ('e', 'f');
const A: (char, char) = ('a', 'b');
const B: (char, char) = ('9', '8');
const C: (char, char) = ('c', 'd');
const PAGE: usize = 100;

#[derive(Clone, Copy, Debug)]
enum Growth {
    /// The revisit only re-tags, plus a new hour under C.
    NextHour,
    /// The re-tagged frozen row also grows in its own hour under B.
    SameHour,
    /// No re-tag: a new hour under C only.
    Unchanged,
}

fn own((login, org): (char, char)) -> Placement {
    (
        TELEMETRY.to_owned(),
        Some(login.to_string().repeat(64)),
        Some(org.to_string().repeat(64)),
        None,
    )
}

fn untagged() -> Placement {
    (String::new(), None, None, None)
}

fn sibling(n: usize) -> String {
    format!("9{n:07x}-f36e-4cbc-a5bb-50fc66430ba5")
}

fn at(time: &str) -> String {
    format!("2026-08-02T{time}Z")
}

/// `who`'s complete telemetry for `request`, observed at its line's `time`.
fn told(
    session: &str,
    request: &str,
    tokens: u64,
    (login, org): (char, char),
    time: &str,
) -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    let mut row = api_login(session, request, tokens, login, Some(org));
    row.observed_at = at(time);
    row.fingerprint.clear();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&row).unwrap())
    );
    row
}

fn publish(c: &Corpus, session: &str, rows: &[crate::claude_local_otel::ClaudeLocalOtelEvidence]) {
    let traces = rows
        .iter()
        .map(|row| trace_for(session, &row.request_id, ""))
        .collect::<Vec<_>>();
    c.evidence_for(session, rows, &traces);
}

/// A published Claude route: its progress rows hold the identity hints.
/// Dropping it erases the custody, then its directory.
pub(super) struct Route {
    session: crate::snapshots::StateV2ColdSession,
    index: ScanIndex,
    _dir: crate::test_scratch::ScratchDir,
}

impl Route {
    pub(super) fn new() -> Self {
        let dir = crate::test_scratch::ScratchDir::canonical("identity-cap-route");
        let (session, index) = crate::snapshots::StateV2ColdSession::publish(
            crate::snapshots::scan_index_persistence::Source::Claude,
            &ScanIndex::default(),
            &dir,
        );
        Self {
            session,
            index,
            _dir: dir,
        }
    }
    pub(super) fn progress_path(&self) -> PathBuf {
        snapshot_upload_progress_path(self.session.path())
    }
    /// The next cycle's progress load, re-keyed: the route's rows.
    pub(super) fn load(&self) -> SnapshotUploadProgress {
        let mut progress = SnapshotUploadProgress::load_for_index(
            &self.index,
            self.session.path(),
            &self.progress_path(),
            &format!("{:064x}", 99),
            snapshot_quarantine_witness(SnapshotSource::ClaudeCode),
        )
        .unwrap();
        assert!(progress.rows.is_some(), "routed progress rows");
        progress
            .accepted_identity_buckets
            .bind_test_key(Some([0x42; 32]));
        progress
    }
}

/// The process restart of the identity-hint owner: its progress is saved,
/// loaded and re-keyed as the next cycle does.
fn restarted(route: &Route, mut progress: SnapshotUploadProgress) -> SnapshotUploadProgress {
    progress.save_fixture(&route.progress_path()).unwrap();
    route.load()
}

/// The production page step: the page's sessions' hints are point-loaded
/// before tagging reads them.
fn enrich(c: &Corpus, page: &mut Page, progress: &mut SnapshotUploadProgress) {
    let sessions = page.scan.snapshots.iter();
    progress
        .load_identity(sessions.map(|item| item.source_session_id.as_str()))
        .unwrap();
    page.enrich_with(c, Some(&mut progress.accepted_identity_buckets));
}

/// `page` with only `session`'s bodies.
fn only(page: &Page, session: &str) -> Page {
    let mut kept = twin(page);
    kept.scan
        .snapshots
        .retain(|item| item.source_session_id == session);
    assert!(!kept.scan.snapshots.is_empty(), "{session} publishes");
    kept
}

/// One finished page of `scanner` over `index`, tagged under a fresh load of
/// `route`'s hints (`None`: no hints).
fn leg(c: &Corpus, scanner: &E2ScanFixture, index: ScanIndex, route: Option<&Route>) -> Page {
    let mut page = c.raw(scanner, index, PAGE * 8, true, &[]);
    match route {
        Some(route) => enrich(c, &mut page, &mut route.load()),
        None => {
            page.enrich_with(c, Some(&mut AcceptedBuckets::for_test()));
        }
    }
    page.finish();
    page
}

fn owner(prior: &ScanIndex) -> E2ScanFixture {
    let scanner = E2ScanFixture::capturing_identity();
    scanner.on_committed_route(&route_of(prior).unwrap());
    scanner
}

struct Seeded {
    route: Route,
    c: Corpus,
    path: PathBuf,
    scanner: E2ScanFixture,
    prior: ScanIndex,
    progress: SnapshotUploadProgress,
    rows: Vec<crate::claude_local_otel::ClaudeLocalOtelEvidence>,
    /// The last sibling, tagged A and never changed, as it was ACKed.
    control: Option<RouteResult>,
    /// That sibling's ACKed body, serialized.
    control_bytes: Option<Vec<u8>>,
}

/// ROOT: r0 under S, r1 under A, gap r2, then a switch to C at r3 and a side
/// call under C, all in one hour. ROOT is ACKed first; then `siblings`
/// sessions are ACKed a page at a time, restarting progress after each page.
fn seed(name: &str, siblings: usize) -> Seeded {
    let mut c = Corpus::new(name);
    let path = c.root(
        ROOT,
        &(line(ROOT, "r0", &at("07:00:10"), 10)
            + &line(ROOT, "r1", &at("07:00:20"), 11)
            + &line(ROOT, "r2", &at("07:00:30"), 12)
            + &line(ROOT, "r3", &at("07:00:40"), 13)),
    );
    let rows = vec![
        told(ROOT, "r0", 10, S, "07:00:10"),
        told(ROOT, "r1", 11, A, "07:00:20"),
        told(ROOT, "r3", 13, C, "07:00:40"),
        told(ROOT, "side", 4, C, "07:00:45"),
    ];
    publish(&c, ROOT, &rows);
    let scanner = E2ScanFixture::capturing_identity();
    let route = Route::new();
    let mut progress = route.load();
    let mut first = c.raw(&scanner, ScanIndex::default(), PAGE, true, &[]);
    enrich(&c, &mut first, &mut progress);
    let acked = placements(body(&first, ROOT).expect("ROOT publishes"));
    for who in [S, A, C] {
        assert!(acked.contains_key(&own(who)), "{who:?} tagged: {acked:?}");
    }
    let mut prior = settle(&c, &ScanIndex::default(), first, &mut progress);
    progress = restarted(&route, progress);
    let mut control = None;
    let mut control_bytes = None;
    for n in 0..siblings {
        let id = sibling(n);
        c.root(&id, &line(&id, &format!("s{n}"), &at("07:30:00"), 5));
        if n + 1 == siblings {
            publish(&c, &id, &[told(&id, &format!("s{n}"), 5, A, "07:30:00")]);
        }
    }
    // The scanner's own page bound splits the siblings; every page is ACKed
    // and progress restarts before the next one.
    let mut acked = BTreeSet::new();
    while acked.len() < siblings {
        let mut page = c.raw(&scanner, prior.clone(), PAGE, true, &[]);
        enrich(&c, &mut page, &mut progress);
        let ids = page
            .scan
            .snapshots
            .iter()
            .map(|item| &item.source_session_id);
        let before = acked.len();
        acked.extend(ids.filter(|id| id.as_str() != ROOT).cloned());
        assert!(acked.len() > before, "each page ACKs new siblings");
        let last = sibling(siblings - 1);
        if body(&page, &last).is_some() {
            let mut sent = only(&page, &last);
            sent.finish();
            control = Some(routed(&sent, sent.upload_policy));
            control_bytes = Some(serde_json::to_vec(body(&sent, &last).unwrap()).unwrap());
        }
        prior = settle(&c, &prior, page, &mut progress);
        progress = restarted(&route, progress);
    }
    Seeded {
        route,
        c,
        path,
        scanner,
        prior,
        progress,
        rows,
        control,
        control_bytes,
    }
}

/// Each emitted bucket row's totals, in order.
fn row_totals(item: &SnapshotItem) -> Vec<serde_json::Value> {
    let item = serde_json::to_value(item).unwrap();
    item["usage_buckets"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|bucket| {
            bucket["model_usage"]
                .as_array()
                .into_iter()
                .flatten()
                .map(move |row| {
                    json!([
                        bucket["bucket_start"],
                        row["model"],
                        row["input_tokens"],
                        row["output_tokens"],
                        row["cache_read_tokens"],
                        row["request_count"],
                        row["cost_usd"]
                    ])
                })
        })
        .collect()
}

fn session_totals(item: &SnapshotItem) -> serde_json::Value {
    let item = serde_json::to_value(item).unwrap();
    json!([
        item["input_tokens"],
        item["output_tokens"],
        item["cache_read_tokens"],
        item["cache_creation_5m_tokens"],
        item["cache_creation_1h_tokens"],
        item["request_count"],
        item["cost"]
    ])
}

/// The login hashes any usage row or identity part of `item` carries.
fn wire_logins(item: &SnapshotItem) -> BTreeSet<String> {
    let item = serde_json::to_value(item).unwrap();
    let buckets = item["usage_buckets"].as_array().into_iter().flatten();
    let rows = buckets.flat_map(|bucket| bucket["model_usage"].as_array().into_iter().flatten());
    rows.flat_map(|row| {
        let parts = row["identity_parts"].as_array().into_iter().flatten();
        std::iter::once(row).chain(parts)
    })
    .filter_map(|tagged| {
        tagged["account_identifier_hash"]
            .as_str()
            .map(str::to_owned)
    })
    .collect()
}

/// The accepted placement for a refused share: the body sends the refused
/// amount as an untagged part with a refusal count, and the receiver keeps
/// that part at the session's starting binding, here S (not the frozen
/// authority A, not the new authority B). No deferral, hold or resend
/// applies. The expected body is the unprotected one with B's own share
/// moved to the untagged part; S and C keep theirs, and no part names A.
/// The gap after B's request keeps its `carried_forward` B share: a carried share is placement, never proof,
/// so it re-tags no accepted proof and is not refused.
fn assert_refused_share_takes_start_binding_fallback(
    item: &SnapshotItem,
    unprotected: &SnapshotItem,
) {
    assert!(
        item.request_identity_refusals > 0,
        "a re-tag of an accepted share is refused"
    );
    let mut expected = BTreeMap::<Placement, u64>::new();
    for (key, requests) in placements(unprotected) {
        let key = if key == own(B) { untagged() } else { key };
        *expected.entry(key).or_default() += requests;
    }
    let placed = placements(item);
    assert_eq!(
        placed, expected,
        "only the new authority's share moves, untagged"
    );
    assert!(
        placed.contains_key(&own(S)),
        "the starting binding keeps its share"
    );
    assert!(
        !placed.contains_key(&own(A)),
        "the frozen authority is not restored"
    );
    assert!(
        placed
            .get(&untagged())
            .is_some_and(|requests| *requests > 0),
        "the refused share is the untagged part"
    );
    // Carry.on (CI run 44113140067): the gap's carried B share stays tagged.
    let mut carried_b = own(B);
    carried_b.3 = Some(crate::snapshots::AccountSource::CarriedForward);
    assert_eq!(placed.get(&carried_b), Some(&1), "the gap carries B");
    let logins = wire_logins(item);
    assert!(
        !logins.contains(&A.0.to_string().repeat(64)),
        "no part carries A: {logins:?}"
    );
    // B appears only as that placement-only carried share, never as proof.
    for key in placed.keys() {
        assert!(
            key.1.as_deref() != Some(B.0.to_string().repeat(64).as_str()) || key.3.is_some(),
            "B is placed only by the carry: {key:?}"
        );
    }
}

/// Equal row and session totals; placement as pinned above, or unchanged.
fn assert_revisit(item: &SnapshotItem, unprotected: &SnapshotItem, growth: Growth) {
    assert!(parts_conserve(item));
    assert_eq!(row_totals(item), row_totals(unprotected), "row totals");
    assert_eq!(
        session_totals(item),
        session_totals(unprotected),
        "session totals"
    );
    match growth {
        Growth::Unchanged => {
            assert_eq!(item.request_identity_refusals, 0, "no refusal");
            assert_eq!(placements(item), placements(unprotected));
        }
        _ => assert_refused_share_takes_start_binding_fallback(item, unprotected),
    }
}

/// Revisit ROOT after its seeding: re-tag r1 A→B (unless unchanged) and grow.
fn revisit(f: &mut Seeded, growth: Growth) {
    let mut rows = f.rows.clone();
    if !matches!(growth, Growth::Unchanged) {
        rows[1] = told(ROOT, "r1", 11, B, "07:00:20");
    }
    let (request, time, who) = match growth {
        Growth::SameHour => ("r5", "07:00:50", B),
        _ => ("r4", "08:00:10", C),
    };
    append(&f.path, &line(ROOT, request, &at(time), 14));
    rows.push(told(ROOT, request, 14, who, time));
    publish(&f.c, ROOT, &rows);
}

/// [money] Revisit the earliest of `siblings + 1` ACKed sessions after a
/// restart. Full, Tail, restore and the seeded restart-between-pages history
/// agree, and a quiet restart reads no transcript byte.
fn revisit_case(name: &str, siblings: usize, growth: Growth) {
    with_e2(|| {
        let mut f = seed(name, siblings);
        revisit(&mut f, growth);
        let route = Some(&f.route);
        let unprotected = only(&leg(&f.c, &owner(&f.prior), f.prior.clone(), None), ROOT);
        let restored = only(&leg(&f.c, &owner(&f.prior), f.prior.clone(), route), ROOT);
        let expected = body(&unprotected, ROOT).unwrap();
        assert_revisit(body(&restored, ROOT).unwrap(), expected, growth);
        if siblings > PAGE {
            return;
        }
        // Both owners read the same committed heads without committing; only
        // the retained owner's page is settled below.
        let tail_page = leg(&f.c, &f.scanner, f.prior.clone(), route);
        let tail = only(&tail_page, ROOT);
        let cold_page = leg(
            &f.c,
            &E2ScanFixture::capturing_identity(),
            ScanIndex::default(),
            route,
        );
        let cold = only(&cold_page, ROOT);
        let cold_route = routed(&cold, cold.upload_policy);
        for page in [&tail, &restored] {
            let route = routed(page, page.upload_policy);
            assert_equivalent(&cold_route, &route);
            assert_no_smaller_reemit(ROOT, &cold_route, &route, &cold_route, false);
        }
        if let Some(control) = &f.control {
            let id = sibling(siblings - 1);
            let now = only(&cold_page, &id);
            assert_equivalent(control, &routed(&now, now.upload_policy));
            assert_eq!(
                serde_json::to_vec(body(&now, &id).unwrap()).unwrap(),
                f.control_bytes.as_deref().unwrap(),
                "the unchanged sibling's body is byte-identical to the one it ACKed"
            );
        }
        let settled = settle(&f.c, &f.prior, tail_page, &mut f.progress);
        let quiet_owner = owner(&settled);
        let ((quiet, bytes), samples) = crate::transcript_acquisition::capture_sample_reads(|| {
            observe_consumed(|| ready(&f.c, &quiet_owner, settled, PAGE, true))
        });
        assert!(
            quiet_owner.paths().is_empty(),
            "quiet restart selects no transcript"
        );
        let mut quiet_route = routed(&quiet, quiet.upload_policy);
        quiet_route.mode = Mode::Restart;
        quiet_route.modes = quiet.modes;
        quiet_route.io.consumed = bytes;
        quiet_route.io.cheap_checks = Some(0);
        quiet_route.io.other_reads = Some(0);
        quiet_route.io.anchor_reads = Some(
            samples
                .iter()
                .map(|read| u64::try_from(read.result.expect("sample read succeeds")).unwrap())
                .sum(),
        );
        assert_quiet_restart_zero_bytes(&quiet_route);
        assert!(quiet.scan.snapshots.is_empty(), "no replacement body");
    });
}

/// [money] More sessions than the former ledger held: the earliest session's
/// login re-tag A→B is refused after a restart, with equal totals.
#[test]
fn identity_cap_revisit_earliest_of_17_refuses_retag() {
    revisit_case("identity-cap-retag-17", 16, Growth::NextHour);
}
/// [money] The same row over 736 sessions, restored leg only.
#[test]
fn identity_cap_revisit_earliest_of_736_refuses_retag() {
    revisit_case("identity-cap-retag-736", 735, Growth::NextHour);
}

/// [money] The re-tagged frozen row also grows in its own hour under the new
/// login: the whole unfrozen share is untagged, totals equal.
#[test]
fn identity_cap_revisit_same_hour_growth_is_untagged() {
    revisit_case("identity-cap-same-hour", 16, Growth::SameHour);
}

/// [money] Positive control: two accounts, a switch, a side call and a gap
/// keep every tag with no refusal when no authority changes, and the tagged
/// sibling's body stays identical to the one it ACKed.
#[test]
fn identity_cap_unchanged_authority_control() {
    revisit_case("identity-cap-control", 16, Growth::Unchanged);
}

/// [money] Accepted placement of a refused share, beside one tagged sibling:
/// the starting binding S differs from the frozen authority A, the re-tag
/// A→B is refused, the refused share is the untagged part (kept at S by the
/// receiver), no part names A or B, totals are equal, and the sibling's body
/// is byte-identical to the one it ACKed.
#[test]
fn identity_cap_refused_share_start_binding_pin() {
    revisit_case("identity-cap-start-binding", 1, Growth::NextHour);
}

/// [money] An unreadable identity row loses protection for its own session
/// only: the row is set aside and counted, the session is untracked, its
/// re-tag is not refused (the body equals the unprotected one) with equal
/// totals, and the tagged sibling's body stays the one it ACKed.
#[test]
fn identity_row_invalid_loses_only_its_session_protection() {
    with_e2(|| {
        let mut f = seed("identity-row-invalid", 1);
        let name = (f.progress.accepted_identity_buckets)
            .row_name(ROOT)
            .unwrap();
        crate::snapshots::state_v2::damage_identity_row_for_test(f.route.session.path(), &name);
        revisit(&mut f, Growth::NextHour);
        let cold = || E2ScanFixture::capturing_identity();
        let unprotected = leg(&f.c, &cold(), ScanIndex::default(), None);
        crate::snapshots::claude_request_identity::take_identity_counts();
        crate::snapshots::state_v2::take_progress_set_aside_for_test();
        let page = leg(&f.c, &cold(), ScanIndex::default(), Some(&f.route));
        assert_eq!(
            crate::snapshots::state_v2::take_progress_set_aside_for_test(),
            Some(1),
            "the invalid row is set aside"
        );
        let counts =
            serde_json::to_value(crate::snapshots::claude_request_identity::take_identity_counts())
                .unwrap();
        let untracked =
            &counts["identity_cap"]["accepted_state_unknown_cause"]["untracked_session"];
        assert!(untracked.as_u64().unwrap() >= 1, "{counts}");
        let item = body(&page, ROOT).unwrap();
        let expected = body(&unprotected, ROOT).unwrap();
        assert_revisit(item, expected, Growth::Unchanged);
        let sibling = only(&page, &sibling(0));
        let control = f.control.as_ref().expect("the tagged sibling was ACKed");
        assert_equivalent(control, &routed(&sibling, sibling.upload_policy));
    });
}

const EXECUTOR: &str = "claude-haiku-4-5";
const ADVISOR: &str = "claude-opus-4-8";

/// ROOT's advisor-bearing response at 08:00:10: the top level and the
/// `message` iteration state the executor's own call (10 input, 10 output);
/// the `advisor_message` iteration adds 3 input on `ADVISOR`.
fn advised_line() -> String {
    let mut value: serde_json::Value =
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

/// `who`'s complete telemetry for the advisor-bearing request: the
/// executor's counters, with `cost` (None: costless).
fn advised_told(
    who: (char, char),
    cost: Option<u64>,
) -> crate::claude_local_otel::ClaudeLocalOtelEvidence {
    let mut row = told(ROOT, "adv", 10, who, "08:00:10");
    row.cost_usd_micros = cost;
    row.fingerprint.clear();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&row).unwrap())
    );
    row
}

fn carried(who: (char, char)) -> Placement {
    let mut placement = own(who);
    placement.3 = Some(crate::snapshots::AccountSource::CarriedForward);
    placement
}

/// (input, output, requests, cost) of one share.
type Share = (u64, u64, u64, Option<String>);

/// Every share of `item` by (hour, model, placement), split by identity part.
fn shares(item: &SnapshotItem) -> BTreeMap<(String, String, Placement), Share> {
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
                let hour = bucket.bucket_start[11..13].to_owned();
                let key = (hour, row.model.clone(), placement);
                assert!(
                    placed.insert(key, share).is_none(),
                    "one share per hour, model and placement"
                );
            }
        }
    }
    placed
}

/// ROOT's shares: r0 (07:00, A, 11 tokens, 110 micros), the advisor-bearing
/// request at 08:00 under `adv`, and with `r2` r2 (09:00, B, 12 tokens, 120
/// micros). Priced, the request's reported cost covers its advisor part:
/// one executor row of 13 input, 1 request, 7 micros. Costless, the executor
/// keeps 10 input and its request and the advisor model holds 3 input and no
/// request, with no cost.
fn advisor_shares(
    priced: bool,
    adv: Placement,
    r2: bool,
) -> BTreeMap<(String, String, Placement), Share> {
    let key = |hour: &str, model: &str, placement: Placement| {
        (hour.to_owned(), model.to_owned(), placement)
    };
    let mut expected = BTreeMap::from([(
        key("07", EXECUTOR, own(A)),
        (11, 11, 1, Some("0.00011".to_owned())),
    )]);
    if r2 {
        expected.insert(
            key("09", EXECUTOR, own(B)),
            (12, 12, 1, Some("0.00012".to_owned())),
        );
    }
    if priced {
        expected.insert(
            key("08", EXECUTOR, adv),
            (13, 10, 1, Some("0.000007".to_owned())),
        );
    } else {
        expected.insert(key("08", EXECUTOR, adv.clone()), (10, 10, 1, None));
        expected.insert(key("08", ADVISOR, adv), (3, 0, 0, None));
    }
    expected
}

/// ROOT's accepted-share ledger as `progress` holds it, point-loaded.
fn ledger(progress: &mut SnapshotUploadProgress) -> serde_json::Value {
    progress.load_identity([ROOT]).unwrap();
    serde_json::to_value(progress.accepted_identity_buckets.get(ROOT)).unwrap()
}

/// [money] An advisor-bearing request moves to account B across a whole
/// two-account scan. Page 0: r0 under A and the request at 08:00, either
/// with no telemetry yet (`tagged_first` false: it carries A, placement that
/// freezes nothing) or with A's own telemetry (true: A freezes its rows).
/// Both are ACKed under the route's ledger. Page 1: the request's telemetry
/// names B and r2 under B is appended. The warm Tail, a cold Full and a
/// restarted Tail emit the same account, organization, hour, model and
/// origin per share and pass the money oracle. Admissible move: the shares
/// sit in B with no stale share in A and no refusal; a `not_stored` reply
/// keeps the ledger across a reload; the exact ACK, then a reload, settles
/// B (a quiet pass re-offers nothing and a same-key B->A attempt is now
/// refused). Tagged move: the same-key A->B attempt reports
/// `accepted_share_changed` and sends the share untagged with equal money.
fn advisor_move_case(cost: Option<u64>, tagged_first: bool) {
    with_e2(|| {
        let priced = cost.is_some();
        let mut c = Corpus::new(&format!("identity-advisor-move-{tagged_first}-{priced}"));
        let path = c.root(
            ROOT,
            &(line(ROOT, "r0", &at("07:00:10"), 11) + &advised_line()),
        );
        let r0 = told(ROOT, "r0", 11, A, "07:00:10");
        let mut rows = vec![r0.clone()];
        if tagged_first {
            rows.push(advised_told(A, cost));
        }
        publish(&c, ROOT, &rows);
        let scanner = E2ScanFixture::capturing_identity();
        let route = Route::new();
        let mut progress = route.load();
        let mut first = c.raw(&scanner, ScanIndex::default(), PAGE, true, &[]);
        enrich(&c, &mut first, &mut progress);
        let page_zero = if tagged_first {
            advisor_shares(priced, own(A), false)
        } else {
            advisor_shares(false, carried(A), false)
        };
        assert_eq!(
            shares(body(&first, ROOT).expect("ROOT publishes")),
            page_zero,
            "page 0 placement and money"
        );
        let prior = settle(&c, &ScanIndex::default(), first, &mut progress);
        progress.save_fixture(&route.progress_path()).unwrap();

        append(&path, &line(ROOT, "r2", &at("09:00:10"), 12));
        let r2 = told(ROOT, "r2", 12, B, "09:00:10");
        publish(&c, ROOT, &[r0.clone(), advised_told(B, cost), r2.clone()]);
        let counted = |scanner: &E2ScanFixture, index: ScanIndex| {
            crate::snapshots::claude_request_identity::take_identity_counts();
            let page = leg(&c, scanner, index, Some(&route));
            let counts = serde_json::to_value(
                crate::snapshots::claude_request_identity::take_identity_counts(),
            )
            .unwrap();
            let changed = counts["identity_cap"]["accepted_share_changed"].as_u64();
            (page, changed.unwrap_or_default())
        };
        let (tail, tail_changed) = counted(&scanner, prior.clone());
        assert_mode(tail.modes, (0, 1, 0));
        let (cold, cold_changed) =
            counted(&E2ScanFixture::capturing_identity(), ScanIndex::default());
        assert_eq!(cold.modes.1 + cold.modes.2, 0, "cold arm reads Full");
        let (restored, restored_changed) = counted(&owner(&prior), prior.clone());
        assert_mode(restored.modes, (0, 1, 0));
        let moved = if tagged_first { untagged() } else { own(B) };
        let expected = advisor_shares(priced, moved, true);
        let cold_route = routed(&cold, cold.upload_policy);
        for (arm, page, changed) in [
            ("warm Tail", &tail, tail_changed),
            ("cold Full", &cold, cold_changed),
            ("restarted Tail", &restored, restored_changed),
        ] {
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
            assert_equivalent(&cold_route, &routed(page, page.upload_policy));
        }
        if tagged_first {
            return;
        }

        // The offer answered `not_stored`: the ledger stays as page 0 left it.
        let mut progress = route.load();
        let before = ledger(&mut progress);
        assert!(!before.is_null(), "page 0 froze r0's A share");
        let (_, stored) = settle_answering(&c, &prior, twin(&tail), &mut progress, Some(ROOT));
        assert!(stored.is_empty(), "not_stored stores no body");
        assert_eq!(ledger(&mut progress), before, "not_stored keeps the ledger");
        let mut progress = restarted(&route, progress);
        assert_eq!(ledger(&mut progress), before, "and across a reload");
        // The same offer exactly ACKed, then reloaded: B's shares settle.
        let settled = settle(&c, &prior, tail, &mut progress);
        let mut progress = restarted(&route, progress);
        assert_ne!(ledger(&mut progress), before, "the exact ACK records B");
        let quiet = ready(&c, &owner(&settled), settled, PAGE, true);
        assert!(
            quiet.scan.snapshots.is_empty(),
            "settled: nothing re-offered"
        );
        // B is now frozen: a same-key B->A attempt is refused, money equal.
        publish(&c, ROOT, &[r0, advised_told(A, cost), r2]);
        let (back, back_changed) =
            counted(&E2ScanFixture::capturing_identity(), ScanIndex::default());
        assert!(back_changed >= 1, "B->A: accepted_share_changed");
        assert_eq!(
            shares(body(&back, ROOT).expect("ROOT publishes")),
            advisor_shares(priced, untagged(), true),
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
        advisor_move_case(cost, false);
    }
}

/// [money] Row 1, refused: the same request first tagged A, then B, keeps
/// `accepted_share_changed` and sends the share untagged with equal money.
#[test]
fn advisor_tagged_same_key_move_reports_accepted_share_changed() {
    for cost in [Some(7), None] {
        advisor_move_case(cost, true);
    }
}
