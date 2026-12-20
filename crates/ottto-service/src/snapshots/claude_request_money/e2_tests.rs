use super::*;
use crate::claude_local_otel::{ClaudeApiEvidenceRead, ClaudeTraceOwnershipLoadReport};
use crate::snapshots::tests::{complete_api_row, complete_trace_row};
use crate::snapshots::{
    apply_claude_code_line, ClaudeRemovedUsage, ScanIndexEntry, SnapshotAccumulator, SnapshotSource,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

pub(super) const ROOT: &str = "a0000000-0000-4000-8000-00000000000a";
/// Birth of the first file; `complete_api_row` reports this hour.
const T0: &str = "2026-08-02T07:00:00Z";
const HOUR: &str = "2026-08-02T07:00:00Z";

fn t0() -> i128 {
    rfc3339_unix_nanos(T0).unwrap()
}
fn at(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(t0() + i128::from(seconds) * 1_000_000_000)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}
/// A clock `seconds` after `COPY_PROOF_FROM`: a same-session copy whose own
/// turns start there takes the page proof.
fn after_proof_cutoff(seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(
        i128::from(COPY_PROOF_FROM) * 1_000_000 + i128::from(seconds) * 1_000_000_000,
    )
    .unwrap()
    .format(&time::format_description::well_known::Rfc3339)
    .unwrap()
}
pub(super) fn line(id: &str, clock: &str, input: u64) -> Value {
    json!({"type":"assistant","version":"2.1.309","sessionId":ROOT,"timestamp":clock,
        "requestId":id,"message":{"id":format!("msg-{id}"),"model":"claude-haiku-4-5",
        "usage":{"input_tokens":input,"output_tokens":1}}})
}
fn versioned(mut value: Value, version: &str) -> Value {
    value["version"] = json!(version);
    value
}
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ottto-e2-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}
/// A root transcript path in its own scratch directory, written to disk.
fn root_file(name: &str) -> PathBuf {
    let path = scratch(name).join(format!("{ROOT}.jsonl"));
    fs::write(&path, b"fixture\n").unwrap();
    path
}
fn entry() -> ScanIndexEntry {
    serde_json::from_value(
        json!({"size_bytes":1,"modified_unix_seconds":1,"source_file_fingerprint":"fixture"}),
    )
    .unwrap()
}
pub(super) fn parse(
    path: &Path,
    birth: Option<i128>,
    index: &ScanIndex,
    lines: &[Value],
) -> SnapshotItem {
    let mut items = read_items(path, birth, index, lines);
    // The page's copy decision, as the scan runs it; `publish` decides again
    // over the whole page, where a parsed witness proves its own requests.
    decide_page_copies(&mut items, index);
    items.remove(0)
}
/// Parse without the copy decision: a held copy reaches the page undecided,
/// as on a page that reads it beside its earlier twin.
fn parse_undecided(
    path: &Path,
    birth: Option<i128>,
    index: &ScanIndex,
    lines: &[Value],
) -> SnapshotItem {
    read_items(path, birth, index, lines).remove(0)
}
fn read_items(
    path: &Path,
    birth: Option<i128>,
    index: &ScanIndex,
    lines: &[Value],
) -> Vec<SnapshotItem> {
    let mut a = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
    let opened = fs::File::open(path).and_then(|file| file.metadata()).ok();
    a.claude_file_birth = ClaudeFileBirth::observe(path, opened.as_ref());
    if let Some(birth) = birth {
        a.claude_file_birth.set_birth_for_test(birth);
    } else {
        a.claude_file_birth.forget_birth_for_test();
    }
    for value in lines {
        apply_claude_code_line(value, &mut a);
    }
    a.finalize_claude_responses_e2(Some(ReadContext {
        index,
        path,
        twins: &Default::default(),
    }));
    a.into_items(path, "2026-08-02T09:00:00Z", "fixture".into(), None)
}
/// Parse, then record the read like the scan does (birth + indexed path).
fn parse_and_remember(
    path: &Path,
    birth: i128,
    index: &mut ScanIndex,
    lines: &[Value],
) -> SnapshotItem {
    let item = parse(path, Some(birth), index, lines);
    remember_birth(index, path, item.claude_money.as_deref().unwrap());
    index.files.insert(local_index_key(path), entry());
    item
}
/// Another session whose earlier main file in a copy's folder holds the
/// copied requests (`hold_in_folder`).
const HOLDER: &str = "c0000000-0000-4000-8000-00000000000c";
/// The request-id proof of a copied MAIN prefix: an earlier main file of
/// another session in `copy`'s own folder, accepted, whose current census
/// holds `ids`.
fn hold_in_folder(index: &mut ScanIndex, copy: &Path, ids: &[&str]) {
    use crate::snapshots::claude_request_census::{
        ClaudeRequestCensusRecord, ClaudeRequestCensusShape,
    };
    let holder = copy.parent().unwrap().join(format!("{HOLDER}.jsonl"));
    fs::write(&holder, b"fixture\n").unwrap();
    let key = local_index_key(&holder);
    let fingerprint = "a".repeat(64);
    index.files.insert(
        key.clone(),
        serde_json::from_value(json!({"size_bytes":8,"modified_unix_seconds":1,
            "source_file_fingerprint":fingerprint}))
        .unwrap(),
    );
    // Born an hour before T0: earlier than every copy here.
    index
        .claude_money_birth_store
        .record_observation(HOLDER, &key, t0() - 3_600_000_000_000);
    let mut hashes = ids
        .iter()
        .map(|id| claude_request_hash(id))
        .collect::<Vec<_>>();
    hashes.sort_unstable();
    hashes.dedup();
    index.claude_request_census_mut_for_test().insert_for_test(
        &key,
        ClaudeRequestCensusRecord::synthetic_for_test(
            &fingerprint,
            1,
            ClaudeRequestCensusShape::Exact,
            hashes.clone(),
        ),
    );
    crate::snapshots::e2_pipeline_scan_fixture::origin_accepted_for_test(index, &key);
    crate::snapshots::e2_pipeline_scan_fixture::accepted_origin_hashes_for_test(
        index, &key, HOLDER, &hashes,
    );
}
fn restart(index: &ScanIndex) -> ScanIndex {
    serde_json::from_slice(&serde_json::to_vec(index).unwrap()).unwrap()
}
fn fold(item: &SnapshotItem) -> &FileFold {
    item.claude_money.as_deref().unwrap()
}
fn requests(item: &SnapshotItem, origin: Option<ClaudeRequestUsageOrigin>) -> u64 {
    fold(item)
        .entity
        .grains
        .iter()
        .filter(|((_, o, _), _)| *o == origin)
        .map(|(_, grain)| grain.requests)
        .sum()
}
const MATCHED: Option<ClaudeRequestUsageOrigin> = Some(ClaudeRequestUsageOrigin::TelemetryMatched);
const UNPRICED: Option<ClaudeRequestUsageOrigin> =
    Some(ClaudeRequestUsageOrigin::TelemetryUnpriced);
const REPORTED: Option<ClaudeRequestUsageOrigin> =
    Some(ClaudeRequestUsageOrigin::TelemetryReported);

fn row(id: &str, sequence: u64, input: u64) -> ClaudeLocalOtelEvidence {
    complete_api_row(ROOT, id, sequence, input, 1, 0)
}
fn refingerprint(mut row: ClaudeLocalOtelEvidence) -> ClaudeLocalOtelEvidence {
    row.fingerprint.clear();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&row).unwrap())
    );
    row
}
/// The live sidecar reader over exactly these rows for ROOT.
fn sidecar(rows: &[ClaudeLocalOtelEvidence]) -> ClaudeApiEvidenceRead {
    let support = scratch("support");
    let dir = support.join(crate::claude_local_otel::STORE_DIR);
    fs::create_dir_all(&dir).unwrap();
    let body = rows
        .iter()
        .map(|row| serde_json::to_string(row).unwrap() + "\n")
        .collect::<String>();
    fs::write(
        dir.join(format!("{:x}.jsonl", Sha256::digest(ROOT.as_bytes()))),
        body,
    )
    .unwrap();
    let read = ClaudeApiEvidenceRead::load(&support, [ROOT.to_owned()]).unwrap();
    fs::remove_dir_all(support).unwrap();
    read
}
fn api_report(read: &ClaudeApiEvidenceRead) -> ClaudeLocalOtelLoadReport {
    ClaudeLocalOtelLoadReport {
        evidence: read.evidence.clone(),
        health: Default::default(),
    }
}
/// The always-on page path: attach, side calls, finish.
fn publish(
    mut items: Vec<SnapshotItem>,
    read: Option<&ClaudeApiEvidenceRead>,
    telemetry: TelemetryRead,
    index: &ScanIndex,
) -> Vec<SnapshotItem> {
    decide_page_copies(&mut items, index);
    if let Some(read) = read {
        attach_page(&mut items, read);
        side_calls_page(
            &mut items,
            &api_report(read),
            &ClaudeTraceOwnershipLoadReport::default(),
            index,
            &mut Default::default(),
        );
    }
    finish_page(
        &mut items,
        index,
        telemetry,
        &mut Default::default(),
        &Default::default(),
    );
    items
}
fn rows_of(item: &SnapshotItem) -> impl Iterator<Item = &crate::snapshots::SnapshotModelUsage> {
    item.model_usage.iter().chain(
        item.usage_buckets
            .iter()
            .flat_map(|bucket| &bucket.model_usage),
    )
}
fn cleanup(paths: &[&Path]) {
    for path in paths {
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}

#[test]
fn e2_thinking_300_matches_an_otel_zero_and_rejects_a_different_count() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("thinking");
        let index = ScanIndex::default();
        let mut thinking = line("r", &at(1), 10);
        thinking["message"]["usage"]["output_tokens"] = json!(301);
        thinking["message"]["usage"]["output_tokens_details"] = json!({"thinking_tokens":300});
        let item = parse(&p, Some(t0()), &index, std::slice::from_ref(&thinking));
        let mut otel = complete_api_row(ROOT, "r", 1, 10, 301, 0);
        assert_eq!(otel.reasoning_output_tokens, 0);
        let got = publish(
            vec![item],
            Some(&sidecar(std::slice::from_ref(&otel))),
            TelemetryRead::Loaded,
            &index,
        );
        assert_eq!(got[0].reasoning_output_tokens, 300, "transcript tokens win");
        assert_eq!(got[0].telemetry_owned_complete, Some(true));
        assert_eq!(
            got[0].cost.as_ref().unwrap().total_cost_usd.as_deref(),
            Some("0.0001")
        );
        otel.reasoning_output_tokens = 299;
        let mut items = vec![parse(&p, Some(t0()), &index, &[thinking])];
        attach_page(&mut items, &sidecar(&[refingerprint(otel)]));
        assert_eq!(requests(&items[0], MATCHED), 0);
        assert_eq!(requests(&items[0], None), 1);
        assert_eq!(fold(&items[0]).disclosed, 1, "incompatible row disclosed");
        cleanup(&[&p]);
    };
}

#[test]
fn e2_model_less_record_attaches_through_its_native_fallback_key() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("model-none");
        let index = ScanIndex::default();
        let mut bare = line("b", &at(2), 20);
        bare["message"].as_object_mut().unwrap().remove("model");
        let mut items = vec![parse(
            &p,
            Some(t0()),
            &index,
            &[line("a", &at(1), 10), bare],
        )];
        assert_eq!(fold(&items[0]).model_fallbacks.len(), 1);
        attach_page(&mut items, &sidecar(&[row("b", 2, 20)]));
        let f = fold(&items[0]);
        assert_eq!(
            (requests(&items[0], MATCHED), requests(&items[0], None)),
            (1, 1)
        );
        assert_eq!(f.disclosed, 0);
        assert_eq!(f.entity.totals().0.input, 30);
        cleanup(&[&p]);
    };
}

#[test]
fn e2_untimed_record_attaches_from_the_bucket_fallback() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("untimed");
        let index = ScanIndex::default();
        let mut untimed = line("b", &at(2), 20);
        untimed.as_object_mut().unwrap().remove("timestamp");
        let mut items = vec![parse(
            &p,
            Some(t0()),
            &index,
            &[line("a", &at(1), 10), untimed],
        )];
        assert_eq!(
            fold(&items[0]).disclosed,
            1,
            "untimed root record disclosed"
        );
        assert_eq!(fold(&items[0]).entity.totals().1, 2);
        attach_page(&mut items, &sidecar(&[row("b", 2, 20)]));
        assert_eq!(
            (requests(&items[0], MATCHED), requests(&items[0], None)),
            (1, 1)
        );
        assert_eq!(fold(&items[0]).disclosed, 1, "the attach discloses nothing");
        cleanup(&[&p]);
    };
}

#[test]
fn e2_hour_boundary_keeps_the_transcript_hour() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("hour");
        let index = ScanIndex::default();
        let mut items = vec![parse(
            &p,
            Some(t0()),
            &index,
            &[line("r", "2026-08-02T07:59:59.900Z", 10)],
        )];
        let mut late = row("r", 1, 10);
        late.observed_at = "2026-08-02T08:00:01Z".into();
        attach_page(&mut items, &sidecar(&[refingerprint(late)]));
        let buckets = fold(&items[0])
            .entity
            .grains
            .keys()
            .map(|(key, origin, _)| (key.0.as_str(), *origin))
            .collect::<Vec<_>>();
        assert_eq!(buckets, vec![(HOUR, MATCHED)]);
        cleanup(&[&p]);
    };
}

#[test]
fn e2_otel_only_fast_speed_and_effort_join_the_reported_key() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("speed");
        let index = ScanIndex::default();
        let items = vec![parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)])];
        let estimated = fold(&items[0])
            .entity
            .grains
            .keys()
            .next()
            .unwrap()
            .0
            .clone();
        assert!(!estimated.2.contains_key("speed_mode"));
        let mut items = items;
        attach_page(&mut items, &sidecar(&[row("r", 1, 10)]));
        let ((key, origin, _), _) = fold(&items[0]).entity.grains.iter().next().unwrap();
        assert_eq!(*origin, MATCHED);
        assert!(key.2.contains_key("speed_mode"), "OTEL speed joins the key");
        assert_eq!(
            key.2.get("reasoning_effort").map(String::as_str),
            Some("high")
        );
        let got = publish(items, None, TelemetryRead::Loaded, &index);
        assert!(rows_of(&got[0]).all(|row| row.reasoning_effort.as_deref() == Some("high")));
        cleanup(&[&p]);
    };
}

#[test]
fn e2_failed_or_missing_telemetry_read_is_never_complete() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let p = root_file("failed");
        let index = ScanIndex::default();
        let lines = [line("r", &at(1), 10)];
        let read = sidecar(&[row("r", 1, 10)]);
        let ok = publish(
            vec![parse(&p, Some(t0()), &index, &lines)],
            Some(&read),
            TelemetryRead::Loaded,
            &index,
        );
        assert_eq!(ok[0].telemetry_owned_complete, Some(true));
        let failed = publish(
            vec![parse(&p, Some(t0()), &index, &lines)],
            Some(&read),
            TelemetryRead::Failed,
            &index,
        );
        assert_eq!(failed[0].telemetry_owned_complete, Some(false));
        let unread = publish(
            vec![parse(&p, Some(t0()), &index, &lines)],
            None,
            TelemetryRead::Loaded,
            &index,
        );
        assert_eq!(unread[0].telemetry_owned_complete, Some(false));
        assert!(unread[0].cost.is_none());
        cleanup(&[&p]);
    }
}

#[test]
fn e2_oversized_sidecar_is_incomplete_and_attaches_nothing() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let p = root_file("oversized");
        let index = ScanIndex::default();
        let support = scratch("oversized-support");
        let dir = support.join(crate::claude_local_otel::STORE_DIR);
        fs::create_dir_all(&dir).unwrap();
        fs::File::create(dir.join(format!("{:x}.jsonl", Sha256::digest(ROOT.as_bytes()))))
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        let read = ClaudeApiEvidenceRead::load(&support, [ROOT.to_owned()]).unwrap();
        let mut items = vec![parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)])];
        attach_page(&mut items, &read);
        assert!(fold(&items[0]).telemetry.read);
        assert!(!fold(&items[0]).telemetry.complete);
        let got = publish(items, None, TelemetryRead::Loaded, &index);
        assert_eq!(got[0].telemetry_owned_complete, Some(false));
        assert!(got[0].cost.is_none());
        assert_eq!(got[0].request_count, 1);
        fs::remove_dir_all(support).unwrap();
        cleanup(&[&p]);
    }
}

/// [money] A copied request both path twins carry attaches its telemetry row
/// once, and the page counts it once.
#[test]
fn e2_path_twins_attach_the_row_once() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let first = root_file("twin-a");
        let copy = root_file("twin-b");
        let mut index = ScanIndex::default();
        let own = parse_and_remember(&first, t0(), &mut index, &[line("r", &at(1), 10)]);
        index.files.insert(local_index_key(&copy), entry());
        stage_twins(
            &mut index,
            &[(&first, t0()), (&copy, t0() + 60_000_000_000)],
        );
        // Own turns after the page proof's cutoff: the page that reads both
        // twins removes the copied request the earlier one holds.
        let twin = parse_undecided(
            &copy,
            Some(t0() + 60_000_000_000),
            &index,
            &[line("r", &at(1), 10), line("o", &after_proof_cutoff(1), 20)],
        );
        assert_eq!(fold(&twin).entity.removed_requests, 1, "the copy is held");
        for order in [vec![own.clone(), twin.clone()], vec![twin, own]] {
            let read = sidecar(&[row("r", 1, 10)]);
            let mut items = order;
            attach_page(&mut items, &read);
            attach_page(&mut items, &read); // a second call moves nothing
            assert_eq!(items.iter().map(|i| requests(i, MATCHED)).sum::<u64>(), 1);
            let got = publish(items, None, TelemetryRead::Loaded, &index);
            assert_eq!(got.len(), 1);
            assert_eq!((got[0].request_count, got[0].input_tokens), (2, 30));
            assert_eq!(got[0].removed_request_count, Some(1));
            assert_eq!(
                got[0].cost.as_ref().unwrap().total_cost_usd.as_deref(),
                Some("0.0001")
            );
        }
        cleanup(&[&first, &copy]);
    }
}

#[test]
fn e2_unpriced_row_is_telemetry_unpriced() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let p = root_file("unpriced");
        let index = ScanIndex::default();
        let mut unpriced = row("r", 1, 10);
        unpriced.cost_usd_micros = None;
        let got = publish(
            vec![parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)])],
            Some(&sidecar(&[refingerprint(unpriced)])),
            TelemetryRead::Loaded,
            &index,
        );
        assert!(got[0].cost.is_none());
        assert_eq!(got[0].telemetry_owned_complete, Some(true));
        assert!(rows_of(&got[0]).all(|row| {
            row.cost_usd.is_none()
                && row
                    .selector_context
                    .get("request_usage_origin")
                    .map(String::as_str)
                    == Some("telemetry_unpriced")
        }));
        cleanup(&[&p]);
    }
}

#[test]
fn e2_priced_and_unpriced_rows_in_one_hour_stay_separate() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("mixed");
        let index = ScanIndex::default();
        let mut unpriced = row("u", 2, 20);
        unpriced.cost_usd_micros = None;
        let mut items = vec![parse(
            &p,
            Some(t0()),
            &index,
            &[line("p", &at(1), 10), line("u", &at(2), 20)],
        )];
        attach_page(
            &mut items,
            &sidecar(&[row("p", 1, 10), refingerprint(unpriced)]),
        );
        assert_eq!(
            (requests(&items[0], MATCHED), requests(&items[0], UNPRICED)),
            (1, 1)
        );
        let got = publish(items, None, TelemetryRead::Loaded, &index);
        assert_eq!(got[0].request_count, 2);
        assert_eq!(
            got[0].cost.as_ref().unwrap().total_cost_usd.as_deref(),
            Some("0.0001")
        );
        let origins = got[0].usage_buckets[0]
            .model_usage
            .iter()
            .map(|row| row.selector_context["request_usage_origin"].as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            origins,
            BTreeSet::from(["telemetry_matched", "telemetry_unpriced"])
        );
        cleanup(&[&p]);
    };
}

/// [money] A proven move keeps its cutoff across a restart, and a later copy
/// of the moved file, read beside it, counts each copied request once.
#[test]
fn e2_move_then_copy_across_restart_counts_each_request_once() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let a = root_file("move-a");
        let b = root_file("move-b");
        let c = root_file("move-c");
        let history = [line("h1", &at(1), 1), line("h2", &at(2), 2)];
        let mut index = ScanIndex::default();
        parse_and_remember(&a, t0(), &mut index, &history);
        let mut index = restart(&index);
        // Move: A is gone, B is a new inode born later with A's history.
        fs::remove_file(&a).unwrap();
        index.files.remove(&local_index_key(&a));
        let moved = [
            history[0].clone(),
            history[1].clone(),
            line("h3", &at(70), 4),
        ];
        let b_moved = parse_and_remember(&b, t0() + 60_000_000_000, &mut index, &moved);
        assert_eq!(
            fold(&b_moved).entity.totals().1,
            3,
            "a move inherits the cutoff"
        );
        assert_eq!(fold(&b_moved).birth(), Some(t0()));
        let mut index = restart(&index);
        // Copy of the live B: its history is held, its own line counts. Its
        // own turn starts after the page proof's cutoff, so the page that
        // reads it beside B removes the history B holds.
        let copied = [
            moved[0].clone(),
            moved[1].clone(),
            moved[2].clone(),
            line("h4", &after_proof_cutoff(10), 8),
        ];
        for _pass in 0..2 {
            stage_twins(
                &mut index,
                &[(&b, t0() + 60_000_000_000), (&c, t0() + 120_000_000_000)],
            );
            let b_item = parse(&b, Some(t0() + 60_000_000_000), &index, &moved);
            let c_item = parse_undecided(&c, Some(t0() + 120_000_000_000), &index, &copied);
            remember_birth(&mut index, &c, fold(&c_item));
            index.files.insert(local_index_key(&c), entry());
            assert_eq!(
                fold(&c_item).entity.removed_requests,
                3,
                "held for the page"
            );
            let got = publish(vec![b_item, c_item], None, TelemetryRead::Loaded, &index);
            assert_eq!(got.len(), 1);
            assert_eq!((got[0].request_count, got[0].input_tokens), (4, 15));
            assert_eq!(got[0].removed_request_count, Some(3));
            index = restart(&index);
        }
        cleanup(&[&a, &b, &c]);
    }
}

/// [money] Restored all-pre-birth same-session twins have no request-id
/// proof: both count, disclosed, in every birth order, and either path alone
/// counts the same.
#[test]
fn e2_restored_prebirth_twins_both_count_disclosed() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let history = [line("h1", &at(-100), 1), line("h2", &at(-90), 2)];
        for (x_birth, y_birth) in [(0, 5), (5, 0), (0, 0)] {
            let x = root_file("restored-x");
            let y = root_file("restored-y");
            let (x_birth, y_birth) = (
                t0() + x_birth * 1_000_000_000,
                t0() + y_birth * 1_000_000_000,
            );
            let mut index = ScanIndex::default();
            parse_and_remember(&x, x_birth, &mut index, &history);
            parse_and_remember(&y, y_birth, &mut index, &history);
            let mut index = restart(&index);
            stage_twins(&mut index, &[(&x, x_birth), (&y, y_birth)]);
            let xs = parse(&x, Some(x_birth), &index, &history);
            let ys = parse(&y, Some(y_birth), &index, &history);
            for item in [&xs, &ys] {
                let case = format!("births {x_birth} {y_birth}");
                assert_eq!(fold(item).entity.removed_requests, 0, "{case}");
                assert_eq!(fold(item).entity.totals().1, 2, "{case}");
                assert!(fold(item).disclosed > 0, "{case}");
            }
            let got = publish(vec![xs, ys], None, TelemetryRead::Loaded, &index);
            assert_eq!(
                (
                    got[0].request_count,
                    got[0].input_tokens,
                    got[0].removed_request_count
                ),
                (4, 6, Some(0))
            );
            // One path deleted: the other counts the same alone.
            fs::remove_file(&x).unwrap();
            stage_twins(&mut index, &[(&x, x_birth), (&y, y_birth)]);
            let alone = parse(&y, Some(y_birth), &index, &history);
            assert_eq!(fold(&alone).entity.removed_requests, 0);
            assert_eq!(fold(&alone).entity.totals().1, 2);
            cleanup(&[&x, &y]);
        }
    }
}

/// [money] A copied request another session's earlier file in the folder
/// holds is removed with its exact usage.
#[test]
fn e2_exact_removal_totals() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let p = root_file("removal");
        let mut index = ScanIndex::default();
        hold_in_folder(&mut index, &p, &["c"]);
        let mut copy = line("c", &at(-100), 10);
        copy["message"]["usage"]["output_tokens"] = json!(4);
        copy["message"]["usage"]["cache_read_input_tokens"] = json!(7);
        let got = publish(
            vec![parse(
                &p,
                Some(t0()),
                &index,
                &[copy, line("o1", &at(1), 20), line("o2", &at(2), 30)],
            )],
            None,
            TelemetryRead::Loaded,
            &index,
        );
        assert_eq!((got[0].request_count, got[0].input_tokens), (2, 50));
        assert_eq!((got[0].output_tokens, got[0].cache_read_tokens), (2, 0));
        assert_eq!(got[0].removed_request_count, Some(1));
        assert_eq!(
            got[0].removed_usage,
            Some(ClaudeRemovedUsage {
                input_tokens: 10,
                output_tokens: 4,
                cache_read_tokens: 7,
                ..Default::default()
            })
        );
        cleanup(&[&p]);
    }
}

#[test]
fn e2_side_call_goes_to_the_trace_named_subagent_else_the_root() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("side");
        let agent = p
            .parent()
            .unwrap()
            .join(ROOT)
            .join("subagents/agent-abc.jsonl");
        fs::create_dir_all(agent.parent().unwrap()).unwrap();
        fs::write(&agent, b"fixture\n").unwrap();
        let index = ScanIndex::default();
        let mut sub = line("s", &at(3), 30);
        sub["agentId"] = json!("abc");
        sub["isSidechain"] = json!(true);
        let mut items = vec![
            parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)]),
            parse(&agent, Some(t0()), &index, &[sub]),
        ];
        let subagent = items[1].source_session_id.clone();
        assert_eq!(subagent, format!("{ROOT}_agent-abc"));
        let read = sidecar(&[
            row("r", 1, 10),
            row("s", 3, 30),
            row("named", 4, 40),
            row("orphan", 5, 50),
        ]);
        attach_page(&mut items, &read);
        assert!(items
            .iter()
            .all(|item| !fold(item).telemetry.side_calls_done));
        let trace = ClaudeTraceOwnershipLoadReport {
            evidence: BTreeMap::from([(
                ROOT.to_owned(),
                vec![complete_trace_row(ROOT, "named", "abc")],
            )]),
            ..Default::default()
        };
        side_calls_page(
            &mut items,
            &api_report(&read),
            &trace,
            &index,
            &mut Default::default(),
        );
        let (root, sub) = (fold(&items[0]), fold(&items[1]));
        assert_eq!((requests(&items[1], REPORTED), sub.root_fallbacks), (1, 0));
        assert_eq!((requests(&items[0], REPORTED), root.root_fallbacks), (1, 1));
        assert_eq!(root.side.input, 50);
        assert_eq!(sub.side.input, 40);
        let got = publish(items, None, TelemetryRead::Loaded, &index);
        let by_session = got
            .iter()
            .map(|item| {
                (
                    item.source_session_id.as_str(),
                    (item.request_count, item.input_tokens),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(by_session[ROOT], (2, 60));
        assert_eq!(by_session[subagent.as_str()], (2, 70));
        assert!(got
            .iter()
            .all(|item| item.telemetry_owned_complete == Some(true)));
        let _ = fs::remove_dir_all(p.parent().unwrap());
    };
}

/// [money] An API row whose request an off-page transcript of the family
/// already counts (census holder, no trace owner) is not re-added to the
/// root as a side-call fallback, and finish keeps the same request total.
/// Without the holder the same row falls back to the root.
#[test]
fn e2_side_call_held_by_an_untraced_off_page_transcript_is_not_re_added_to_the_root() {
    use crate::snapshots::claude_request_census::{
        record_claude_request_census, ClaudeRequestCensusParse,
    };
    for holder in [false, true] {
        let p = root_file("side-off-page-holder");
        let off_page = p
            .parent()
            .unwrap()
            .join(ROOT)
            .join("subagents/agent-off-page.jsonl");
        fs::create_dir_all(off_page.parent().unwrap()).unwrap();
        let mut index = ScanIndex::default();
        if holder {
            let held = parse(&off_page, Some(t0()), &index, &[line("held", &at(2), 20)]);
            record_claude_request_census(
                &mut index,
                ClaudeRequestCensusParse {
                    path: &off_page,
                    index_key: &local_index_key(&off_page),
                    source_file_fingerprint: &"a".repeat(64),
                    census_window_end: "2026-08-02T09:00:00Z",
                    complete: true,
                    lossy: false,
                    source_verified: true,
                    continued_source: false,
                    itemless_request_hashes: Vec::new(),
                    opened_birth: None,
                    modified_unix_seconds: 1,
                },
                &[held],
            );
        }
        let mut items = vec![parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)])];
        let read = sidecar(&[row("r", 1, 10), row("held", 2, 20), row("orphan", 5, 50)]);
        attach_page(&mut items, &read);
        side_calls_page(
            &mut items,
            &api_report(&read),
            &ClaudeTraceOwnershipLoadReport::default(),
            &index,
            &mut Default::default(),
        );
        // Without the holder the held row is an untraced root fallback too.
        let side = if holder { 1 } else { 2 };
        let root = fold(&items[0]);
        assert_eq!(root.root_fallbacks, side, "holder={holder}");
        assert_eq!(requests(&items[0], REPORTED), side, "holder={holder}");
        let total = root.entity.totals().1;
        assert_eq!(total, 1 + side, "holder={holder}");
        let got = publish(items, None, TelemetryRead::Loaded, &index);
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].request_count, got[0].input_tokens),
            (total, if holder { 60 } else { 80 }),
            "holder={holder}"
        );
        let _ = fs::remove_dir_all(p.parent().unwrap());
    }
}

#[test]
fn e2_side_call_waits_while_the_walk_has_not_listed_the_named_members_directory() {
    // A trace-named member the walk has not discovered may still have a
    // transcript that counts the row: the root holds rather than count it
    // twice. Once the family directory is listed, a member still without a
    // transcript falls back to the root.
    {
        let p = root_file("side-wait");
        let family = p.parent().unwrap().join(ROOT);
        let read = sidecar(&[row("r", 1, 10), row("named", 4, 40)]);
        let trace = ClaudeTraceOwnershipLoadReport {
            evidence: BTreeMap::from([(
                ROOT.to_owned(),
                vec![complete_trace_row(ROOT, "named", "abc")],
            )]),
            ..Default::default()
        };
        // [regress] A re-listing pass's directory (not a census member) holds
        // nothing: the walk already observed its members.
        for (queued, census, held) in [
            (vec![family.clone()], true, true),
            (vec![family.join("subagents")], true, true),
            (vec![family.clone()], false, false),
            (vec![p.parent().unwrap().join("other-session")], true, false),
            (vec![], true, false),
        ] {
            let mut index = queued_traversal(&queued, &[]);
            for directory in &mut index.traversal.as_mut().unwrap().pending_directories {
                directory.census_member = census;
            }
            let mut items = vec![parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)])];
            attach_page(&mut items, &read);
            let unresolved = side_calls_page(
                &mut items,
                &api_report(&read),
                &trace,
                &index,
                &mut Default::default(),
            );
            let root = fold(&items[0]);
            assert_eq!(unresolved.contains(ROOT), held, "{queued:?}");
            assert_eq!(root.entity.held, held, "{queued:?}");
            assert_eq!(root.telemetry.side_calls_done, !held, "{queued:?}");
            assert_eq!(root.root_fallbacks, if held { 0 } else { 1 }, "{queued:?}");
        }
        let _ = fs::remove_dir_all(p.parent().unwrap());
    };
}

fn queued_traversal(queued: &[PathBuf], candidates: &[PathBuf]) -> ScanIndex {
    let paths = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|path| json!({"scan_root": "/", "path": path}))
            .collect::<Vec<_>>()
    };
    ScanIndex {
        traversal: Some(
            serde_json::from_value(json!({
                "context_fingerprint": "queued",
                "census_window_end": "2026-01-01T00:00:00Z",
                "scan_roots": [],
                "pending_directories": paths(queued),
                "pending_candidates": paths(candidates),
                "observed_index_keys": [],
                "reconciliation_upper_bound": null,
                "reconciliation_after": null,
                "reconciliation_started": false,
                "counts": {},
            }))
            .unwrap(),
        ),
        ..ScanIndex::default()
    }
}

#[test]
fn e2_gate_on_defers_a_root_whose_family_directory_is_queued() {
    let project = PathBuf::from("/projects/p");
    let waiting = project.join(format!("{ROOT}.jsonl"));
    let listed = project.join("3338a80a-f36e-4cbc-a5bb-50fc66430ba5.jsonl");
    let member = project.join(ROOT).join("subagents/agent-abc.jsonl");
    let behind = project.join("behind.jsonl");
    let mut index = queued_traversal(
        &[project.join(ROOT).join("subagents")],
        std::slice::from_ref(&behind),
    );
    let mut traversal = index.traversal.take().unwrap();
    let mut selected = [&waiting, &listed, &member]
        .into_iter()
        .map(|path| serde_json::from_value(json!({"scan_root": "/", "path": path})).unwrap())
        .collect::<Vec<ScanTraversalPath>>();
    let deferred = defer_roots_of_queued_families(&mut selected, &mut traversal);
    assert_eq!(
        deferred,
        BTreeSet::from([location_key(&local_index_key(&waiting))])
    );
    fn paths<'a>(candidates: impl IntoIterator<Item = &'a ScanTraversalPath>) -> Vec<PathBuf> {
        candidates
            .into_iter()
            .map(|candidate| candidate.path.clone())
            .collect()
    }
    // The member and the root with no queued family stay; the deferred root
    // is read next, ahead of the queue.
    assert_eq!(paths(&selected), vec![listed.clone(), member]);
    assert_eq!(
        paths(&traversal.pending_candidates),
        vec![waiting.clone(), behind]
    );
    // Once the walk lists the directory nothing is deferred.
    traversal.pending_directories.clear();
    let mut again = vec![traversal.pending_candidates.pop_front().unwrap()];
    assert!(defer_roots_of_queued_families(&mut again, &mut traversal).is_empty());
    assert_eq!(paths(&again), vec![waiting]);
}

/// [regress] A root waits only for a family directory the census walk still
/// queues. A re-listing pass (not a census member) starts after the walk
/// listed every directory, so its root is read, not put back at the front.
#[test]
fn e2_root_waits_only_for_a_census_walk_family_directory() {
    let project = PathBuf::from("/projects/p");
    let root = project.join(format!("{ROOT}.jsonl"));
    for census in [true, false] {
        let mut traversal = queued_traversal(&[project.join(ROOT).join("subagents")], &[])
            .traversal
            .unwrap();
        traversal.pending_directories[0].census_member = census;
        let mut selected =
            vec![serde_json::from_value(json!({"scan_root": "/", "path": &root})).unwrap()];
        let deferred = defer_roots_of_queued_families(&mut selected, &mut traversal);
        assert_eq!(deferred.len(), usize::from(census), "census={census}");
        assert_eq!(selected.len(), usize::from(!census), "census={census}");
        assert_eq!(
            traversal.pending_candidates.len(),
            usize::from(census),
            "census={census}"
        );
    }
}

#[test]
fn e2_resolver_conflict_is_counted_and_emitted() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let p = root_file("conflict");
        let index = ScanIndex::default();
        let a = line("x", &at(1), 10);
        let mut b = a.clone();
        b["message"]["model"] = json!("other-model");
        let item = parse(&p, Some(t0()), &index, &[a, b, line("own", &at(2), 1)]);
        assert_eq!(fold(&item).entity.resolver_conflicts, 1);
        assert_eq!(fold(&item).entity.totals().1, item.request_count);
        let got = publish(vec![item], None, TelemetryRead::Loaded, &index);
        assert_eq!(got[0].resolver_conflict_count, Some(1));
        let clean = publish(
            vec![parse(&p, Some(t0()), &index, &[line("own", &at(2), 1)])],
            None,
            TelemetryRead::Loaded,
            &index,
        );
        assert_eq!(clean[0].resolver_conflict_count, None);
        assert!(serde_json::to_value(&clean[0])
            .unwrap()
            .get("resolver_conflict_count")
            .is_none());
        cleanup(&[&p]);
    }
}

/// [behaviour] Held and uncertified twins preserve their bodies and counted cause.
#[test]
fn e2_withheld_session_keeps_every_item_unchanged_for_the_hold() {
    let first = root_file("withheld-a");
    let copy = root_file("withheld-b");
    let index = ScanIndex::default();
    let canonical = |items: &[SnapshotItem]| {
        items
            .iter()
            .map(|item| {
                crate::canonical_json::canonicalize(&serde_json::to_value(item).unwrap()).unwrap()
            })
            .collect::<Vec<_>>()
    };
    let page = || {
        vec![
            parse(&first, Some(t0()), &index, &[line("r", &at(1), 10)]),
            parse(&copy, Some(t0()), &index, &[line("o", &at(2), 20)]),
        ]
    };
    // Held (absent twin, uncertified, ...): both paths stay, untouched, and
    // the session is returned so the caller holds it (owed, not settled).
    for uncertified in [false, true] {
        let mut items = page();
        let mut expected = BTreeMap::new();
        if uncertified {
            let occurrence = items[0]
                .claude_usage_occurrences
                .values()
                .next()
                .unwrap()
                .clone();
            let fold = items[0].claude_money.as_deref_mut().unwrap();
            let missing = std::sync::Arc::new(claude_request_identity::AuthorityKey {
                login: Some("missing".into()),
                org: None,
                basis: claude_request_identity::TELEMETRY_LOGIN,
                account_source: None,
            });
            // The grain stays under its parse-time account: an account near miss.
            place_request_identity(
                fold,
                &occurrence,
                None,
                Some(missing),
                None,
                IdentityCaller::Request,
            );
            assert_eq!(
                fold.entity.certificate_failure,
                Some(CertificateFailure::IdentityGrain(
                    IdentityCaller::Request,
                    GrainNearMiss::OtherAccount
                ))
            );
            expected.insert("uncertified", 1);
            expected.insert("uncertified_by=identity_grain.request.other_account", 1);
        } else {
            items[0].claude_money.as_deref_mut().unwrap().entity.held = true;
            expected.insert("request_owned_held", 1);
        }
        // The other path's later clock would move the carrier's last.
        assert_eq!(
            items
                .iter()
                .map(|item| item.source_last_activity_at.clone())
                .collect::<Vec<_>>(),
            [Some(at(1)), Some(at(2))]
        );
        let before = canonical(&items);
        let mut reasons = BTreeMap::new();
        let withheld = finish_page(
            &mut items,
            &index,
            TelemetryRead::Loaded,
            &mut reasons,
            &Default::default(),
        );
        assert_eq!(reasons, expected);
        assert_eq!(withheld, BTreeSet::from([ROOT.to_owned()]));
        assert_eq!(items.len(), 2, "no path of a withheld session is dropped");
        assert_eq!(canonical(&items), before);
        assert!(items
            .iter()
            .all(|item| item.usage_accounting_contract.is_none()));
        // Repeated always-on preparation still holds the exact same bytes.
        assert_eq!(
            finish_page(
                &mut items,
                &index,
                TelemetryRead::Loaded,
                &mut Default::default(),
                &Default::default(),
            ),
            BTreeSet::from([ROOT.to_owned()])
        );
        assert_eq!(canonical(&items), before);
    }
    // Not held: one summed body, nothing withheld.
    let mut items = page();
    let withheld = finish_page(
        &mut items,
        &index,
        TelemetryRead::Loaded,
        &mut Default::default(),
        &Default::default(),
    );
    assert!(withheld.is_empty());
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].request_count, 2);
    assert_eq!(
        (
            items[0].source_last_activity_at.as_deref(),
            items[0].source_ended_at.as_deref()
        ),
        (Some(at(2).as_str()), None)
    );
    cleanup(&[&first, &copy]);
}

/// [money] [regress] One body summed from two path twins keeps the latest
/// last clock and the earliest start of either file, whichever carries it.
/// The span moves no total, hour or row. A side call later than every
/// file's last record still ends the body at its clock.
#[test]
fn e2_summed_twins_keep_the_latest_file_clock_and_a_later_side_call_ends_them() {
    let first = root_file("span-a");
    let copy = root_file("span-b");
    let index = ScanIndex::default();
    let tail = at(30);
    let note = json!({"type":"user","sessionId":ROOT,"timestamp":tail,
        "message":{"role":"user","content":"later"}});
    let money = |item: &SnapshotItem| {
        json!([
            item.request_count,
            item.input_tokens,
            item.output_tokens,
            item.cost,
            item.model_usage,
            item.usage_buckets
        ])
    };
    for side in [false, true] {
        let mut sums = Vec::new();
        for (noted, reverse) in [(false, false), (true, false), (true, true)] {
            let mut lines = vec![line("r", &at(1), 10)];
            if noted {
                lines.push(note.clone());
            }
            let mut items = vec![
                parse(&first, Some(t0()), &index, &lines),
                parse(&copy, Some(t0()), &index, &[line("o", &at(2), 20)]),
            ];
            // The first file starts earlier than its copy.
            let start = items[0].source_started_at.clone();
            assert!(start.is_some() && start < items[1].source_started_at);
            if reverse {
                items.reverse();
            }
            let read = side.then(|| sidecar(&[row("r", 1, 10), row("o", 2, 20), row("s", 40, 5)]));
            let got = publish(items, read.as_ref(), TelemetryRead::Loaded, &index);
            assert_eq!(got.len(), 1);
            let item = &got[0];
            assert_eq!(item.request_count, 2 + u64::from(side));
            assert_eq!(
                item.source_started_at, start,
                "the body keeps the earliest start, whichever file carries it"
            );
            let last = if noted { tail.clone() } else { at(2) };
            let expected = if side {
                // The side call's clock (07:00:40) is after every file's.
                let clock = Some("2026-08-02T07:00:40Z".to_owned());
                (clock.clone(), clock)
            } else {
                (Some(last), None)
            };
            assert_eq!(
                (
                    item.source_last_activity_at.clone(),
                    item.source_ended_at.clone()
                ),
                expected,
                "noted={noted} reverse={reverse} side={side}"
            );
            sums.push(money(item));
        }
        assert!(
            sums.windows(2).all(|pair| pair[0] == pair[1]),
            "the clock span moves no money"
        );
    }
    cleanup(&[&first, &copy]);
}

#[test]
fn e2_unknown_birth_counts_and_discloses_every_response() {
    let p = root_file("unknown");
    let index = ScanIndex::default();
    let got = parse(
        &p,
        None,
        &index,
        &[line("old", &at(-86_400), 11), line("own", &at(1), 22)],
    );
    let f = fold(&got);
    assert_eq!(f.entity.totals().1, 2);
    assert_eq!(f.entity.removed_requests, 0);
    assert_eq!(f.disclosed, 2);
    cleanup(&[&p]);
}

#[test]
fn e2_subagents_are_exempt_even_when_written_in_a_burst() {
    let p = root_file("subagent");
    let agent = p
        .parent()
        .unwrap()
        .join(ROOT)
        .join("subagents/agent-abc123.jsonl");
    let mut value = line("old", &at(-86_400), 10);
    value["agentId"] = json!("abc123");
    value["isSidechain"] = json!(true);
    let got = parse(&agent, Some(t0()), &ScanIndex::default(), &[value]);
    let f = fold(&got);
    assert_eq!(f.entity.totals().1, 1);
    assert_eq!(f.entity.removed_requests, 0);
    assert_eq!(f.disclosed, 0);
    cleanup(&[&p]);
}

#[test]
fn e2_native_resolver_owns_progressive_and_idless_decisions() {
    let p = root_file("resolver");
    let index = ScanIndex::default();
    let progressive = line("progress", &at(1), 10);
    let mut final_record = progressive.clone();
    final_record["message"]["usage"]["input_tokens"] = json!(20);
    let mut message_only = line("unused", &at(1), 30);
    message_only.as_object_mut().unwrap().remove("requestId");
    let got = parse(
        &p,
        Some(t0()),
        &index,
        &[progressive, final_record, message_only],
    );
    assert_eq!(fold(&got).entity.totals().1, got.request_count);
    assert_eq!(fold(&got).entity.totals().0.input, got.input_tokens);
    cleanup(&[&p]);
}

#[test]
fn e2_diagnostic_fields_are_nonzero_only() {
    assert_eq!(serde_json::to_value(Counts::default()).unwrap(), json!({}));
    assert_eq!(
        serde_json::to_value(Counts::work([1, 2, 0, 0, 0, 3, 0])).unwrap(),
        json!({"fold_us":1,"responses":2,"side_call_root_fallback":3})
    );
    let tally = PrefixTally {
        unproven_requests: 4,
        unproven_idless: 1,
        priced_requests: 2,
        cost_micros: 700,
        reused: 0,
        ..PrefixTally::default()
    };
    assert_eq!(
        serde_json::to_value(Counts::prefix(&tally)).unwrap(),
        json!({"copy_prefix_unproven_requests":5,"copy_prefix_unproven_files":1,
            "copy_prefix_unproven_priced_requests":2,"copy_prefix_unproven_cost_micros":700})
    );
    assert_eq!(
        serde_json::to_value(Counts::removal_store(3)).unwrap(),
        json!({"copy_removal_stored":3})
    );
}

#[test]
fn e2_reported_selector_inputs_keep_model_speed_effort_and_hour() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let p = root_file("selector-parity");
        let index = ScanIndex::default();
        for native_model in [true, false] {
            for native_clock in [true, false] {
                for native_effort in [None, Some("low")] {
                    for speed in ["", "fast"] {
                        for effort in ["high", "unknown", ""] {
                            let mut value = line("r", &at(1), 10);
                            if !native_model {
                                value["message"].as_object_mut().unwrap().remove("model");
                            }
                            if !native_clock {
                                value.as_object_mut().unwrap().remove("timestamp");
                            }
                            let item =
                                parse(&p, Some(t0()), &index, &[line("seed", &at(0), 1), value]);
                            let mut occurrence = item.claude_usage_occurrences["r"].clone();
                            occurrence.reasoning_effort = native_effort.map(str::to_owned);
                            let mut api = row("r", 1, 10);
                            api.speed = speed.into();
                            api.effort = effort.into();
                            api.observed_at = at(3601); // fallback clock is another hour
                            for occurrence in [Some(&occurrence), None] {
                                let mut e2 =
                                    reported_key(&api, occurrence, &SelectorCapture::default())
                                        .unwrap();
                                let kept_effort = e2.2.remove("reasoning_effort");
                                assert_eq!(
                                    e2.1,
                                    occurrence
                                        .and_then(|o| o.model.as_deref())
                                        .unwrap_or(&api.model)
                                );
                                assert_eq!(
                                    e2.2.get("speed_mode").map(String::as_str),
                                    (!speed.is_empty()).then_some(speed)
                                );
                                let expected_effort = occurrence
                                    .and_then(|o| o.reasoning_effort.as_deref())
                                    .or_else(|| {
                                        crate::snapshots::CLAUDE_EFFORT_TIERS
                                            .contains(&effort)
                                            .then_some(effort)
                                    });
                                assert_eq!(
                                    kept_effort.as_deref(),
                                    expected_effort,
                                    "E2 intentionally retains effort"
                                );
                                assert_eq!(
                                    e2.0,
                                    if occurrence.is_some() && native_clock {
                                        HOUR
                                    } else {
                                        "2026-08-02T08:00:00Z"
                                    }
                                );
                            }
                        }
                    }
                }
            }
        }
        cleanup(&[&p]);
    }
}

#[test]
fn e2_membership_hash_collision_never_substitutes_for_exact_request_identity() {
    let p = root_file("membership-collision");
    let index = ScanIndex::default();
    let items = vec![parse(&p, Some(t0()), &index, &[line("native", &at(1), 10)])];
    let mut view = family_membership(&items, &[0]);
    // Force an accelerator collision. The request map/set, not the hash,
    // decides ownership and side-call subtraction.
    view.entries[0] = membership_hash("other") & !view.member_mask;
    assert_eq!(holders(&items, &view, "other"), Holders::None);
    assert!(!matching_members(&view, "other")
        .any(|i| items[i].claude_usage_request_ids.contains("other")));
    cleanup(&[&p]);
}

#[test]
fn e2_membership_view_lists_each_request_set_and_occurrence_id_once() {
    let p = root_file("membership-union");
    let index = ScanIndex::default();
    let mut items = vec![parse(
        &p,
        Some(t0()),
        &index,
        &[line("b", &at(1), 10), line("d", &at(2), 10)],
    )];
    let occurrence = items[0].claude_usage_occurrences["b"].clone();
    items[0].claude_usage_request_ids.insert("a".into());
    items[0].claude_usage_request_ids.insert("e".into());
    items[0]
        .claude_usage_occurrences
        .insert("c".into(), occurrence.clone());
    items[0]
        .claude_usage_occurrences
        .insert("f".into(), occurrence);
    let ids = item_request_ids(&items[0]).cloned().collect::<Vec<_>>();
    assert_eq!(ids.len(), 6, "no id twice: {ids:?}");
    assert_eq!(
        ids.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from(["a", "b", "c", "d", "e", "f"].map(String::from))
    );
    let view = family_membership(&items, &[0]);
    assert_eq!(view.entries.capacity(), 6);
    for id in ["a", "b", "c", "d", "e", "f"] {
        assert_eq!(matching_members(&view, id).collect::<Vec<_>>(), [0usize]);
    }
    cleanup(&[&p]);
}

/// Side calls reuse one key per (model, speed, effort, UTC hour): the
/// placement reads the clock only for its hour bucket, offsets included.
#[test]
fn e2_side_call_key_reuse_is_exact_per_utc_hour() {
    let clocks = [
        "2026-08-02T07:00:00Z",
        "2026-08-02T07:59:59.999999999Z",
        "2026-08-02T09:30:00+02:00",
        "2026-08-02T08:00:00Z",
        "2026-08-02T03:15:00-05:00",
    ];
    let base = SelectorCapture::default();
    for a in clocks {
        for b in clocks {
            let (mut x, mut y) = (row("x", 1, 10), row("y", 2, 10));
            x.observed_at = a.into();
            y.observed_at = b.into();
            let hour = |clock: &str| rfc3339_unix_nanos(clock).unwrap().div_euclid(HOUR_NANOS);
            let key = reported_key(&x, None, &base);
            assert!(key.is_some());
            assert_eq!(
                key == reported_key(&y, None, &base),
                hour(a) == hour(b),
                "{a} vs {b}"
            );
        }
    }
}

/// Exercise the actual index walk and one metadata probe per twin. Only physical
/// birth is injected, as in parse(); Linux has no portable set-creation-time API.
fn stage_twins(index: &mut ScanIndex, paths: &[(&Path, i128)]) {
    let mut page = crate::snapshots::claude_history_upgrade::HistoryPage::default();
    for (path, _) in paths {
        index.stage_claude_history_twins(&local_index_key(path), &mut page);
    }
    for (path, birth) in paths {
        let key = local_index_key(path);
        let Some(member) = session_member(path) else {
            continue;
        };
        let opened = fs::metadata(path).ok().map(|m| {
            let mut opened =
                crate::snapshots::sources::claude::context_file_birth::ClaudeOpenedBirth::from_metadata(&m);
            opened.birth = u64::try_from(*birth).unwrap();
            opened
        });
        index
            .claude_money_birth_store
            .stage_opened(&member, &key, opened);
    }
}

/// [money] First-ever restored all-pre-birth root twins (no earlier read, no
/// restart) both count, disclosed, in either order.
#[test]
fn e2_first_ever_restored_root_twins_both_count_disclosed() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        for reverse in [false, true] {
            let early = root_file("first-early");
            let later = root_file("first-later");
            let history = [line("h1", &at(-100), 1), line("h2", &at(-90), 2)];
            let mut index = ScanIndex::default();
            index.files.insert(local_index_key(&early), entry());
            index.files.insert(local_index_key(&later), entry());
            assert!(index.claude_money_birth_store.is_empty());
            let mut paths: Vec<(&Path, i128)> =
                vec![(&early, t0()), (&later, t0() + 5_000_000_000)];
            if reverse {
                paths.reverse();
            }
            stage_twins(&mut index, &paths);
            // No seeded/discarded parse and no restart before these first results.
            let items = paths
                .iter()
                .map(|(path, birth)| parse(path, Some(*birth), &index, &history))
                .collect::<Vec<_>>();
            assert_eq!(
                items.iter().map(|i| fold(i).entity.totals().1).sum::<u64>(),
                4
            );
            assert_eq!(
                items
                    .iter()
                    .map(|i| fold(i).entity.removed_requests)
                    .sum::<u64>(),
                0
            );
            assert!(items.iter().all(|i| fold(i).disclosed > 0));
            let got = publish(items, None, TelemetryRead::Loaded, &index);
            assert_eq!(got.len(), 1);
            assert_eq!((got[0].request_count, got[0].input_tokens), (4, 6));
            assert_eq!(got[0].removed_request_count, Some(0));
            cleanup(&[&early, &later]);
        }
    }
}

fn agent_file(name: &str) -> PathBuf {
    let root = scratch(name);
    let path = root.join(ROOT).join("subagents/agent-abc.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"fixture\n").unwrap();
    path
}

/// [money] A later subagent path twin's copied lines have no request-id
/// proof: they count on both paths, disclosed, in both orders; the earliest
/// subagent counts fully and discloses nothing.
#[test]
fn e2_subagent_twins_identical_and_overlapping_count_on_both_paths_disclosed() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        for overlap in [false, true] {
            for reverse in [false, true] {
                let early = agent_file("sub-early");
                let later = agent_file("sub-later");
                let own = |id, seconds, input| {
                    let mut value = line(id, &at(seconds), input);
                    value["agentId"] = json!("abc");
                    value["isSidechain"] = json!(true);
                    value
                };
                let history = vec![own("a", 1, 10), own("b", 2, 20)];
                let mut later_lines = history.clone();
                if overlap {
                    later_lines.push(own("c", 61, 30));
                }
                let mut index = ScanIndex::default();
                index.files.insert(local_index_key(&early), entry());
                index.files.insert(local_index_key(&later), entry());
                stage_twins(
                    &mut index,
                    &[(&early, t0()), (&later, t0() + 60_000_000_000)],
                );
                let first = parse(&early, Some(t0()), &index, &history);
                let second = parse(&later, Some(t0() + 60_000_000_000), &index, &later_lines);
                assert_eq!(
                    fold(&first).entity.totals().1,
                    2,
                    "earliest subagent counts fully"
                );
                assert_eq!(fold(&first).disclosed, 0);
                assert_eq!(fold(&second).entity.removed_requests, 0);
                assert_eq!(fold(&second).entity.totals().1, 2 + u64::from(overlap));
                assert!(
                    fold(&second).disclosed > 0,
                    "the copied lines are disclosed"
                );
                let mut items = vec![first, second];
                if reverse {
                    items.reverse();
                }
                let got = publish(items, None, TelemetryRead::Loaded, &index);
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].request_count, 4 + u64::from(overlap));
                assert_eq!(got[0].input_tokens, if overlap { 90 } else { 60 });
                assert_eq!(got[0].removed_request_count, Some(0));
                fs::remove_dir_all(early.ancestors().nth(3).unwrap()).unwrap();
                fs::remove_dir_all(later.ancestors().nth(3).unwrap()).unwrap();
            }
        }
    }
}

/// [money] A same-session copy whose earlier path was recreated or truncated
/// has no request-id proof: its copied request counts, disclosed.
#[test]
fn e2_recreated_or_truncated_original_cannot_witness_a_copy() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        for (truncated, partial) in [(false, false), (false, true), (true, false), (true, true)] {
            let early = root_file("stale-early");
            let later = root_file("stale-later");
            let mut historical = line("h", &at(-100), 10);
            historical["fixture_padding"] = json!("h".repeat(512));
            let history = [historical];
            let original_bytes = serde_json::to_vec(&history[0]).unwrap();
            fs::write(&early, &original_bytes).unwrap();
            let old_handle = fs::File::open(&early).unwrap();
            let mut index = ScanIndex::default();
            parse_and_remember(&early, t0(), &mut index, &history);
            index
                .files
                .get_mut(&local_index_key(&early))
                .unwrap()
                .size_bytes = original_bytes.len() as u64;
            index.files.insert(local_index_key(&later), entry());
            // Keep the old inode open, so unlink/create cannot recycle it.
            if !truncated {
                fs::remove_file(&early).unwrap();
            }
            let mut replacement = line("u", &at(121), 20);
            if !truncated {
                replacement["fixture_padding"] = json!("u".repeat(1024));
            }
            fs::write(&early, serde_json::to_vec(&replacement).unwrap()).unwrap();
            let current = fs::metadata(&early).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(
                    current.ino() == old_handle.metadata().unwrap().ino(),
                    truncated
                );
            }
            assert_eq!(
                current.len() < original_bytes.len() as u64,
                truncated,
                "new-inode case grows, so identity alone must reject it; truncation case shrinks"
            );
            let mut later_lines = history.to_vec();
            if partial {
                later_lines.push(line("own", &at(61), 40));
            }
            fs::write(
                &later,
                later_lines
                    .iter()
                    .map(|line| serde_json::to_string(line).unwrap() + "\n")
                    .collect::<String>(),
            )
            .unwrap();
            let mut index = restart(&index);
            stage_twins(
                &mut index,
                &[
                    (&early, t0() + 120_000_000_000),
                    (&later, t0() + 60_000_000_000),
                ],
            );
            let early_item = parse(&early, Some(t0() + 120_000_000_000), &index, &[replacement]);
            let later_item = parse(&later, Some(t0() + 60_000_000_000), &index, &later_lines);
            assert_eq!(fold(&later_item).entity.removed_requests, 0);
            assert_eq!(fold(&later_item).entity.totals().1, 1 + u64::from(partial));
            assert!(fold(&later_item).disclosed > 0);
            let got = publish(
                vec![early_item, later_item],
                None,
                TelemetryRead::Loaded,
                &index,
            );
            assert_eq!(
                (got[0].request_count, got[0].input_tokens),
                (2 + u64::from(partial), if partial { 70 } else { 30 })
            );
            assert_eq!(got[0].removed_request_count, Some(0));
            assert_eq!(got[0].removed_usage, Some(ClaudeRemovedUsage::default()));
            cleanup(&[&early, &later]);
        }
    }
}

fn without_version(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("version");
    value
}

/// [money] A resumed prefix no other session's file holds counts, disclosed,
/// whatever its own lines carry (a version or a timestamp missing, in any order).
#[test]
fn e2_resumed_prefix_without_holder_counts_disclosed_in_every_own_order() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let path = root_file("missing-writer");
        let index = ScanIndex::default();
        for order in [0, 1, 2, 3, 4] {
            let prefix = line("prefix", &at(-100), 10);
            let a = line("a", &at(1), 20);
            let b = line("b", &at(2), 30);
            let lines = match order {
                0 => vec![prefix, without_version(a)],
                1 => vec![prefix, without_version(a), b],
                2 => vec![prefix, a, without_version(b)],
                3 => {
                    let mut missing = without_version(a);
                    missing.as_object_mut().unwrap().remove("timestamp");
                    vec![prefix, missing, b]
                }
                _ => {
                    let mut missing = without_version(b);
                    missing.as_object_mut().unwrap().remove("timestamp");
                    vec![prefix, a, missing]
                }
            };
            let item = parse(&path, Some(t0()), &index, &lines);
            assert_eq!(fold(&item).entity.removed_requests, 0);
            assert_eq!(fold(&item).entity.totals().1, lines.len() as u64);
            assert!(fold(&item).disclosed > 0);
            let got = publish(vec![item], None, TelemetryRead::Loaded, &index);
            assert_eq!(got[0].request_count, lines.len() as u64);
        }
        cleanup(&[&path]);
    }
}

/// [money] An all-pre-birth same-session twin no other session's file holds
/// counts, disclosed, whatever its response version.
#[test]
fn e2_all_prebirth_twin_without_holder_counts_disclosed() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        for missing in [false, true] {
            let early = root_file("unknown-early");
            let later = root_file("unknown-later");
            let mut index = ScanIndex::default();
            index.files.insert(local_index_key(&early), entry());
            index.files.insert(local_index_key(&later), entry());
            stage_twins(
                &mut index,
                &[(&early, t0()), (&later, t0() + 60_000_000_000)],
            );
            let original = line("h", &at(-100), 10);
            let copy = if missing {
                without_version(original.clone())
            } else {
                versioned(original.clone(), "99.0.0")
            };
            let item = parse(&later, Some(t0() + 60_000_000_000), &index, &[copy]);
            assert_eq!(fold(&item).entity.removed_requests, 0);
            assert_eq!(fold(&item).entity.totals().1, 1);
            assert!(fold(&item).disclosed > 0);
            let got = publish(
                vec![parse(&early, Some(t0()), &index, &[original]), item],
                None,
                TelemetryRead::Loaded,
                &index,
            );
            assert_eq!((got[0].request_count, got[0].input_tokens), (2, 20));
            cleanup(&[&early, &later]);
        }
    }
}

const ORG_A: &str = "11111111-1111-4111-8111-111111111111";
const ORG_B: &str = "22222222-2222-4222-8222-222222222222";
fn org_marker(org: &str) -> Value {
    json!({"type":"attachment","sessionId":ROOT,
        "attachment":{"type":"credential_org","organizationUuid":org}})
}
fn switch_context() -> Value {
    json!({"type":"attachment","sessionId":ROOT,
        "attachment":{"type":"session_context","context":{"userEmail":"synthetic@example.invalid"}}})
}
fn org_hash(org: &str) -> String {
    ottto_core::billing_identity_hash("anthropic", "organization", org).unwrap()
}
fn tag_owned(items: Vec<SnapshotItem>, index: &ScanIndex) -> Vec<SnapshotItem> {
    tag_owned_with_held(items, index, 0)
}
fn tag_owned_with_held(
    mut items: Vec<SnapshotItem>,
    index: &ScanIndex,
    expected_held: usize,
) -> Vec<SnapshotItem> {
    decide_page_copies(&mut items, index);
    let api = ClaudeLocalOtelLoadReport::default();
    let trace = ClaudeTraceOwnershipLoadReport::default();
    let evidence = claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
    // Production's side pass lends root starts before reconcile (`side_calls_page`).
    claude_request_identity::inherit_root_accounts(&mut items, false);
    claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
    let withheld = finish_page(
        &mut items,
        index,
        TelemetryRead::Loaded,
        &mut Default::default(),
        &Default::default(),
    );
    assert!(
        withheld.is_empty(),
        "identity doubt must never withhold money"
    );
    let outcome = claude_request_identity::apply_scan_page(&mut items, &evidence, BTreeMap::new());
    assert!(expected_held <= items.len());
    assert_eq!(outcome.sent, items.len() - expected_held);
    assert_eq!(outcome.held.len(), expected_held);
    assert_eq!(outcome.fallback, 0);
    assert_eq!(outcome.ineligible, 0);
    items
}
fn assert_evidence_referenced(item: &SnapshotItem) {
    let referenced = rows_of(item)
        .flat_map(|row| {
            row.evidence_ref.into_iter().chain(
                row.identity_parts
                    .iter()
                    .flatten()
                    .filter_map(|part| part.evidence_ref),
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        referenced,
        (0..item.request_evidence.len() as u16).collect()
    );
}

#[test]
fn e2_identity_mixed_login_inherits_earlier_native_request_and_rereads_identically() {
    {
        let path = root_file("identity-mixed");
        let index = ScanIndex::default();
        // Lexical request-id order is deliberately unrelated to native order.
        let lines = vec![
            org_marker(ORG_A),
            line("z", &at(1), 10),
            line("y", &at(2), 20),
            switch_context(),
            org_marker(ORG_B),
            line("b", &at(3), 30),
            line("a", &at(4), 40),
        ];
        let run = || tag_owned(vec![parse(&path, Some(t0()), &index, &lines)], &index).remove(0);
        let item = run();
        assert_eq!((item.request_count, item.input_tokens), (4, 100));
        assert_eq!(item.usage_buckets.len(), 1);
        assert_eq!(
            item.usage_buckets[0].model_usage.len(),
            1,
            "wire selector rows remain unique"
        );
        let parts = item.model_usage[0].identity_parts.as_ref().unwrap();
        let amounts = parts
            .iter()
            .map(|part| {
                let evidence = &item.request_evidence[usize::from(part.evidence_ref.unwrap())];
                (
                    evidence.provider_workspace_hash.clone().unwrap(),
                    (part.input_tokens, part.request_count),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(amounts[&org_hash(ORG_A)], (30, 2));
        assert_eq!(amounts[&org_hash(ORG_B)], (70, 2));
        assert_evidence_referenced(&item);
        assert_eq!(
            serde_json::to_vec(&item).unwrap(),
            serde_json::to_vec(&run()).unwrap()
        );
        assert!(fold(&item).accounts.as_ref().unwrap().mixed);
        let mut admissions = crate::snapshots::claude_request_accounts::MixedUploads::default();
        admissions.admit_request_identity(&item);
        assert!(
            admissions.permits_request_identity(&item),
            "formerly refused mixed body reaches upload admission"
        );
        let mut bound_index = ScanIndex::default();
        bound_index.session_account_bindings.insert(
            crate::snapshots::sha256_hex(&["session_owner:v1", "synthetic-machine", ROOT]),
            crate::snapshots::SessionAccountBinding {
                account_identifier_hash: "b".repeat(64),
                workspace_identifier_hash: None,
            },
        );
        let mut upload_items = vec![item.clone()];
        assert!(
            bound_index
                .bind_session_accounts_with_mixed(
                    SnapshotSource::ClaudeCode,
                    "synthetic-machine",
                    &mut upload_items,
                    &[],
                    (&[], &mut [0; 9]),
                    &admissions,
                )
                .is_empty(),
            "existing binding admits exact mixed contract-5 body"
        );
        assert_eq!(
            serde_json::to_vec(&item).unwrap(),
            serde_json::to_vec(&upload_items[0]).unwrap()
        );
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_conflict_preserves_own_and_earlier_orgs() {
    {
        let path = root_file("identity-conflict");
        let mut index = ScanIndex::default();
        index.session_account_bindings.insert(
            crate::snapshots::sha256_hex(&["session_owner:v1", "synthetic-machine", ROOT]),
            crate::snapshots::SessionAccountBinding {
                account_identifier_hash: "c".repeat(64),
                workspace_identifier_hash: None,
            },
        );
        let lines = vec![
            org_marker(ORG_A),
            line("a", &at(1), 10),
            switch_context(),
            org_marker(ORG_B),
            line("b", &at(2), 20),
            org_marker("invalid"),
            line("c", &at(3), 30),
        ];
        let mut items = vec![parse(&path, Some(t0()), &index, &lines)];
        claude_request_identity::retain_root_accounts(&mut items, &index, "synthetic-machine");
        let item = tag_owned(items, &index).remove(0);
        assert_eq!((item.request_count, item.input_tokens), (3, 60));
        // R2-2: conflict fallback cannot erase B or its later inherited share.
        assert_eq!(
            org_amounts(&item),
            BTreeMap::from([(org_hash(ORG_A), (10, 1)), (org_hash(ORG_B), (50, 2)),])
        );
        assert!(fold(&item).accounts.as_ref().unwrap().conflict);
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_subagent_inherits_root_and_unknown_root_stays_unknown() {
    {
        for known in [true, false] {
            let path = root_file("identity-agent");
            let agent = path
                .parent()
                .unwrap()
                .join(ROOT)
                .join("subagents/agent-abc.jsonl");
            fs::create_dir_all(agent.parent().unwrap()).unwrap();
            fs::write(&agent, b"fixture\n").unwrap();
            let index = ScanIndex::default();
            let mut root_lines = if known {
                vec![org_marker(ORG_A)]
            } else {
                Vec::new()
            };
            root_lines.push(line("root", &at(1), 10));
            let mut sub = line("child", &at(2), 20);
            sub["agentId"] = json!("abc");
            sub["isSidechain"] = json!(true);
            let items = tag_owned(
                vec![
                    parse(&agent, Some(t0()), &index, &[org_marker(ORG_B), sub]),
                    parse(&path, Some(t0()), &index, &root_lines),
                ],
                &index,
            );
            let item = items
                .iter()
                .find(|item| item.source_session_id.contains("_agent-"))
                .unwrap();
            assert_eq!((item.request_count, item.input_tokens), (1, 20));
            if known {
                assert_eq!(item.request_evidence.len(), 1);
                assert_eq!(
                    item.request_evidence[0].provider_workspace_hash.as_deref(),
                    Some(org_hash(ORG_A).as_str())
                );
                assert_evidence_referenced(item);
            } else {
                assert!(item.request_evidence.is_empty());
                assert!(rows_of(item).all(|row| row.evidence_ref.is_none()
                    && row.account_identifier_hash.is_none()
                    && row.identity_parts.is_none()));
            }
            cleanup(&[&path]);
        }
    };
}

#[test]
fn e2_identity_single_account_bytes_unchanged_by_repeated_same_org_evidence() {
    {
        let path = root_file("identity-single");
        let index = ScanIndex::default();
        let first = line("a", &at(1), 10);
        let second = line("b", &at(2), 20);
        let one = tag_owned(
            vec![parse(
                &path,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), first.clone(), second.clone()],
            )],
            &index,
        )
        .remove(0);
        let repeated = tag_owned(
            vec![parse(
                &path,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), first, org_marker(ORG_A), second],
            )],
            &index,
        )
        .remove(0);
        assert_eq!(
            serde_json::to_vec(&one).unwrap(),
            serde_json::to_vec(&repeated).unwrap()
        );
        assert!(!fold(&one).accounts.as_ref().unwrap().mixed);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_later_org_cannot_claim_unknown_start_or_other_session() {
    {
        let path = root_file("identity-no-lookahead");
        let index = ScanIndex::default();
        let item = tag_owned(
            vec![parse(
                &path,
                Some(t0()),
                &index,
                &[
                    line("first", &at(1), 10),
                    org_marker(ORG_B),
                    line("later", &at(2), 20),
                ],
            )],
            &index,
        )
        .remove(0);
        assert_eq!(item.request_count, 2);
        assert_eq!(item.request_evidence.len(), 1);
        assert_eq!(
            item.request_evidence[0].provider_workspace_hash.as_deref(),
            Some(org_hash(ORG_B).as_str())
        );
        let parts = item.model_usage[0].identity_parts.as_ref().unwrap();
        assert_eq!(
            parts
                .iter()
                .find(|part| part.evidence_ref.is_none())
                .map(|part| (part.input_tokens, part.request_count)),
            Some((10, 1))
        );
        assert_eq!(
            parts
                .iter()
                .find(|part| part.evidence_ref == Some(0))
                .map(|part| (part.input_tokens, part.request_count)),
            Some((20, 1))
        );
        assert!(!fold(&item).accounts.as_ref().unwrap().conflict);
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_conflicting_markers_on_one_request_fall_back_without_splitting() {
    {
        let path = root_file("identity-same-request-conflict");
        let index = ScanIndex::default();
        let item = tag_owned(
            vec![parse(
                &path,
                Some(t0()),
                &index,
                &[
                    org_marker(ORG_A),
                    switch_context(),
                    org_marker(ORG_B),
                    line("one", &at(1), 10),
                ],
            )],
            &index,
        )
        .remove(0);
        assert_eq!((item.request_count, item.input_tokens), (1, 10));
        assert!(fold(&item).accounts.as_ref().unwrap().conflict);
        assert_eq!(item.request_evidence.len(), 1);
        assert_eq!(
            item.request_evidence[0].provider_workspace_hash.as_deref(),
            Some(org_hash(ORG_A).as_str())
        );
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_mid_session_request_with_two_orgs_goes_to_the_starting_account() {
    // R3-N2 (QUOTA): two different trusted orgs on one later request are
    // never guessed (neither the first nor the last); the request goes to
    // the starting account, counted, and a later markerless request inherits it.
    const ORG_C: &str = "33333333-3333-4333-8333-333333333333";
    {
        let path = root_file("identity-mid-session-pair");
        let index = ScanIndex::default();
        let item = tag_owned(
            vec![parse(
                &path,
                Some(t0()),
                &index,
                &[
                    org_marker(ORG_A),
                    line("a", &at(1), 10),
                    switch_context(),
                    org_marker(ORG_B),
                    json!({"type":"attachment","sessionId":ROOT,
                        "attachment":{"type":"session_context",
                            "context":{"userEmail":"other@example.invalid"}}}),
                    org_marker(ORG_C),
                    line("b", &at(2), 20),
                    line("c", &at(3), 30),
                ],
            )],
            &index,
        )
        .remove(0);
        assert_eq!((item.request_count, item.input_tokens), (3, 60));
        let accounts = fold(&item).accounts.as_ref().unwrap();
        assert!(accounts.conflict, "the pair is counted as a conflict");
        assert!(!accounts.mixed);
        assert_eq!(
            org_amounts(&item),
            BTreeMap::from([(org_hash(ORG_A), (60, 3))])
        );
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_two_org_request_with_its_own_telemetry_login_goes_to_the_starting_account() {
    // The R3-N2 pair request also carries its own exact
    // telemetry login. Two orgs on one request are never guessed, and the
    // login does not move it either: starting account, counted.
    const ORG_C: &str = "33333333-3333-4333-8333-333333333333";
    {
        let path = root_file("identity-pair-own-login");
        let index = ScanIndex::default();
        let mut items = vec![parse(
            &path,
            Some(t0()),
            &index,
            &[
                org_marker(ORG_A),
                line("a", &at(1), 10),
                switch_context(),
                org_marker(ORG_B),
                json!({"type":"attachment","sessionId":ROOT,
                    "attachment":{"type":"session_context",
                        "context":{"userEmail":"other@example.invalid"}}}),
                org_marker(ORG_C),
                line("b", &at(2), 20),
                line("c", &at(3), 30),
            ],
        )];
        let mut own = row("b", 2, 20);
        own.account_identifier_hash = Some("b".repeat(64).into());
        let read = sidecar(&[refingerprint(own)]);
        attach_page(&mut items, &read);
        let api = api_report(&read);
        let trace = ClaudeTraceOwnershipLoadReport::default();
        let evidence = claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
        claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
        let item = tag_owned(items, &index).remove(0);
        assert_eq!((item.request_count, item.input_tokens), (3, 60));
        let accounts = fold(&item).accounts.as_ref().unwrap();
        assert!(accounts.conflict, "the pair is counted as a conflict");
        assert!(!accounts.mixed);
        assert_eq!(
            org_amounts(&item),
            BTreeMap::from([(org_hash(ORG_A), (60, 3))])
        );
        let login_b = "b".repeat(64);
        assert!(
            rows_of(&item).all(|row| {
                row.account_identifier_hash.as_deref() != Some(login_b.as_str())
                    && row.identity_parts.iter().flatten().all(|part| {
                        part.account_identifier_hash.as_deref() != Some(login_b.as_str())
                    })
            }),
            "the pair request's own login does not move it"
        );
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_attach_unpriced_and_side_calls_keep_account_partition() {
    {
        let path = root_file("identity-attached");
        let index = ScanIndex::default();
        let mut items = vec![parse(
            &path,
            Some(t0()),
            &index,
            &[
                org_marker(ORG_A),
                line("a", &at(1), 10),
                switch_context(),
                org_marker(ORG_B),
                line("b", &at(2), 20),
                line("c", &at(3), 30),
            ],
        )];
        let mut unpriced = row("c", 3, 30);
        unpriced.cost_usd_micros = None;
        let read = sidecar(&[
            row("a", 1, 10),
            row("b", 2, 20),
            refingerprint(unpriced),
            row("side", 4, 40),
        ]);
        attach_page(&mut items, &read);
        side_calls_page(
            &mut items,
            &api_report(&read),
            &ClaudeTraceOwnershipLoadReport::default(),
            &index,
            &mut Default::default(),
        );
        let item = tag_owned(items, &index).remove(0);
        assert_eq!((item.request_count, item.input_tokens), (4, 100));
        assert_eq!(
            item.cost.as_ref().unwrap().total_cost_usd.as_deref(),
            Some("0.0003")
        );
        let reported = item
            .model_usage
            .iter()
            .find(|row| {
                row.selector_context
                    .get("request_usage_origin")
                    .map(String::as_str)
                    == Some("telemetry_reported")
            })
            .unwrap();
        let evidence = &item.request_evidence[usize::from(reported.evidence_ref.unwrap())];
        assert_eq!(
            evidence.provider_workspace_hash.as_deref(),
            Some(org_hash(ORG_A).as_str()),
            "side call has target starting account"
        );
        let unpriced = item
            .model_usage
            .iter()
            .find(|row| {
                row.selector_context
                    .get("request_usage_origin")
                    .map(String::as_str)
                    == Some("telemetry_unpriced")
            })
            .unwrap();
        let evidence = &item.request_evidence[usize::from(unpriced.evidence_ref.unwrap())];
        assert_eq!(
            evidence.provider_workspace_hash.as_deref(),
            Some(org_hash(ORG_B).as_str())
        );
        assert!(unpriced.cost_usd.is_none());
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

/// One ORG_A request plus one telemetry-only side call; returns the item and
/// the (org, basis) of the side call's row.
fn side_call_page(side: ClaudeLocalOtelEvidence) -> (SnapshotItem, Option<(String, String)>) {
    let path = root_file("identity-side-own");
    let index = ScanIndex::default();
    let mut items = vec![parse(
        &path,
        Some(t0()),
        &index,
        &[org_marker(ORG_A), line("a", &at(1), 10)],
    )];
    let read = sidecar(&[identity_api_row("a", 1, 10, ORG_A), side]);
    attach_page(&mut items, &read);
    side_calls_page(
        &mut items,
        &api_report(&read),
        &ClaudeTraceOwnershipLoadReport::default(),
        &index,
        &mut Default::default(),
    );
    let item = tag_owned(items, &index).remove(0);
    let side = item
        .model_usage
        .iter()
        .find(|row| {
            row.selector_context
                .get("request_usage_origin")
                .map(String::as_str)
                == Some("telemetry_reported")
        })
        .unwrap()
        .evidence_ref
        .map(|at| &item.request_evidence[usize::from(at)])
        .map(|evidence| {
            (
                evidence.provider_workspace_hash.clone().unwrap_or_default(),
                evidence.identity_basis.clone(),
            )
        });
    assert_evidence_referenced(&item);
    cleanup(&[&path]);
    (item, side)
}

/// [money] [regress] A telemetry-only side call (Desktop
/// `prompt_suggestion`/`compact`) with its own complete account was added
/// under the session fallback instead (2,817 requests per cycle uploaded
/// account-less). It now carries its own account; totals are unchanged.
#[test]
fn e2_side_call_with_own_complete_account_keeps_it_and_money() {
    let (own, side) = side_call_page(identity_api_row("side", 2, 40, ORG_B));
    assert_eq!(side, Some((org_hash(ORG_B), "telemetry".to_owned())));
    let (login_only, _) = side_call_page(row("side", 2, 40));
    for item in [&own, &login_only] {
        assert_eq!((item.request_count, item.input_tokens), (2, 50));
        assert_eq!(
            item.cost.as_ref().unwrap().total_cost_usd.as_deref(),
            Some("0.0002")
        );
    }
}

/// [behaviour] A side call whose own account is incomplete (login, no org)
/// keeps the session fallback: the target's starting account.
#[test]
fn e2_side_call_with_incomplete_account_falls_back_to_the_session() {
    let (_, side) = side_call_page(row("side", 2, 40));
    assert_eq!(side.map(|(org, _)| org), Some(org_hash(ORG_A)));
}

#[test]
fn e2_identity_telemetry_contradiction_preserves_own_orgs() {
    {
        use crate::claude_local_otel::{
            ClaudeIdentityAttributeEvidence, ClaudeIdentityAttributeOrigin,
            ClaudeIdentityDisposition, ClaudeRequestIdentityEvidence,
        };
        let path = root_file("identity-telemetry-conflict");
        let index = ScanIndex::default();
        let mut items = vec![parse(
            &path,
            Some(t0()),
            &index,
            &[
                org_marker(ORG_A),
                line("a", &at(1), 10),
                switch_context(),
                org_marker(ORG_B),
                line("b", &at(2), 20),
            ],
        )];
        let mut conflicting = row("b", 2, 20);
        let attribute = |hash| ClaudeIdentityAttributeEvidence {
            origin: ClaudeIdentityAttributeOrigin::LogRecord,
            disposition: ClaudeIdentityDisposition::Complete,
            resource_hash: None,
            log_record_hash: Some(hash),
        };
        conflicting.request_identity = Some(std::sync::Arc::new(ClaudeRequestIdentityEvidence {
            identity_hash_scheme: "provider-sha256:v1".into(),
            account: attribute("a".repeat(64)),
            organization: attribute(org_hash(ORG_A)),
            disposition: ClaudeIdentityDisposition::Complete,
        }));
        let read = sidecar(&[row("a", 1, 10), refingerprint(conflicting)]);
        attach_page(&mut items, &read);
        let api = api_report(&read);
        let trace = ClaudeTraceOwnershipLoadReport::default();
        let evidence = claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
        claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
        let item = tag_owned(items, &index).remove(0);
        assert_eq!((item.request_count, item.input_tokens), (2, 30));
        assert_eq!(
            org_amounts(&item),
            BTreeMap::from([(org_hash(ORG_A), (10, 1)), (org_hash(ORG_B), (20, 1)),])
        );
        assert!(fold(&item).accounts.as_ref().unwrap().conflict);
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

/// [behaviour] A removed copy leaves only the evidence of the account its
/// counted request uses.
#[test]
fn e2_identity_copied_requests_leave_only_referenced_new_account_evidence() {
    {
        let path = root_file("identity-copy");
        let mut index = ScanIndex::default();
        hold_in_folder(&mut index, &path, &["copied"]);
        let item = tag_owned(
            vec![parse(
                &path,
                Some(t0() + 100_000_000_000),
                &index,
                &[
                    org_marker(ORG_A),
                    line("copied", &at(1), 10),
                    switch_context(),
                    org_marker(ORG_B),
                    line("own", &at(101), 20),
                ],
            )],
            &index,
        )
        .remove(0);
        assert_eq!((item.request_count, item.input_tokens), (1, 20));
        assert_eq!(item.removed_request_count, Some(1));
        assert_eq!(item.request_evidence.len(), 1);
        assert_eq!(
            item.request_evidence[0].provider_workspace_hash.as_deref(),
            Some(org_hash(ORG_B).as_str())
        );
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_final_grouping_includes_disjoint_path_twins_in_either_order() {
    {
        for reverse in [false, true] {
            let path_a = root_file("identity-twin-a");
            let path_b = root_file("identity-twin-b");
            let index = ScanIndex::default();
            let a = parse(
                &path_a,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), line("a", &at(1), 10)],
            );
            let b = parse(
                &path_b,
                Some(t0()),
                &index,
                &[org_marker(ORG_B), line("b", &at(2), 20)],
            );
            let items = if reverse { vec![b, a] } else { vec![a, b] };
            let items = tag_owned(items, &index);
            assert_eq!(items.len(), 1);
            assert_eq!((items[0].request_count, items[0].input_tokens), (2, 30));
            assert_eq!(items[0].request_evidence.len(), 2);
            let parts = items[0].model_usage[0].identity_parts.as_ref().unwrap();
            assert_eq!(parts.iter().map(|part| part.request_count).sum::<u64>(), 2);
            assert_evidence_referenced(&items[0]);
            cleanup(&[&path_a, &path_b]);
        }
    };
}

fn identity_api_row(id: &str, sequence: u64, input: u64, org: &str) -> ClaudeLocalOtelEvidence {
    use crate::claude_local_otel::{
        ClaudeIdentityAttributeEvidence, ClaudeIdentityAttributeOrigin, ClaudeIdentityDisposition,
        ClaudeRequestIdentityEvidence,
    };
    let mut row = row(id, sequence, input);
    let attribute = |hash| ClaudeIdentityAttributeEvidence {
        origin: ClaudeIdentityAttributeOrigin::LogRecord,
        disposition: ClaudeIdentityDisposition::Complete,
        resource_hash: None,
        log_record_hash: Some(hash),
    };
    row.request_identity = Some(std::sync::Arc::new(ClaudeRequestIdentityEvidence {
        identity_hash_scheme: "provider-sha256:v1".into(),
        account: attribute("a".repeat(64)),
        organization: attribute(org_hash(org)),
        disposition: ClaudeIdentityDisposition::Complete,
    }));
    refingerprint(row)
}

#[test]
fn e2_identity_twin_native_mapping_survives_side_pass_before_reconciliation() {
    {
        for reverse in [false, true] {
            let a = root_file("identity-native-a");
            let b = root_file("identity-native-b");
            let index = ScanIndex::default();
            let first = parse(
                &a,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), line("a", &at(1), 10)],
            );
            let second = parse(
                &b,
                Some(t0()),
                &index,
                &[org_marker(ORG_B), line("b", &at(2), 20)],
            );
            let mut items = if reverse {
                vec![second, first]
            } else {
                vec![first, second]
            };
            let read = sidecar(&[
                identity_api_row("a", 1, 10, ORG_A),
                identity_api_row("b", 2, 20, ORG_B),
            ]);
            attach_page(&mut items, &read);
            let api = api_report(&read);
            let trace = ClaudeTraceOwnershipLoadReport::default();
            side_calls_page(&mut items, &api, &trace, &index, &mut Default::default());
            let evidence =
                claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
            claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
            assert!(items
                .iter()
                .all(|item| !fold(item).accounts.as_ref().unwrap().conflict));
            let items = tag_owned(items, &index);
            assert_eq!((items[0].request_count, items[0].input_tokens), (2, 30));
            assert_eq!(items[0].request_evidence.len(), 2);
            assert_evidence_referenced(&items[0]);
            cleanup(&[&a, &b]);
        }
    };
}

#[test]
fn e2_identity_every_marker_keeps_starting_org_with_or_without_different_binding() {
    {
        for count in [64, 65] {
            for bound in [None, Some("b".repeat(64))] {
                let path = root_file("identity-marker-cap");
                let index = ScanIndex::default();
                let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
                accumulator.account_identifier_hash = bound;
                accumulator.claude_file_birth = ClaudeFileBirth::observe(&path, None);
                accumulator.claude_file_birth.set_birth_for_test(t0());
                for i in 0..count {
                    apply_claude_code_line(&org_marker(ORG_A), &mut accumulator);
                    apply_claude_code_line(
                        &line(&format!("r-{i}"), &at(i + 1), 1),
                        &mut accumulator,
                    );
                }
                accumulator.finalize_claude_responses_e2(Some(ReadContext {
                    index: &index,
                    path: &path,
                    twins: &Default::default(),
                }));
                let item = accumulator
                    .into_items(&path, "2026-08-02T09:00:00Z", "fixture".into(), None)
                    .remove(0);
                let item = tag_owned(vec![item], &index).remove(0);
                assert_eq!(item.request_count, count as u64);
                assert_eq!(item.request_evidence.len(), 1);
                assert_eq!(
                    item.request_evidence[0].provider_workspace_hash.as_deref(),
                    Some(org_hash(ORG_A).as_str())
                );
                assert!(!fold(&item).accounts.as_ref().unwrap().conflict);
                assert_evidence_referenced(&item);
                cleanup(&[&path]);
            }
        }
    };
}

#[test]
fn e2_identity_conflicting_account_attributes_preserve_complete_own_orgs() {
    {
        use crate::claude_local_otel::ClaudeIdentityDisposition;
        let path = root_file("identity-account-conflict");
        let index = ScanIndex::default();
        let mut items = vec![parse(
            &path,
            Some(t0()),
            &index,
            &[
                org_marker(ORG_A),
                line("a", &at(1), 10),
                switch_context(),
                org_marker(ORG_B),
                line("b", &at(2), 20),
            ],
        )];
        let mut conflict = identity_api_row("b", 2, 20, ORG_B);
        let identity = std::sync::Arc::make_mut(conflict.request_identity.as_mut().unwrap());
        identity.account.resource_hash = Some("c".repeat(64));
        identity.account.disposition = ClaudeIdentityDisposition::Conflict;
        identity.disposition = ClaudeIdentityDisposition::Conflict;
        let read = sidecar(&[identity_api_row("a", 1, 10, ORG_A), refingerprint(conflict)]);
        attach_page(&mut items, &read);
        let api = api_report(&read);
        let trace = ClaudeTraceOwnershipLoadReport::default();
        side_calls_page(&mut items, &api, &trace, &index, &mut Default::default());
        let evidence = claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
        claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
        let item = tag_owned(items, &index).remove(0);
        assert_eq!((item.request_count, item.input_tokens), (2, 30));
        assert_eq!(
            item.cost.as_ref().unwrap().total_cost_usd.as_deref(),
            Some("0.0002")
        );
        // b's own row names a conflicting account: invalid telemetry blocks b,
        // so its own marker's org is not used and b's share stays untagged.
        assert_eq!(
            org_amounts(&item),
            BTreeMap::from([(org_hash(ORG_A), (10, 1))])
        );
        assert!(fold(&item).accounts.as_ref().unwrap().conflict);
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_final_twin_union_over_authority_cap_withholds_unproved_identity() {
    {
        let a = root_file("identity-cap-a");
        let b = root_file("identity-cap-b");
        let index = ScanIndex::default();
        // Each twin stays within the account cap alone; their extra accounts
        // together are one more than it.
        let cap = crate::snapshots::claude_request_identity::MAX_AUTHORITY_KEYS as i64;
        let (first, second) = (cap / 2, cap / 2 + 1);
        let lines = |offset, extra| {
            let mut lines = vec![
                org_marker(ORG_A),
                line(&format!("first-{offset}"), &at(1), 1),
            ];
            for i in 1..=extra {
                let ordinal = offset + i;
                lines.push(json!({"type":"attachment","sessionId":ROOT,"attachment":{"type":"session_context","context":{"userEmail":format!("synthetic-{ordinal}@example.invalid")}}}));
                lines.push(org_marker(&format!(
                    "33333333-3333-4333-8333-{ordinal:012x}"
                )));
                lines.push(line(&format!("r-{ordinal}"), &at(i + 1), 1));
            }
            lines
        };
        let items = vec![
            parse(&a, Some(t0()), &index, &lines(0, first)),
            parse(&b, Some(t0()), &index, &lines(first, second)),
        ];
        assert!(items
            .iter()
            .all(|item| !fold(item).accounts.as_ref().unwrap().conflict));
        // Over the cap a request-owned item is held, never stripped to a fallback.
        let item = tag_owned_with_held(items, &index, 1).remove(0);
        let requests = (first + second + 2) as u64;
        assert_eq!(
            (item.request_count, item.input_tokens),
            (requests, requests)
        );
        // Overflowing proof is never replaced by the starting org: the item
        // is held under the account-limit reason and never uploads.
        assert_eq!(
            item.claude_account_withheld_reason,
            Some(crate::snapshots::CLAUDE_ACCOUNT_WITHHELD_TOO_MANY_ACCOUNTS)
        );
        // Grouping already folded the keys past the row limit and refused
        // that bucket row; the hold keeps that count and strips nothing more.
        assert_eq!(
            item.request_identity_refusals, 1,
            "the bucket row lost proof"
        );
        assert_evidence_referenced(&item);
        cleanup(&[&a, &b]);
    };
}

/// [behaviour] Held copies leave the fold; copies that count after all (no
/// holder) stay.
#[test]
fn e2_identity_held_copies_leave_and_counted_copies_stay() {
    {
        let path = root_file("identity-count-copy");
        for restore in [false, true] {
            let mut index = ScanIndex::default();
            if !restore {
                hold_in_folder(&mut index, &path, &["prefix", "inherited-copy"]);
            }
            let item = parse(
                &path,
                Some(t0() + 100_000_000_000),
                &index,
                &[
                    org_marker(ORG_A),
                    line("prefix", &at(1), 1),
                    line("inherited-copy", &at(2), 1),
                    line("own", &at(101), 1),
                ],
            );
            assert_eq!(
                fold(&item).entity.removed_requests,
                if restore { 0 } else { 2 }
            );
        }
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_external_billing_keeps_cost_without_subscription_identity() {
    {
        for (field, value) in [("auth_mode", "api_key"), ("billing_provider", "bedrock")] {
            let path = root_file("identity-external");
            let index = ScanIndex::default();
            let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
            accumulator.claude_file_birth = ClaudeFileBirth::observe(&path, None);
            accumulator.claude_file_birth.set_birth_for_test(t0());
            accumulator
                .current_selector
                .insert(field, value.into(), "synthetic_native_route");
            for line in [org_marker(ORG_A), line("one", &at(1), 10)] {
                apply_claude_code_line(&line, &mut accumulator);
            }
            accumulator.finalize_claude_responses_e2(Some(ReadContext {
                index: &index,
                path: &path,
                twins: &Default::default(),
            }));
            let mut items =
                accumulator.into_items(&path, "2026-08-02T09:00:00Z", "fixture".into(), None);
            assert!(finish_page(
                &mut items,
                &index,
                TelemetryRead::Loaded,
                &mut Default::default(),
                &Default::default(),
            )
            .is_empty());
            assert!(rows_of(&items[0])
                .any(|row| !crate::snapshots::claude_request_accounts::local_subscription(row)));
            let api = ClaudeLocalOtelLoadReport::default();
            let trace = ClaudeTraceOwnershipLoadReport::default();
            let evidence =
                claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
            let outcome =
                claude_request_identity::apply_scan(&mut items, &evidence, BTreeMap::new());
            assert_eq!(outcome.ineligible, 1);
            assert_eq!((items[0].request_count, items[0].input_tokens), (1, 10));
            assert!(items[0].request_evidence.is_empty());
            assert!(rows_of(&items[0])
                .all(|row| row.evidence_ref.is_none() && row.identity_parts.is_none()));
            cleanup(&[&path]);
        }
    };
}

#[test]
fn e2_identity_provisional_unknown_twin_does_not_poison_later_marked_twin() {
    {
        for reverse in [false, true] {
            let a = root_file("identity-retained-a");
            let b = root_file("identity-retained-b");
            let index = ScanIndex::default();
            let mut first = parse(&a, Some(t0()), &index, &[line("a", &at(1), 10)]);
            // Native Desktop metadata/account owner installs this after the finalizer.
            crate::snapshots::set_session_account_hash(&mut first, Some(&"a".repeat(64)));
            let second = parse(
                &b,
                Some(t0()),
                &index,
                &[org_marker(ORG_B), line("b", &at(2), 20)],
            );
            let mut items = if reverse {
                vec![second, first]
            } else {
                vec![first, second]
            };
            let read = sidecar(&[row("a", 1, 10), identity_api_row("b", 2, 20, ORG_B)]);
            attach_page(&mut items, &read);
            let api = api_report(&read);
            let trace = ClaudeTraceOwnershipLoadReport::default();
            side_calls_page(&mut items, &api, &trace, &index, &mut Default::default());
            let evidence =
                claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
            claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
            assert!(items
                .iter()
                .all(|item| !fold(item).accounts.as_ref().unwrap().conflict));
            let items = tag_owned(items, &index);
            assert_eq!((items[0].request_count, items[0].input_tokens), (2, 30));
            assert_eq!(items[0].request_evidence.len(), 2);
            assert!(items[0]
                .request_evidence
                .iter()
                .any(|entry| entry.provider_workspace_hash.as_deref()
                    == Some(org_hash(ORG_B).as_str())));
            assert_evidence_referenced(&items[0]);
            cleanup(&[&a, &b]);
        }
    };
}

#[test]
fn e2_identity_counts_a_single_desktop_request() {
    {
        let path = root_file("identity-desktop-activity");
        let index = ScanIndex::default();
        let now = time::OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .unwrap();
        let event = now - time::Duration::seconds(2);
        let clock = event
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let mut desktop = line("desktop-recent", &clock, 10);
        desktop["entrypoint"] = json!("claude-desktop");
        let mut item = parse(&path, Some(t0()), &index, &[org_marker(ORG_A), desktop]);
        item.collected_at = now
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let account = "d".repeat(64);
        item.session_account_evidence = Some(crate::snapshots::SessionAccountEvidence {
            provider: "anthropic",
            account_identifier_hash: Some(account),
            provider_workspace_hash: Some(org_hash(ORG_A)),
            identity_hash_scheme: "provider-sha256:v1",
            evidence_source: "claude_desktop_original:v1",
            identity_disposition: Some("complete"),
            source_created_at: Some(clock),
        });
        let item = tag_owned(vec![item], &index).remove(0);
        assert_eq!(item.request_count, 1);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_desktop_twins_conserve_usage_in_both_orders() {
    {
        for reverse in [false, true] {
            let cli = root_file("identity-activity-cli-twin");
            let desktop_path = root_file("identity-activity-desktop-twin");
            let index = ScanIndex::default();
            let mut older = parse(
                &cli,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), line("old-cli", &at(1), 10)],
            );
            let now = time::OffsetDateTime::now_utc()
                .replace_nanosecond(0)
                .unwrap();
            let event = now - time::Duration::seconds(2);
            let clock = event
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            let mut desktop = line("recent-twin", &clock, 20);
            desktop["entrypoint"] = json!("claude-desktop");
            let mut recent = parse(
                &desktop_path,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), desktop],
            );
            let collected = now
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap();
            recent.collected_at = collected.clone();
            let account = if reverse { "17" } else { "18" }.repeat(32);
            recent.session_account_evidence = Some(crate::snapshots::SessionAccountEvidence {
                provider: "anthropic",
                account_identifier_hash: Some(account),
                provider_workspace_hash: Some(org_hash(ORG_A)),
                identity_hash_scheme: "provider-sha256:v1",
                evidence_source: "claude_desktop_original:v1",
                identity_disposition: Some("complete"),
                source_created_at: Some(clock),
            });
            older.source_file_fingerprint = Some("synthetic-cli-physical-source".into());
            recent.source_file_fingerprint = Some("synthetic-desktop-physical-source".into());
            older.session_account_evidence = Some(crate::snapshots::SessionAccountEvidence {
                provider: "anthropic",
                account_identifier_hash: None,
                provider_workspace_hash: None,
                identity_hash_scheme: "provider-sha256:v1",
                evidence_source: "claude_desktop_original:v1",
                identity_disposition: Some("missing"),
                source_created_at: None,
            });
            let mut items = if reverse {
                vec![recent, older]
            } else {
                vec![older, recent]
            };
            for item in &mut items {
                item.collected_at = collected.clone();
            }
            let items = tag_owned(items, &index);
            assert_eq!(items.len(), 1);
            assert_eq!((items[0].request_count, items[0].input_tokens), (2, 30));
            cleanup(&[&cli, &desktop_path]);
        }
    };
}

#[test]
fn e2_identity_unqualified_markerless_twins_use_known_session_start_in_both_orders() {
    {
        for same_start in [false, true] {
            for reverse in [false, true] {
                let a = root_file("identity-known-twin");
                let b = root_file("identity-markerless-twin");
                let index = ScanIndex::default();
                let mut known = parse(
                    &a,
                    Some(t0()),
                    &index,
                    &[org_marker(ORG_A), line("known", &at(2), 20)],
                );
                let mut markerless =
                    parse(&b, Some(t0()), &index, &[line("markerless", &at(1), 10)]);
                if same_start {
                    known.source_started_at = Some(at(1));
                    markerless.source_started_at = Some(at(1));
                }
                assert!(crate::snapshots::exact_session_account_hash(&markerless).is_none());
                let items = if reverse {
                    vec![markerless, known]
                } else {
                    vec![known, markerless]
                };
                // Probe both inherit passes on a copy: `tag_owned` runs them in
                // production order (side pass, reconcile, settled finish).
                let mut probe = items.clone();
                claude_request_identity::inherit_root_accounts(&mut probe, false);
                assert!(probe
                    .iter()
                    .all(|item| !fold(item).accounts.as_ref().unwrap().conflict));
                claude_request_identity::inherit_root_accounts(&mut probe, true);
                assert!(probe
                    .iter()
                    .all(|item| !fold(item).accounts.as_ref().unwrap().conflict));
                let item = tag_owned(items, &index).remove(0);
                assert_eq!((item.request_count, item.input_tokens), (2, 30));
                assert_eq!(item.request_evidence.len(), 1);
                assert_eq!(
                    item.request_evidence[0].provider_workspace_hash.as_deref(),
                    Some(org_hash(ORG_A).as_str())
                );
                assert!(rows_of(&item)
                    .all(|row| row.evidence_ref == Some(0) && row.identity_parts.is_none()));
                assert_evidence_referenced(&item);
                cleanup(&[&a, &b]);
            }
        }
    };
}

#[test]
fn e2_identity_changed_child_only_page_inherits_durable_root_binding_after_restart() {
    {
        let root = root_file("identity-off-page-root");
        let agent = root
            .parent()
            .unwrap()
            .join(ROOT)
            .join("subagents/agent-abc.jsonl");
        fs::create_dir_all(agent.parent().unwrap()).unwrap();
        fs::write(&agent, b"fixture\n").unwrap();
        let mut index = ScanIndex::default();
        // The real account owner persists this key. The root transcript is
        // unchanged and absent from the incremental page after restart.
        index.session_account_bindings.insert(
            crate::snapshots::sha256_hex(&["session_owner:v1", "synthetic-machine", ROOT]),
            crate::snapshots::SessionAccountBinding {
                account_identifier_hash: "c".repeat(64),
                workspace_identifier_hash: None,
            },
        );
        index.files.insert(local_index_key(&root), entry());
        let index = restart(&index);
        let mut sub = line("changed-child", &at(3), 30);
        sub["agentId"] = json!("abc");
        sub["isSidechain"] = json!(true);
        for machine in ["synthetic-machine", "other-machine"] {
            let mut items = vec![parse(
                &agent,
                Some(t0()),
                &index,
                &[org_marker(ORG_B), sub.clone()],
            )];
            claude_request_identity::retain_root_accounts(&mut items, &index, machine);
            side_calls_page(
                &mut items,
                &Default::default(),
                &Default::default(),
                &index,
                &mut Default::default(),
            );
            let item = tag_owned(items, &index).remove(0);
            assert_eq!((item.request_count, item.input_tokens), (1, 30));
            if machine == "synthetic-machine" {
                assert!(rows_of(&item)
                    .all(|row| row.account_identifier_hash.as_deref()
                        == Some("c".repeat(64).as_str())));
                assert_eq!(item.request_evidence.len(), 1);
            } else {
                assert!(item.request_evidence.is_empty());
                assert!(rows_of(&item).all(|row| row.account_identifier_hash.is_none()));
            }
            assert_evidence_referenced(&item);
        }
        cleanup(&[&root]);
    };
}

/// [behaviour] Markers of a removed /branch or /resume prefix never name the
/// account of the copy's own requests.
#[test]
fn e2_identity_branch_and_resume_prefix_markers_cannot_claim_own_requests() {
    {
        for operation in ["/branch", "/resume"] {
            for fresh_marker in [false, true] {
                let path = root_file("identity-prefix-marker");
                let mut index = ScanIndex::default();
                hold_in_folder(&mut index, &path, &["copied"]);
                let mut old_marker = org_marker(ORG_A);
                old_marker["timestamp"] = json!(at(1));
                let mut lines = vec![old_marker, line("copied", &at(2), 10)];
                // Same-session copied history without explicit fork provenance:
                // birth is the only evidence that these markers are inherited.
                lines.push(json!({"type":"user", "sessionId":ROOT,"timestamp":at(100),"message":{"role":"user","content":operation}}));
                if fresh_marker {
                    let mut own_marker = org_marker(ORG_B);
                    own_marker["timestamp"] = json!(at(100));
                    lines.push(own_marker);
                }
                lines.push(line("own", &at(101), 20));
                if fresh_marker {
                    let mut repeated = org_marker(ORG_B);
                    repeated["timestamp"] = json!(at(102));
                    lines.push(repeated);
                    lines.push(line("own-repeat", &at(103), 30));
                }
                let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
                accumulator.claude_file_birth = ClaudeFileBirth::observe(&path, None);
                accumulator
                    .claude_file_birth
                    .set_birth_for_test(t0() + 100_000_000_000);
                accumulator.account_identifier_hash = Some("b".repeat(64));
                for value in &lines {
                    apply_claude_code_line(value, &mut accumulator);
                }
                accumulator.finalize_claude_responses_e2(Some(ReadContext {
                    index: &index,
                    path: &path,
                    twins: &Default::default(),
                }));
                let item = accumulator
                    .into_items(&path, "2026-08-02T09:00:00Z", "fixture".into(), None)
                    .remove(0);
                let item = tag_owned(vec![item], &index).remove(0);
                assert_eq!(
                    (
                        item.request_count,
                        item.input_tokens,
                        item.removed_request_count
                    ),
                    if fresh_marker {
                        (2, 50, Some(1))
                    } else {
                        (1, 20, Some(1))
                    }
                );
                assert!(!fold(&item).accounts.as_ref().unwrap().conflict);
                assert_eq!(item.request_evidence.len(), 1);
                if fresh_marker {
                    assert_eq!(
                        item.request_evidence[0].provider_workspace_hash.as_deref(),
                        Some(org_hash(ORG_B).as_str())
                    );
                } else {
                    assert!(item.request_evidence[0].provider_workspace_hash.is_none());
                    assert!(
                        rows_of(&item).all(|row| row.account_identifier_hash.as_deref()
                            == Some("b".repeat(64).as_str()))
                    );
                }
                assert_evidence_referenced(&item);
                cleanup(&[&path]);
            }
        }
    };
}

#[test]
fn e2_identity_markerless_desktop_goes_per_request() {
    {
        let path = root_file("identity-markerless-desktop");
        let index = ScanIndex::default();
        let now = time::OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .unwrap();
        let event = now - time::Duration::seconds(2);
        let clock = event
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let account = "29".repeat(32);
        let mut desktop = line("markerless-desktop", &clock, 10);
        desktop["entrypoint"] = json!("claude-desktop");
        let mut item = parse(&path, Some(t0()), &index, &[desktop]);
        item.collected_at = now
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        item.session_account_evidence = Some(crate::snapshots::SessionAccountEvidence {
            provider: "anthropic",
            account_identifier_hash: Some(account.clone()),
            provider_workspace_hash: Some(org_hash(ORG_A)),
            identity_hash_scheme: "provider-sha256:v1",
            evidence_source: "claude_desktop_original:v1",
            identity_disposition: Some("complete"),
            source_created_at: Some(clock),
        });
        crate::snapshots::set_session_account_hash(&mut item, Some(&account));
        let mut items = vec![item];
        let api = ClaudeLocalOtelLoadReport::default();
        let trace = ClaudeTraceOwnershipLoadReport::default();
        let evidence = claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
        claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
        assert!(finish_page(
            &mut items,
            &index,
            TelemetryRead::Loaded,
            &mut Default::default(),
            &Default::default(),
        )
        .is_empty());
        // A single-account markerless body takes the per-request shape.
        let outcome =
            claude_request_identity::apply_scan_page(&mut items, &evidence, BTreeMap::new());
        assert_eq!(
            (outcome.sent + outcome.fallback, outcome.ineligible),
            (1, 0)
        );
        assert_eq!(
            items[0].provenance.collector,
            claude_request_identity::COLLECTOR
        );
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_failed_tag_restores_activity_and_refusals() {
    {
        let path = root_file("identity-failed-tag");
        let index = ScanIndex::default();
        let mut items = vec![parse(
            &path,
            Some(t0()),
            &index,
            &[org_marker(ORG_A), line("one", &at(1), 10)],
        )];
        assert!(finish_page(
            &mut items,
            &index,
            TelemetryRead::Loaded,
            &mut Default::default(),
            &Default::default(),
        )
        .is_empty());
        items[0].source_started_at = Some("2026-08-02T10:00:00+03:00".into());
        items[0].source_last_activity_at = Some("2026-08-02T10:00:01+03:00".into());
        items[0].source_ended_at = Some("2026-08-02T10:00:01+03:00".into());
        items[0].model_usage[0].input_tokens += 1; // final wire cannot be reproduced
        items[0].request_identity_refusals = 7;
        let before = serde_json::to_vec(&items).unwrap();
        let api = ClaudeLocalOtelLoadReport::default();
        let trace = ClaudeTraceOwnershipLoadReport::default();
        let evidence = claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
        let outcome =
            claude_request_identity::apply_scan_page(&mut items, &evidence, BTreeMap::new());
        assert_eq!((outcome.sent, outcome.ineligible), (0, 1));
        assert_eq!(serde_json::to_vec(&items).unwrap(), before);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_twin_start_fills_only_unmarked_prefix_before_own_org_run() {
    {
        for reverse in [false, true] {
            let a = root_file("identity-prefix-twin-a");
            let b = root_file("identity-prefix-twin-b");
            let index = ScanIndex::default();
            let known = parse(
                &a,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), line("a", &at(1), 10)],
            );
            let mixed = parse(
                &b,
                Some(t0()),
                &index,
                &[
                    line("prefix", &at(2), 20),
                    org_marker(ORG_B),
                    line("own-b", &at(3), 30),
                ],
            );
            let item = tag_owned(
                if reverse {
                    vec![mixed, known]
                } else {
                    vec![known, mixed]
                },
                &index,
            )
            .remove(0);
            let amounts = item.model_usage[0]
                .identity_parts
                .as_ref()
                .unwrap()
                .iter()
                .map(|part| {
                    let evidence = &item.request_evidence[usize::from(part.evidence_ref.unwrap())];
                    (
                        evidence.provider_workspace_hash.clone().unwrap(),
                        (part.input_tokens, part.request_count),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            assert_eq!(amounts[&org_hash(ORG_A)], (30, 2));
            assert_eq!(amounts[&org_hash(ORG_B)], (30, 1));
            assert!(!fold(&item).accounts.as_ref().unwrap().conflict);
            assert_evidence_referenced(&item);
            cleanup(&[&a, &b]);
        }
    };
}

#[test]
fn e2_identity_retained_session_binding_fills_only_missing_native_shares() {
    {
        let path = root_file("identity-retained-start");
        let mut index = ScanIndex::default();
        index.session_account_bindings.insert(
            crate::snapshots::sha256_hex(&["session_owner:v1", "synthetic-machine", ROOT]),
            crate::snapshots::SessionAccountBinding {
                account_identifier_hash: "c".repeat(64),
                workspace_identifier_hash: None,
            },
        );
        let index = restart(&index);
        let mut items = vec![parse(
            &path,
            Some(t0()),
            &index,
            &[
                line("start", &at(1), 10),
                org_marker(ORG_B),
                line("own-b", &at(2), 20),
            ],
        )];
        claude_request_identity::retain_root_accounts(&mut items, &index, "synthetic-machine");
        let item = tag_owned(items, &index).remove(0);
        let parts = item.model_usage[0].identity_parts.as_ref().unwrap();
        assert_eq!(
            parts
                .iter()
                .find(
                    |part| part.account_identifier_hash.as_deref() == Some("c".repeat(64).as_str())
                )
                .map(|part| (part.input_tokens, part.request_count)),
            Some((10, 1))
        );
        let own = parts
            .iter()
            .find(|part| part.account_identifier_hash.is_none())
            .unwrap();
        assert_eq!((own.input_tokens, own.request_count), (20, 1));
        assert_eq!(
            item.request_evidence[usize::from(own.evidence_ref.unwrap())]
                .provider_workspace_hash
                .as_deref(),
            Some(org_hash(ORG_B).as_str())
        );
        assert!(!fold(&item).accounts.as_ref().unwrap().conflict);
        assert_evidence_referenced(&item);
        cleanup(&[&path]);
    };
}

#[test]
fn e2_identity_three_contradictory_start_twins_preserve_own_orgs_deterministically() {
    {
        let a = root_file("identity-start-conflict-a");
        let b = root_file("identity-start-conflict-b");
        let c = root_file("identity-start-conflict-c");
        let index = ScanIndex::default();
        let source = [
            (&a, ORG_A, "a"),
            (&b, ORG_B, "b"),
            (&c, "33333333-3333-4333-8333-333333333333", "c"),
        ];
        for order in [
            [0, 1, 2],
            [2, 1, 0],
            [1, 0, 2],
            [2, 0, 1],
            [0, 2, 1],
            [1, 2, 0],
        ] {
            let items = order
                .iter()
                .map(|i| {
                    let (path, org, id) = source[*i];
                    parse(
                        path,
                        Some(t0()),
                        &index,
                        &[org_marker(org), line(id, &at(1), 10)],
                    )
                })
                .collect();
            let item = tag_owned(items, &index).remove(0);
            assert_eq!((item.request_count, item.input_tokens), (3, 30));
            assert!(fold(&item).accounts.as_ref().unwrap().conflict);
            // R2-2: even a real same-kind conflict cannot override own orgs.
            assert_eq!(
                org_amounts(&item),
                source
                    .iter()
                    .map(|(_, org, _)| (org_hash(org), (10, 1)))
                    .collect()
            );
            assert_evidence_referenced(&item);
        }
        cleanup(&[&a, &b, &c]);
    };
}

/// [behaviour] A removed prefix's marker never chooses the starting account
/// of the root, its subagent or a side call.
#[test]
fn e2_identity_copied_prefix_cannot_choose_subagent_or_side_call_start() {
    {
        let path = root_file("identity-own-start");
        let agent = path
            .parent()
            .unwrap()
            .join(ROOT)
            .join("subagents/agent-abc.jsonl");
        fs::create_dir_all(agent.parent().unwrap()).unwrap();
        fs::write(&agent, b"fixture\n").unwrap();
        let mut index = ScanIndex::default();
        hold_in_folder(&mut index, &path, &["copied"]);
        let mut old = org_marker(ORG_A);
        old["timestamp"] = json!(at(1));
        let mut own = org_marker(ORG_B);
        own["timestamp"] = json!(at(100));
        let root = parse(
            &path,
            Some(t0() + 100_000_000_000),
            &index,
            &[
                old,
                line("copied", &at(2), 10),
                own,
                line("own", &at(101), 20),
            ],
        );
        assert_eq!(
            fold(&root)
                .accounts
                .as_ref()
                .unwrap()
                .starting
                .as_ref()
                .unwrap()
                .org
                .as_deref(),
            Some(org_hash(ORG_B).as_str())
        );
        let mut child = line("child", &at(102), 30);
        child["agentId"] = json!("abc");
        child["isSidechain"] = json!(true);
        let child = parse(&agent, Some(t0()), &index, &[org_marker(ORG_A), child]);
        let mut items = vec![root, child];
        let read = sidecar(&[row("own", 1, 20), row("child", 2, 30), row("side", 3, 40)]);
        attach_page(&mut items, &read);
        side_calls_page(
            &mut items,
            &api_report(&read),
            &ClaudeTraceOwnershipLoadReport::default(),
            &index,
            &mut Default::default(),
        );
        let items = tag_owned(items, &index);
        assert_eq!(items.iter().map(|item| item.request_count).sum::<u64>(), 3);
        for item in &items {
            assert_eq!(item.request_evidence.len(), 1);
            assert_eq!(
                item.request_evidence[0].provider_workspace_hash.as_deref(),
                Some(org_hash(ORG_B).as_str())
            );
            assert!(rows_of(item)
                .all(|row| row.evidence_ref == Some(0) && row.identity_parts.is_none()));
            assert_evidence_referenced(item);
        }
        assert!(items
            .iter()
            .flat_map(|item| &item.model_usage)
            .any(|row| row
                .selector_context
                .get("request_usage_origin")
                .map(String::as_str)
                == Some("telemetry_reported")));
        cleanup(&[&path]);
    };
}

/// [behaviour] A removed prefix's marker is no starting witness: the copy's
/// own request takes no org.
#[test]
fn e2_identity_excluded_marker_is_no_starting_witness() {
    {
        for bound in [None, Some("c".repeat(64))] {
            let path = root_file("identity-copy-marker-overflow");
            let mut index = ScanIndex::default();
            hold_in_folder(&mut index, &path, &["copied"]);
            let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
            accumulator.claude_file_birth = ClaudeFileBirth::observe(&path, None);
            accumulator
                .claude_file_birth
                .set_birth_for_test(t0() + 100_000_000_000);
            accumulator.account_identifier_hash = bound.clone();
            let lines = vec![
                org_marker(ORG_A),
                line("copied", &at(1), 10),
                line("own", &at(101), 20),
            ];
            for value in &lines {
                apply_claude_code_line(value, &mut accumulator);
            }
            accumulator.finalize_claude_responses_e2(Some(ReadContext {
                index: &index,
                path: &path,
                twins: &Default::default(),
            }));
            let item = accumulator
                .into_items(&path, "2026-08-02T09:00:00Z", "fixture".into(), None)
                .remove(0);
            let item = tag_owned(vec![item], &index).remove(0);
            assert_eq!(
                (
                    item.request_count,
                    item.input_tokens,
                    item.removed_request_count
                ),
                (1, 20, Some(1))
            );
            assert!(!fold(&item).accounts.as_ref().unwrap().conflict);
            assert!(org_amounts(&item).is_empty());
            assert!(rows_of(&item).all(|row| row.account_identifier_hash == bound));
            assert_evidence_referenced(&item);
            cleanup(&[&path]);
        }
    };
}

/// Fold final rows by organization, preserving the actual token/request shares.
fn org_amounts(item: &SnapshotItem) -> BTreeMap<String, (u64, u64)> {
    let mut amounts = BTreeMap::<String, (u64, u64)>::new();
    for row in &item.model_usage {
        if let Some(parts) = &row.identity_parts {
            for part in parts {
                if let Some(org) = part.evidence_ref.and_then(|at| {
                    item.request_evidence[usize::from(at)]
                        .provider_workspace_hash
                        .clone()
                }) {
                    let into = amounts.entry(org).or_default();
                    into.0 += part.input_tokens;
                    into.1 += part.request_count;
                }
            }
        } else if let Some(org) = row.evidence_ref.and_then(|at| {
            item.request_evidence[usize::from(at)]
                .provider_workspace_hash
                .clone()
        }) {
            let into = amounts.entry(org).or_default();
            into.0 += row.input_tokens;
            into.1 += row.request_count;
        }
    }
    amounts
}

/// [behaviour] A restored timed prefix that counts keeps every org it counts.
#[test]
fn e2_identity_restored_timed_prefix_keeps_every_counted_org() {
    {
        for partial in [false, true] {
            let path = root_file("identity-restored-timed");
            let index = ScanIndex::default();
            let mut a = org_marker(ORG_A);
            a["timestamp"] = json!(at(1));
            let mut b = org_marker(ORG_B);
            b["timestamp"] = json!(at(3));
            let mut lines = vec![
                a,
                line("a", &at(2), 10),
                switch_context(),
                b,
                line("b", &at(4), 20),
            ];
            if partial {
                // A partial restore: no other session's file holds its prefix.
                lines.push(line("restored-own", &at(101), 30));
            }
            let parsed = parse(&path, Some(t0() + 100_000_000_000), &index, &lines);
            assert_eq!(fold(&parsed).entity.removed_requests, 0);
            let item = tag_owned(vec![parsed], &index).remove(0);
            assert_eq!(
                org_amounts(&item),
                BTreeMap::from([
                    (org_hash(ORG_A), (10, 1)),
                    (org_hash(ORG_B), if partial { (50, 2) } else { (20, 1) }),
                ])
            );
            assert_eq!(item.request_count, if partial { 3 } else { 2 });
            assert_evidence_referenced(&item);
            cleanup(&[&path]);
        }
    };
}

/// [behaviour] A copy whose prefix its earlier path twin on the page holds
/// (the page proof) excludes that prefix without lending the original's org.
#[test]
fn e2_identity_proven_original_excludes_prefix_without_lending_its_org() {
    {
        let original = root_file("identity-real-original");
        let copy = root_file("identity-real-branch");
        let mut index = ScanIndex::default();
        let mut marker = org_marker(ORG_A);
        marker["timestamp"] = json!(at(1));
        let original_item = parse_and_remember(
            &original,
            t0(),
            &mut index,
            &[marker.clone(), line("original", &at(2), 10)],
        );
        for fresh in [false, true] {
            // The page's metadata probe witnesses the live original.
            stage_twins(
                &mut index,
                &[(&original, t0()), (&copy, t0() + 100_000_000_000)],
            );
            let mut lines = vec![marker.clone(), line("original", &at(2), 10)];
            if fresh {
                let mut own = org_marker(ORG_B);
                // Identity follows the counted request, not this stale clock.
                own["timestamp"] = json!(at(1));
                lines.push(own);
            }
            // Own turns after the page proof's cutoff.
            lines.push(line("branch-own", &after_proof_cutoff(1), 20));
            // Give the copy its own login. An unbound same-session path twin
            // legitimately inherits A from the original at page settlement;
            // that cannot distinguish session fallback from prefix leakage.
            let login = "c".repeat(64);
            let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
            accumulator.claude_file_birth = ClaudeFileBirth::observe(&copy, None);
            accumulator
                .claude_file_birth
                .set_birth_for_test(t0() + 100_000_000_000);
            accumulator.account_identifier_hash = Some(login.clone());
            for value in &lines {
                apply_claude_code_line(value, &mut accumulator);
            }
            accumulator.finalize_claude_responses_e2(Some(ReadContext {
                index: &index,
                path: &copy,
                twins: &Default::default(),
            }));
            let item = accumulator
                .into_items(&copy, "2026-08-02T09:00:00Z", "fixture".into(), None)
                .remove(0);
            assert_eq!(fold(&item).entity.removed_requests, 1, "held for the page");
            assert_eq!(
                org_amounts(
                    &tag_owned(vec![item.clone(), original_item.clone()], &index).remove(0)
                )
                .get(&org_hash(ORG_A)),
                Some(&(10, 1))
            );
            if !fresh {
                assert!(fold(&item)
                    .entity
                    .grains
                    .keys()
                    .all(
                        |(_, _, account)| account.as_ref().and_then(|key| key.login.as_deref())
                            == Some(login.as_str())
                    ));
            }
            let item = tag_owned(vec![original_item.clone(), item], &index).remove(0);
            assert_eq!((item.request_count, item.input_tokens), (2, 30));
            assert_eq!(
                org_amounts(&item),
                if fresh {
                    BTreeMap::from([(org_hash(ORG_A), (10, 1)), (org_hash(ORG_B), (20, 1))])
                } else {
                    BTreeMap::from([(org_hash(ORG_A), (10, 1))])
                }
            );
            assert_evidence_referenced(&item);
        }
        cleanup(&[&original, &copy]);
    };
}

#[test]
fn e2_identity_equal_start_login_org_twins_keep_own_orgs_with_binding() {
    {
        // Durable, qualified telemetry and Desktop-bound login variants.
        for login_source in [0, 1, 2] {
            for reverse in [false, true] {
                let a = root_file("identity-equal-org");
                let b = root_file("identity-equal-login");
                let mut index = ScanIndex::default();
                let login = "c".repeat(64);
                let mut known = parse(
                    &a,
                    Some(t0()),
                    &index,
                    &[
                        org_marker(ORG_A),
                        line("a", &at(1), 10),
                        switch_context(),
                        org_marker(ORG_B),
                        line("b", &at(2), 20),
                    ],
                );
                let mut markerless = parse(&b, Some(t0()), &index, &[line("login", &at(1), 30)]);
                known.source_started_at = Some(at(1));
                markerless.source_started_at = Some(at(1));
                if login_source == 0 {
                    index.session_account_bindings.insert(
                        crate::snapshots::sha256_hex(&[
                            "session_owner:v1",
                            "synthetic-machine",
                            ROOT,
                        ]),
                        crate::snapshots::SessionAccountBinding {
                            account_identifier_hash: login.clone(),
                            workspace_identifier_hash: None,
                        },
                    );
                } else {
                    let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
                    accumulator.claude_file_birth = ClaudeFileBirth::observe(&b, None);
                    accumulator.claude_file_birth.set_birth_for_test(t0());
                    if login_source == 2 {
                        accumulator.account_identifier_hash = Some(login.clone());
                    }
                    apply_claude_code_line(&line("login", &at(1), 30), &mut accumulator);
                    accumulator.finalize_claude_responses_e2(Some(ReadContext {
                        index: &index,
                        path: &b,
                        twins: &Default::default(),
                    }));
                    markerless = accumulator
                        .into_items(&b, "2026-08-02T09:00:00Z", "fixture".into(), None)
                        .remove(0);
                    if login_source == 1 {
                        // Exact account already qualified by the account owner.
                        crate::snapshots::set_session_account_hash(&mut markerless, Some(&login));
                    }
                }
                let mut items = if reverse {
                    vec![markerless, known]
                } else {
                    vec![known, markerless]
                };
                if login_source == 0 {
                    let index = restart(&index);
                    claude_request_identity::retain_root_accounts(
                        &mut items,
                        &index,
                        "synthetic-machine",
                    );
                }
                let api = ClaudeLocalOtelLoadReport::default();
                let trace = ClaudeTraceOwnershipLoadReport::default();
                let evidence =
                    claude_request_identity::ScanEvidence::new(&api, &trace, BTreeSet::new());
                claude_request_identity::reconcile_request_accounts(&mut items, &evidence);
                side_calls_page(
                    &mut items,
                    &Default::default(),
                    &Default::default(),
                    &index,
                    &mut Default::default(),
                );
                assert!(items
                    .iter()
                    .all(|item| !fold(item).accounts.as_ref().unwrap().conflict));
                let item = tag_owned(items, &index).remove(0);
                assert_eq!(
                    org_amounts(&item),
                    BTreeMap::from([(org_hash(ORG_A), (10, 1)), (org_hash(ORG_B), (20, 1))])
                );
                assert_eq!((item.request_count, item.input_tokens), (3, 60));
                assert_evidence_referenced(&item);
                cleanup(&[&a, &b]);
            }
        }
    };
}

/// [money] The holder decision's account rebuild keeps the later marker's
/// boundary and the telemetry cost attached before it.
#[test]
fn e2_identity_copy_rebuild_keeps_later_marker_boundary_and_cost_attachment() {
    {
        for bound in [None, Some("c".repeat(64))] {
            let path = root_file("identity-copy-boundary");
            let mut index = ScanIndex::default();
            hold_in_folder(&mut index, &path, &["copy"]);
            let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
            accumulator.claude_file_birth = ClaudeFileBirth::observe(&path, None);
            accumulator
                .claude_file_birth
                .set_birth_for_test(t0() + 100_000_000_000);
            accumulator.account_identifier_hash = bound;
            for value in [
                org_marker(ORG_A),
                line("copy", &at(1), 10),
                line("unmarked-own", &at(101), 20),
                org_marker(ORG_B),
                line("b", &at(102), 30),
                line("b-inherited", &at(103), 40),
            ] {
                apply_claude_code_line(&value, &mut accumulator);
            }
            accumulator.finalize_claude_responses_e2(Some(ReadContext {
                index: &index,
                path: &path,
                twins: &Default::default(),
            }));
            let mut items =
                accumulator.into_items(&path, "2026-08-02T09:00:00Z", "fixture".into(), None);
            // As the scan runs it: the page's copy decision before telemetry attaches.
            decide_page_copies(&mut items, &index);
            let read = sidecar(&[
                row("unmarked-own", 1, 20),
                row("b", 2, 30),
                row("b-inherited", 3, 40),
            ]);
            attach_page(&mut items, &read);
            assert_eq!(
                requests(&items[0], MATCHED),
                3,
                "rebuilt account keys must match native grain keys"
            );
            let item = tag_owned(items, &index).remove(0);
            assert_eq!(
                org_amounts(&item),
                BTreeMap::from([(org_hash(ORG_B), (70, 2))])
            );
            assert_eq!(
                (
                    item.request_count,
                    item.input_tokens,
                    item.removed_request_count
                ),
                (3, 90, Some(1))
            );
            assert_eq!(
                item.cost.as_ref().unwrap().total_cost_usd.as_deref(),
                Some("0.0003")
            );
            assert_evidence_referenced(&item);
            cleanup(&[&path]);
        }
    };
}

#[test]
fn e2_identity_conflicting_twin_bindings_clear_root_fallback_in_every_order() {
    {
        let a = root_file("identity-bound-conflict-a");
        let b = root_file("identity-bound-conflict-b");
        let c = root_file("identity-bound-conflict-c");
        let agent = a
            .parent()
            .unwrap()
            .join(ROOT)
            .join("subagents/agent-abc.jsonl");
        fs::create_dir_all(agent.parent().unwrap()).unwrap();
        fs::write(&agent, b"fixture\n").unwrap();
        let index = ScanIndex::default();
        let parse_bound = |path: &Path, org: Option<&str>, login: &str| {
            let mut accumulator = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
            accumulator.claude_file_birth = ClaudeFileBirth::observe(path, None);
            accumulator.claude_file_birth.set_birth_for_test(t0());
            accumulator.account_identifier_hash = Some(login.repeat(64));
            if let Some(org) = org {
                apply_claude_code_line(&org_marker(org), &mut accumulator);
            }
            apply_claude_code_line(&line(login, &at(1), 10), &mut accumulator);
            accumulator.finalize_claude_responses_e2(Some(ReadContext {
                index: &index,
                path,
                twins: &Default::default(),
            }));
            accumulator
                .into_items(path, "2026-08-02T09:00:00Z", "fixture".into(), None)
                .remove(0)
        };
        let roots = [
            parse_bound(&a, Some(ORG_A), "c"),
            parse_bound(&b, Some(ORG_B), "c"),
            parse_bound(&c, None, "d"),
        ];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut sub = line("child", &at(2), 5);
            sub["agentId"] = json!("abc");
            sub["isSidechain"] = json!(true);
            let mut items = order
                .iter()
                .map(|at| roots[*at].clone())
                .collect::<Vec<_>>();
            items.push(parse(&agent, Some(t0()), &index, &[sub]));
            claude_request_identity::inherit_root_accounts(&mut items, false);
            assert!(items.iter().take(3).all(|item| fold(item)
                .accounts
                .as_ref()
                .unwrap()
                .fallback
                .is_none()));
            assert!(fold(items.last().unwrap())
                .accounts
                .as_ref()
                .unwrap()
                .starting
                .is_none());
            let items = tag_owned(items, &index);
            let child = items
                .iter()
                .find(|item| item.source_session_id.contains("_agent-"))
                .unwrap();
            assert!(child.request_evidence.is_empty());
            let root = items
                .iter()
                .find(|item| item.source_session_id == ROOT)
                .unwrap();
            assert_eq!(
                org_amounts(root),
                BTreeMap::from([(org_hash(ORG_A), (10, 1)), (org_hash(ORG_B), (10, 1))])
            );
            assert_evidence_referenced(root);
        }
        cleanup(&[&a, &b, &c]);
    };
}

// ---- Subagent twins and side calls ----

fn sub_line(id: &str, seconds: i64, input: u64) -> Value {
    let mut value = line(id, &at(seconds), input);
    value["agentId"] = json!("abc");
    value["isSidechain"] = json!(true);
    value
}
fn remove_agent_scratch(paths: &[&Path]) {
    for path in paths {
        let _ = fs::remove_dir_all(path.ancestors().nth(3).unwrap());
    }
}

#[test]
fn e2_side_call_named_member_without_transcript_falls_back_to_the_root() {
    // Grain detail exists only with the gate on: dark keeps no grain map.
    {
        let p = root_file("side-ghost");
        let agent = p
            .parent()
            .unwrap()
            .join(ROOT)
            .join("subagents/agent-abc.jsonl");
        fs::create_dir_all(agent.parent().unwrap()).unwrap();
        fs::write(&agent, b"fixture\n").unwrap();
        let index = ScanIndex::default();
        let mut items = vec![
            parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)]),
            parse(&agent, Some(t0()), &index, &[sub_line("s", 3, 30)]),
        ];
        let read = sidecar(&[row("r", 1, 10), row("s", 3, 30), row("ghost", 4, 40)]);
        attach_page(&mut items, &read);
        // The trace names agent `zzz`: no transcript of it exists anywhere.
        let trace = ClaudeTraceOwnershipLoadReport {
            evidence: BTreeMap::from([(
                ROOT.to_owned(),
                vec![complete_trace_row(ROOT, "ghost", "zzz")],
            )]),
            ..Default::default()
        };
        let unresolved = side_calls_page(
            &mut items,
            &api_report(&read),
            &trace,
            &index,
            &mut Default::default(),
        );
        assert!(unresolved.is_empty(), "the census walk decided");
        let (root, sub) = (fold(&items[0]), fold(&items[1]));
        assert_eq!((requests(&items[0], REPORTED), root.root_fallbacks), (1, 1));
        assert_eq!((requests(&items[1], REPORTED), sub.root_fallbacks), (0, 0));
        assert_eq!(root.side.input, 40, "counted once, on the root");
        let _ = fs::remove_dir_all(p.parent().unwrap());
    };
}

#[test]
fn e2_side_call_census_deadline_counts_nothing_and_reports_the_family() {
    let p = root_file("side-deadline");
    let index = ScanIndex::default();
    let mut items = vec![parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)])];
    let read = sidecar(&[row("r", 1, 10), row("side", 2, 20)]);
    attach_page(&mut items, &read);
    let unresolved = crate::snapshots::claude_request_census::with_walk_deadline_for_test(|| {
        side_calls_page(
            &mut items,
            &api_report(&read),
            &ClaudeTraceOwnershipLoadReport::default(),
            &index,
            &mut Default::default(),
        )
    });
    assert_eq!(unresolved, BTreeSet::from([ROOT.to_owned()]));
    assert!(!fold(&items[0]).telemetry.side_calls_done);
    // The next page's walk completes and resolves the side call.
    let mut items = vec![parse(&p, Some(t0()), &index, &[line("r", &at(1), 10)])];
    attach_page(&mut items, &read);
    let unresolved = side_calls_page(
        &mut items,
        &api_report(&read),
        &ClaudeTraceOwnershipLoadReport::default(),
        &index,
        &mut Default::default(),
    );
    assert!(unresolved.is_empty());
    cleanup(&[&p]);
}

/// [money] Of two equal-birth subagent path twins the (birth, location)
/// order names exactly one copy; its copied lines count, disclosed.
#[test]
fn e2_equal_birth_subagent_twins_count_both_paths_in_both_orders() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        for reverse in [false, true] {
            let early = agent_file("equal-sub-a");
            let later = agent_file("equal-sub-b");
            let birth = t0() + 60_000_000_000;
            let history = vec![sub_line("a", 1, 10), sub_line("b", 2, 20)];
            let mut index = ScanIndex::default();
            index.files.insert(local_index_key(&early), entry());
            index.files.insert(local_index_key(&later), entry());
            let mut paths: Vec<(&Path, i128)> = vec![(&early, birth), (&later, birth)];
            if reverse {
                paths.reverse();
            }
            stage_twins(&mut index, &paths);
            let items = paths
                .iter()
                .map(|(path, birth)| parse(path, Some(*birth), &index, &history))
                .collect::<Vec<_>>();
            assert!(items.iter().all(|i| fold(i).entity.removed_requests == 0));
            assert_eq!(
                items.iter().filter(|i| fold(i).disclosed > 0).count(),
                1,
                "the (birth, location) order names exactly one copy"
            );
            let got = publish(items, None, TelemetryRead::Loaded, &index);
            assert_eq!(got.len(), 1);
            assert_eq!((got[0].request_count, got[0].input_tokens), (4, 60));
            assert_eq!(got[0].removed_request_count, Some(0));
            remove_agent_scratch(&[&early, &later]);
        }
    }
}

/// [money] The observed shape of a same-session copy: a later path in another
/// folder copies the prefix of a settled earlier path, its first own turn
/// before the copy proof cutoff, written by an unlisted version. No holder
/// can prove that prefix, so it counts, flagged. Off the page the earlier
/// path is a redundant twin and the copy is sent alone, each request once;
/// read on one page the two paths sum, as before this change.
#[test]
fn e2_settled_twin_in_another_folder_keeps_its_earlier_outcome() {
    let earlier = root_file("settled-twin-earlier");
    let copy = root_file("settled-twin-copy");
    let unlisted = |value: Value| versioned(value, "2.1.222");
    let history = vec![unlisted(line("a", &at(1), 10))];
    let mut resumed = history.clone();
    resumed.push(unlisted(line("b", &at(101), 20)));
    for (path, lines) in [(&earlier, &history), (&copy, &resumed)] {
        let text = lines.iter().map(|line| line.to_string() + "\n");
        fs::write(path, text.collect::<String>()).unwrap();
    }
    let mut index = ScanIndex::default();
    index.files.insert(local_index_key(&earlier), entry());
    index.files.insert(local_index_key(&copy), entry());
    let birth = t0() + 100_000_000_000;
    stage_twins(&mut index, &[(&earlier, t0()), (&copy, birth)]);
    // (earlier path on the page, published requests, sent as redundant)
    for (co_paged, requests, redundant) in [(false, 2, 1), (true, 3, 0)] {
        let case = format!("co-paged {co_paged}");
        let item = parse(&copy, Some(birth), &index, &resumed);
        assert_eq!(fold(&item).entity.removed_requests, 0, "{case}");
        assert_eq!(fold(&item).entity.totals().1, 2, "{case}");
        assert!(fold(&item).disclosed > 0, "{case}: flagged");
        let mut page = vec![item];
        if co_paged {
            page.insert(0, parse(&earlier, Some(t0()), &index, &history));
        }
        take_diag();
        let got = publish(page, None, TelemetryRead::Loaded, &index);
        let diag = take_diag();
        assert_eq!(got.len(), 1, "{case}: one body");
        assert_eq!(got[0].request_count, requests, "{case}");
        let count = |key: &str| diag.get(key).copied().unwrap_or(0);
        assert_eq!(count("held_absent_twin"), 0, "{case}: never held");
        assert_eq!(count("twin_redundant"), redundant, "{case}");
    }
    cleanup(&[&earlier, &copy]);
}

/// [money] A redundant all-copy path twin off the page leaves the original's
/// body and placement; diverged absent twins retain their hold and co-read
/// release.
#[test]
fn e2_absent_subagent_twin_holds_its_session() {
    // Publication runs with the gate on, so the parse does too: dark
    // keeps no grain map to publish.
    {
        let early = agent_file("absent-sub-early");
        let later = agent_file("absent-sub-later");
        let mut index = ScanIndex::default();
        let write = |path: &Path, lines: &[Value]| {
            fs::write(
                path,
                lines
                    .iter()
                    .map(|line| line.to_string() + "\n")
                    .collect::<String>(),
            )
            .unwrap();
        };
        let longer = root_file("redundant-original");
        let shorter_path = root_file("redundant-copy");
        // The longer original contains a mid-session organization switch; the
        // later-born path is only a prefix, with optional request-free exit lines.
        let prefix = vec![org_marker(ORG_A), line("a", &at(1), 10)];
        let mut full = prefix.clone();
        full.extend([switch_context(), org_marker(ORG_B), line("b", &at(2), 20)]);
        write(&longer, &full);
        write(&shorter_path, &prefix);
        index.files.insert(local_index_key(&longer), entry());
        index.files.insert(local_index_key(&shorter_path), entry());
        stage_twins(
            &mut index,
            &[(&longer, t0()), (&shorter_path, t0() + 60_000_000_000)],
        );
        // An all-copy same-session twin has no request-id proof: read on a
        // page, its prefix counts again, disclosed.
        let copy = parse(&shorter_path, Some(t0() + 60_000_000_000), &index, &prefix);
        assert_eq!(fold(&copy).entity.totals().1, 1);
        assert_eq!(fold(&copy).entity.removed_requests, 0);
        assert!(fold(&copy).disclosed > 0);
        // Off the page, the redundant copy leaves the original's body.
        let original = parse(&longer, Some(t0()), &index, &full);
        let expected = tag_owned(vec![original], &index);
        assert_eq!(
            (expected[0].request_count, expected[0].input_tokens),
            (2, 30)
        );
        use crate::snapshots::sampled_scan::transition_fixture::{money_oracle, Mode, RouteResult};
        let route = |items: &[SnapshotItem]| {
            let mut request = crate::snapshots::tests::valid_v6_batch_request();
            request.snapshots = items.to_vec();
            RouteResult::emitted(
                Mode::Ram,
                SnapshotSource::ClaudeCode,
                vec![serde_json::to_vec(&request).unwrap()],
                items,
            )
        };
        let cold = route(&expected);
        for proof in 0..5 {
            let mut shorter = prefix.clone();
            if proof == 1 {
                // The observed exit lines: no request id and no usage.
                shorter.extend([
                    json!({"type":"mode"}),
                    json!({"type":"last-prompt"}),
                    json!({"type":"cost-state"}),
                ]);
            }
            if proof == 2 {
                // A suffix row with usage is not request-free.
                shorter.push(line("c", &at(3), 5));
            }
            write(&shorter_path, &shorter);
            if proof == 3 {
                use crate::snapshots::claude_request_census::{
                    ClaudeRequestCensusRecord, ClaudeRequestCensusShape,
                };
                let fingerprint = "a".repeat(64);
                let metadata = fs::metadata(&shorter_path).unwrap();
                let key = local_index_key(&shorter_path);
                let entry = index.files.get_mut(&key).unwrap();
                entry.source_file_fingerprint = fingerprint.clone();
                entry.size_bytes = metadata.len();
                entry.modified_unix_seconds =
                    crate::snapshots::unix_seconds(metadata.modified().unwrap()).unwrap();
                let record = ClaudeRequestCensusRecord::synthetic_for_test(
                    &fingerprint,
                    1,
                    ClaudeRequestCensusShape::Exact,
                    vec![claude_request_hash("a")],
                );
                index
                    .claude_request_census_mut_for_test()
                    .insert_for_test(&key, record);
            }
            // The observed longer copy at the later-born path: no other
            // session's file holds its requests, so they still count.
            let mut case_full = full.clone();
            let birth = if proof == 4 {
                for value in &mut case_full {
                    if value["type"] == "assistant" {
                        value["version"] = json!("2.0.0");
                    }
                }
                write(&longer, &case_full);
                write(&shorter_path, &case_full[..prefix.len()]);
                index = ScanIndex::default();
                parse_and_remember(&shorter_path, t0(), &mut index, &case_full[..prefix.len()]);
                parse_and_remember(&longer, t0() + 60_000_000_000, &mut index, &case_full);
                t0() + 60_000_000_000
            } else {
                t0()
            };
            let mut items = vec![parse(&longer, Some(birth), &index, &case_full)];
            let mut reasons = BTreeMap::new();
            let withheld = finish_page(
                &mut items,
                &index,
                TelemetryRead::Loaded,
                &mut reasons,
                &Default::default(),
            );
            if proof == 2 {
                assert_eq!(withheld.len(), 1, "the absent twin stays held");
                assert_eq!(reasons.get("absent_twin"), Some(&1));
                continue;
            }
            assert!(withheld.is_empty());
            assert!(reasons.is_empty());
            let actual = tag_owned(
                vec![parse(&longer, Some(birth), &index, &case_full)],
                &index,
            );
            assert_eq!((actual[0].request_count, actual[0].input_tokens), (2, 30));
            money_oracle::assert_placement_equivalent(&cold, &route(&actual));
        }
        cleanup(&[&longer, &shorter_path]);
        // Diverged twins have disjoint requests and must still co-read.
        index = ScanIndex::default();
        write(&early, &[sub_line("a", 1, 10)]);
        write(&later, &[sub_line("b", 61, 20)]);
        let first = parse_and_remember(&early, t0(), &mut index, &[sub_line("a", 1, 10)]);
        let page = |index: &ScanIndex| {
            parse(
                &later,
                Some(t0() + 60_000_000_000),
                index,
                &[sub_line("b", 61, 20)],
            )
        };
        let second = page(&index);
        remember_birth(&mut index, &later, fold(&second));
        index.files.insert(local_index_key(&later), entry());
        let session = second.source_session_id.clone();
        assert_eq!(session, format!("{ROOT}_agent-abc"));
        // The earlier path is indexed and on disk but not on this page.
        let mut items = vec![page(&index)];
        let mut reasons = BTreeMap::new();
        let withheld = finish_page(
            &mut items,
            &index,
            TelemetryRead::Loaded,
            &mut reasons,
            &Default::default(),
        );
        assert_eq!(withheld, BTreeSet::from([session]));
        assert_eq!(
            reasons,
            BTreeMap::from([
                ("absent_twin", 1),
                ("known_twin_paths", 2),
                ("staged_twin_paths", 1),
                ("queued_family_deferred_families", 0),
            ])
        );
        reasons.clear();
        // Both paths on the page: one body, nothing withheld.
        let mut items = vec![first, page(&index)];
        let withheld = finish_page(
            &mut items,
            &index,
            TelemetryRead::Loaded,
            &mut reasons,
            &Default::default(),
        );
        assert!(withheld.is_empty());
        assert!(reasons.is_empty());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].request_count, 2);

        // Two deferred root twins and two held members of ONE family:
        // count the family once and count all four known native paths.
        let root_early = root_file("absent-root-early");
        let root_later = root_file("absent-root-later");
        write(&root_early, &[line("root-a", &at(1), 30)]);
        write(&root_later, &[line("root-b", &at(2), 40)]);
        let root_first =
            parse_and_remember(&root_early, t0(), &mut index, &[line("root-a", &at(1), 30)]);
        let root_second =
            parse_and_remember(&root_later, t0(), &mut index, &[line("root-b", &at(2), 40)]);
        let mut traversal = queued_traversal(
            &[root_early.parent().unwrap().join(ROOT).join("subagents")],
            &[],
        )
        .traversal
        .unwrap();
        let mut selected = [&root_early, &root_later]
            .into_iter()
            .map(|path| serde_json::from_value(json!({"scan_root":"/", "path":path})).unwrap())
            .collect();
        let deferred = defer_roots_of_queued_families(&mut selected, &mut traversal);
        assert_eq!(deferred.len(), 2);
        assert!(selected.is_empty());
        reasons.clear();
        let mut items = vec![root_second.clone(), page(&index)];
        let withheld = finish_page(
            &mut items,
            &index,
            TelemetryRead::Loaded,
            &mut reasons,
            &deferred,
        );
        assert_eq!(withheld.len(), 2);
        assert_eq!(
            reasons,
            BTreeMap::from([
                ("absent_twin", 2),
                ("known_twin_paths", 4),
                ("staged_twin_paths", 2),
                ("queued_family_deferred_families", 1),
            ])
        );
        assert_eq!(items.iter().map(|i| i.request_count).sum::<u64>(), 2);
        reasons.clear();
        let mut items = vec![
            root_first,
            root_second,
            parse(&early, Some(t0()), &index, &[sub_line("a", 1, 10)]),
            page(&index),
        ];
        assert!(finish_page(
            &mut items,
            &index,
            TelemetryRead::Loaded,
            &mut reasons,
            &Default::default()
        )
        .is_empty());
        assert!(reasons.is_empty());
        assert_eq!(items.iter().map(|i| i.request_count).sum::<u64>(), 4);
        cleanup(&[&root_early, &root_later]);
        remove_agent_scratch(&[&early, &later]);
    }
}

#[test]
fn e2_twin_index_spells_root_and_subagent_members_once() {
    let root_a = root_file("groups-a");
    let root_b = root_file("groups-b");
    let agent_a = agent_file("groups-c");
    let agent_b = agent_file("groups-d");
    let solo = scratch("groups-e")
        .join(ROOT)
        .join("subagents/agent-solo.jsonl");
    fs::create_dir_all(solo.parent().unwrap()).unwrap();
    fs::write(&solo, b"fixture\n").unwrap();
    let mut index = ScanIndex::default();
    for path in [&root_a, &root_b, &agent_a, &agent_b, &solo] {
        index.files.insert(local_index_key(path), entry());
    }
    let groups =
        crate::snapshots::claude_history_upgrade::claude_path_twin_groups(&index, &BTreeSet::new());
    let sub = format!("{ROOT}_agent-abc");
    assert_eq!(
        groups.keys().cloned().collect::<Vec<_>>(),
        vec![ROOT.to_owned(), sub.clone()]
    );
    for path in [&root_a, &root_b, &agent_a, &agent_b] {
        let member = session_member(path).unwrap();
        assert_eq!(groups[member.as_ref()].len(), 2, "one spelling per member");
    }
    assert!(!groups.contains_key(session_member(&solo).unwrap().as_ref()));
    assert_eq!(
        selected_twin_roots([agent_a.as_path(), solo.as_path()].into_iter(), &groups),
        BTreeSet::from([ROOT.to_owned()])
    );
    let twins = std::cell::OnceCell::new();
    let context = ReadContext {
        index: &index,
        path: &agent_b,
        twins: &twins,
    };
    assert!(context.indexed(&sub, location_key(&local_index_key(&agent_a))));
    assert!(!context.indexed(
        session_member(&solo).unwrap().as_ref(),
        location_key(&local_index_key(&solo))
    ));
    assert!(
        twins
            .get()
            .unwrap()
            .contains_key(session_member(&agent_b).unwrap().as_ref()),
        "the page index is built once"
    );
    // A page member keeps its single known path (a new copy's original),
    // which is never a twin group for selection or the absent-twin hold.
    let solo_member = session_member(&solo).unwrap().into_owned();
    let page = crate::snapshots::claude_history_upgrade::claude_path_twin_groups(
        &index,
        &BTreeSet::from([solo_member.clone()]),
    );
    assert_eq!(page[&solo_member].len(), 1);
    assert_eq!(
        selected_twin_roots([solo.as_path()].into_iter(), &page),
        BTreeSet::new()
    );
    let fresh = scratch("groups-f")
        .join(ROOT)
        .join("subagents/agent-solo.jsonl");
    let context = ReadContext {
        index: &index,
        path: &fresh,
        twins: &Default::default(),
    };
    assert!(
        context.indexed(&solo_member, location_key(&local_index_key(&solo))),
        "an unindexed copy finds its member's only indexed path"
    );
    let _ = fs::remove_dir_all(fresh.ancestors().nth(3).unwrap());
    cleanup(&[&root_a, &root_b]);
    remove_agent_scratch(&[&agent_a, &agent_b, &solo]);
}

/// The sidecar fingerprint rule before streamed hashing: hash the blanked clone's JSON
/// and compare the formatted string.
fn reference_fingerprint_ok<T: serde::Serialize + Clone>(
    row: &T,
    fingerprint: &str,
    blank: impl FnOnce(&mut T),
) -> bool {
    let mut canonical = row.clone();
    blank(&mut canonical);
    format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(&canonical).unwrap())
    ) == fingerprint
}

#[test]
fn e2_fingerprint_check_matches_the_blanked_copy_rule_on_every_shape() {
    use crate::snapshots::{
        claude_api_evidence_fingerprint_is_valid, claude_trace_evidence_fingerprint_is_valid,
    };
    let valid = row("req-a", 1, 10);
    let mut apis = vec![valid.clone(), identity_api_row("req-b", 2, 10, "org")];
    let mut tampered = valid.clone();
    tampered.input_tokens += 1;
    apis.push(tampered);
    let mut upper = valid.clone();
    upper.fingerprint = upper
        .fingerprint
        .to_uppercase()
        .replace("SHA256:", "sha256:");
    apis.push(upper);
    let mut short = valid.clone();
    short.fingerprint.pop();
    apis.push(short);
    let mut bare = valid.clone();
    bare.fingerprint = bare.fingerprint.replace("sha256:", "");
    apis.push(bare);
    // JSON escapes in the two leading fields must not shift the blanked value.
    let mut escaped = valid.clone();
    escaped.capture_revision = "claude_api_request:v2\"\\\u{1}".into();
    apis.push(refingerprint(escaped.clone()));
    escaped.fingerprint = "sha256:\"\\".into();
    apis.push(escaped);
    let mut empty = valid.clone();
    empty.fingerprint.clear();
    apis.push(empty);
    let mut expected = Vec::new();
    for api in &apis {
        let want = reference_fingerprint_ok(api, &api.fingerprint, |r| r.fingerprint.clear());
        expected.push(want);
        assert_eq!(
            claude_api_evidence_fingerprint_is_valid(api),
            want,
            "{api:?}"
        );
    }
    assert_eq!(
        expected,
        [true, true, false, false, false, false, true, false, false]
    );
    let trace = complete_trace_row(ROOT, "req-a", "7");
    let mut traces = vec![trace.clone()];
    let mut moved = trace.clone();
    moved.agent_id = "8".into();
    traces.push(moved);
    let mut quoted = trace;
    quoted.capture_revision = "\"".into();
    traces.push(quoted);
    for trace in &traces {
        let want = reference_fingerprint_ok(trace, &trace.fingerprint, |r| r.fingerprint.clear());
        assert_eq!(claude_trace_evidence_fingerprint_is_valid(trace), want);
    }
    // A trace row keeps its first outcome, which is never serialized, ignored
    // by `==`, and cleared on Clone and on decode.
    let fresh = complete_trace_row(ROOT, "req-a", "7");
    let bytes = serde_json::to_vec(&fresh).unwrap();
    let checked = fresh.clone();
    assert!(claude_trace_evidence_fingerprint_is_valid(&checked));
    assert!(claude_trace_evidence_fingerprint_is_valid(&checked));
    assert!(checked
        .fingerprint_check
        .get_or_check(|| unreachable!("the valid outcome is kept")));
    assert_eq!(serde_json::to_vec(&checked).unwrap(), bytes);
    assert_eq!(checked, fresh);
    let mut moved = checked.clone();
    moved.agent_id = "8".into();
    assert!(!claude_trace_evidence_fingerprint_is_valid(&moved));
    let mut tampered = fresh.clone();
    tampered.request_id = "req-b".into();
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    let unchecked = tampered.clone();
    assert!(!claude_trace_evidence_fingerprint_is_valid(&tampered));
    assert!(!claude_trace_evidence_fingerprint_is_valid(&tampered));
    assert!(!tampered
        .fingerprint_check
        .get_or_check(|| unreachable!("the invalid outcome is kept")));
    assert_eq!(serde_json::to_vec(&tampered).unwrap(), tampered_bytes);
    assert_eq!(tampered, unchecked);
    let decoded: crate::claude_local_otel::ClaudeTraceOwnershipEvidence =
        serde_json::from_slice(&serde_json::to_vec(&checked).unwrap()).unwrap();
    let mut ran = false;
    assert!(decoded.fingerprint_check.get_or_check(|| {
        ran = true;
        true
    }));
    assert!(ran, "a decoded row starts with an empty memo");
}

#[test]
fn e2_identity_incomplete_clock_survives_discarded_twin_in_both_orders() {
    {
        for reverse in [false, true] {
            let path_a = root_file("identity-clock-twin-a");
            let path_b = root_file("identity-clock-twin-b");
            let index = ScanIndex::default();
            let a = parse(
                &path_a,
                Some(t0()),
                &index,
                &[org_marker(ORG_A), line("a", &at(1), 10)],
            );
            let mut b = parse(
                &path_b,
                Some(t0()),
                &index,
                &[org_marker(ORG_B), line("b", &at(2), 20)],
            );
            b.claude_usage_occurrences
                .get_mut("b")
                .unwrap()
                .event_clock_complete = false;
            let items = tag_owned(if reverse { vec![b, a] } else { vec![a, b] }, &index);
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].request_count, 2);
            let display = items[0].claude_account_display.as_deref().unwrap();
            assert_eq!(display.current.status, "unknown");
            assert_eq!(
                display.current.unknown_reason.as_deref(),
                Some("request_order_unavailable")
            );
            cleanup(&[&path_a, &path_b]);
        }
    };
}

/// [regress] retained growth identity failure cannot suppress another sessions request.
#[test]
fn retained_growth_identity_failure_cannot_suppress_another_sessions_request() {
    use crate::snapshots::claude_request_census::{
        invalidate_claude_request_census, ClaudeRequestBirth, ClaudeRequestCensusRecord,
        ClaudeRequestCensusShape,
    };
    use std::os::unix::fs::MetadataExt;
    {
        for held in [false, true] {
            let scratch = crate::test_scratch::ScratchDir::canonical("growth-identity-copy");
            let root = scratch.join("sources");
            fs::create_dir_all(&root).unwrap();
            let path = root.join(format!("{ROOT}.jsonl"));
            fs::write(&path, b"{\"requestId\":\"old\"}\n").unwrap();
            let metadata = fs::metadata(&path).unwrap();
            let modified = crate::snapshots::unix_seconds(metadata.modified().unwrap()).unwrap();
            let key = local_index_key(&path);
            let mut index = ScanIndex::default();
            let fingerprint = "a".repeat(64);
            index.files.insert(
                key.clone(),
                serde_json::from_value(json!({
                    "size_bytes":metadata.len(), "modified_unix_seconds":modified,
                    "source_file_fingerprint":fingerprint,
                    "scan_identity_version":crate::snapshots::LOCAL_SCAN_INDEX_IDENTITY_VERSION,
                }))
                .unwrap(),
            );
            index.claude_request_census.insert_for_test(
                &key,
                ClaudeRequestCensusRecord::synthetic_for_test(
                    &fingerprint,
                    modified,
                    ClaudeRequestCensusShape::Exact,
                    vec![claude_request_hash("old")],
                )
                .with_modified_for_test(Some(modified))
                .with_birth_for_test(Some(ClaudeRequestBirth {
                    unix_seconds: modified,
                    device: metadata.dev(),
                    inode: metadata.ino(),
                })),
            );
            index
                .claude_money_birth_store
                .record_observation(ROOT, &key, t0());
            index.v2_mut().growth_retention.insert(
                key.clone(),
                serde_json::from_value(json!({
                    "predecessor_size":1,
                }))
                .unwrap(),
            );
            let parent = scratch.join("snapshots/destinations").join("a".repeat(64));
            fs::create_dir_all(&parent).unwrap();
            let index_path = parent.join("claude_code-identity-scan-index.json");
            let mut index = crate::snapshots::publish_state_v2_for_test(&index, &index_path);
            assert!(crate::snapshots::sampled_audit::growth_active(&index));
            assert!(index.v2().growth_retention.contains_key(&key));
            let debt = index.v2().growth_retention.clone();
            let replacement = root.join("replacement");
            fs::write(&replacement, b"{\"requestId\":\"new\"}\n").unwrap();
            fs::File::options()
                .write(true)
                .open(&replacement)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(metadata.modified().unwrap()))
                .unwrap();
            fs::rename(&replacement, &path).unwrap();
            let replaced = fs::metadata(&path).unwrap();
            assert_eq!(replaced.len(), metadata.len());
            assert_eq!(
                crate::snapshots::unix_seconds(replaced.modified().unwrap()),
                Some(modified)
            );
            assert_ne!(replaced.ino(), metadata.ino());
            let stale = index.claude_request_census.get(&key).unwrap();
            assert_eq!(
                scan_evidence(&index, &key, stale),
                Evidence::Current,
                "same-length/same-second replacement reproduces the false proof premise"
            );
            assert!(stale.clone().with_unverified_for_test(true).proves_scan());
            let other = "b0000000-0000-4000-8000-00000000000b";
            let copy_path = root.join(format!("{other}.jsonl"));
            fs::write(&copy_path, b"synthetic copy\n").unwrap();
            let mut response = line("old", &at(1), 10);
            response["sessionId"] = json!(other);
            let parse_copy = |index: &ScanIndex| {
                parse(
                    &copy_path,
                    Some(t0() + 60_000_000_000),
                    index,
                    std::slice::from_ref(&response),
                )
            };
            crate::snapshots::e2_pipeline_scan_fixture::origin_accepted_for_test(&mut index, &key);
            crate::snapshots::e2_pipeline_scan_fixture::accepted_origin_hashes_for_test(
                &mut index,
                &key,
                ROOT,
                &[claude_request_hash("old")],
            );
            assert_eq!(
                fold(&parse_copy(&index)).entity.removed_requests,
                1,
                "stale census would suppress this other session"
            );
            if held {
                let candidate = crate::snapshots::CandidateFile {
                    physical_identity: Some([replaced.dev(), replaced.ino()]),
                    scan_root: root.clone(),
                    path: path.clone(),
                    size_bytes: replaced.len(),
                    modified_unix_seconds: modified,
                    modified_unix_nanos: 0,
                    source_file_fingerprint: fingerprint.clone(),
                    legacy_source_file_fingerprint: String::new(),
                    legacy_config_reconciliation_required: false,
                    opened_object_identity: String::new(),
                    fingerprint_changed_nanos: 0,
                    fingerprint_birth_nanos: 0,
                    withheld_content_stamp: None,
                };
                invalidate_claude_request_census(&mut index, &candidate.path);
            } else {
                // Same invalidation used by the native reader on failed
                // scope/object revalidation; the old file entry stays put.
                invalidate_claude_request_census(&mut index, &path);
            }
            assert_eq!(
                index.v2().growth_retention,
                debt,
                "scheduling obligation survives"
            );
            assert!(index.claude_request_census.get(&key).is_none());
            let stub = index
                .claude_request_census
                .storage_records()
                .get(&key)
                .unwrap();
            assert!(!stub.proves_scan());
            assert_eq!(scan_evidence(&index, &key, stub), Evidence::None);
            let copy = parse_copy(&index);
            assert!(!fold(&copy).entity.held);
            assert_eq!(
                fold(&copy).entity.removed_requests,
                0,
                "decide_holders cannot use stale ids"
            );
            assert_eq!(fold(&copy).entity.totals().1, 1);
        }
    }
}

#[path = "e2_subagent_twin_tests.rs"]
mod subagent_twin_tests;

#[path = "e2_subagent_twin_tail_tests.rs"]
mod subagent_twin_tail_tests;

/// Observations for the context reader's synthetic cache fixtures.
pub(crate) mod cache_oracle {
    use super::*;
    use crate::snapshots::{claude_response_key, ClaudeResolveFailure};

    type Slots = Vec<(String, Vec<usize>)>;

    /// Keep fixture ordinals (including keyless occurrences) through resolution.
    pub(crate) fn resolve(lines: &[Value]) -> (Slots, usize) {
        let mut acc = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
        let mut ordinals = BTreeMap::<String, Vec<usize>>::new();
        for (i, line) in lines.iter().enumerate() {
            let before = acc.claude_response_record_count;
            let key = claude_response_key(line, acc.claude_response_sequence);
            apply_claude_code_line(line, &mut acc);
            if acc.claude_response_record_count > before {
                ordinals.entry(key).or_default().push(i);
            }
        }
        let book = acc.claude_responses.clone();
        let keys: Vec<_> = book.slot_keys().into_iter().map(str::to_owned).collect();
        acc.finalize_claude_responses();
        let (responses, selectors) = book.into_parts();
        let mut conflicts = 0;
        let mut resolved = Vec::new();
        for response in responses {
            match response.resolve_classified(&selectors) {
                Ok(r) => {
                    let key = &keys[r.sequence as usize];
                    resolved.push((key.to_owned(), ordinals.remove(key).unwrap()));
                }
                Err(ClaudeResolveFailure::Conflict) => conflicts += 1,
                Err(ClaudeResolveFailure::Decode) => panic!("unreadable fixture"),
            }
        }
        (resolved, conflicts)
    }

    pub(crate) fn change(seconds: i64) -> Value {
        let mut v = line("shared", &at(seconds), 10);
        v["message"]["diagnostics"]["cache_miss_reason"] = json!({
            "type":"tools_changed","cache_missed_input_tokens":10
        });
        v
    }

    pub(crate) fn birth() -> i64 {
        (t0() / 1_000_000_000) as i64
    }

    // Kept, removed, held after the page decision.
    type Decision = (u64, u64, bool);
    fn decisions(mut items: Vec<SnapshotItem>, index: &ScanIndex) -> Vec<Decision> {
        decide_page_copies(&mut items, index);
        items
            .iter()
            .map(|item| {
                let e = &fold(item).entity;
                (e.totals().1, e.removed_requests, e.held)
            })
            .collect()
    }

    pub(crate) fn prefix(lines: &[Value], proved: bool) -> Decision {
        let path = root_file("cache-prefix");
        let mut index = ScanIndex::default();
        if proved {
            hold_in_folder(&mut index, &path, &["shared"]);
        }
        let items = read_items(&path, Some(t0()), &index, lines);
        let result = decisions(items, &index);
        cleanup(&[&path]);
        assert_eq!(result.len(), 1);
        result[0]
    }

    pub(crate) fn twins(a: &[Value], b: &[Value], child: bool) -> Vec<Decision> {
        let first = root_file("cache-first");
        let second = if child {
            let path = first
                .parent()
                .unwrap()
                .join(ROOT)
                .join("subagents/agent-abc.jsonl");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"fixture\n").unwrap();
            path
        } else {
            root_file("cache-twin")
        };
        let index = ScanIndex::default();
        let mut items = read_items(&first, Some(t0()), &index, a);
        items.extend(read_items(&second, Some(t0() + 1_000_000_000), &index, b));
        let result = decisions(items, &index);
        if child {
            cleanup(&[&first]);
        } else {
            cleanup(&[&first, &second]);
        }
        result
    }
}
