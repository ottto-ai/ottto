//! Uploads of long cache lists, past the server's per-session cache bounds,
//! and accepted-state budget regressions.
//! No fixture content comes from a provider account.
use crate::snapshots::cache_observations::{Operation, MAX_OPERATIONS, MAX_ROWS, MAX_STATE_BYTES};
use crate::snapshots::*;

fn request(name: &str, read: u64, second: i64) -> OwnedRequest {
    let start = OffsetDateTime::parse("2026-09-30T10:00:00Z", &Rfc3339).unwrap();
    OwnedRequest {
        slot: RequestSlot {
            request_ref: name.into(),
            occurred_at: (start + time::Duration::seconds(second))
                .format(&Rfc3339)
                .unwrap(),
            model: Some("m".into()),
            prompt_tokens: Some(100_000),
            cache_read_tokens: Some(read),
            ..Default::default()
        },
        ordering: "sequential".into(),
        compaction_before: false,
        configuration_changed: false,
        configuration_witness: None,
        idle_seconds: None,
    }
}

/// Warm and cold requests alternate, so every cold request is one break.
fn session(prefix: &str, breaks: usize) -> Vec<OwnedRequest> {
    let mut requests = vec![request(&format!("{prefix}warm_0"), 90_000, 0)];
    for index in 0..breaks {
        let second = 2 * index as i64;
        requests.push(request(&format!("{prefix}cold_{index}"), 0, second + 1));
        requests.push(request(
            &format!("{prefix}warm_{}", index + 1),
            90_000,
            second + 2,
        ));
    }
    requests
}

fn colds(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|index| format!("cold_{index}")).collect()
}

fn upserted(wire: &CacheObservations) -> Vec<String> {
    wire.operations
        .iter()
        .filter_map(|operation| match operation {
            Operation::Upsert { observation } => Some(observation.affected_request_ref.clone()),
            Operation::Retract { .. } => None,
        })
        .collect()
}

fn retracted(wire: &CacheObservations) -> usize {
    wire.operations
        .iter()
        .filter(|operation| matches!(operation, Operation::Retract { .. }))
        .count()
}

/// The upload step for one pass, given the accepted state of the last one.
fn upload(requests: &[OwnedRequest], prior: Option<&Value>) -> (CacheObservations, Value) {
    let mut item = crate::snapshots::tests::sample_session_artifact_item();
    item.cache_observations = Some(cache_wire("s", requests, true));
    prepare_cache_observations(&mut item, prior);
    let wire = item.cache_observations.unwrap();
    assert!(wire.validate());
    assert!(cache_state_within_limits(
        item.cache_observations_state.as_ref().unwrap()
    ));
    (wire, item.cache_observations_state.unwrap())
}

/// The accepted state a session with `breaks` breaks settles to.
pub(crate) fn settled_state(breaks: usize) -> Value {
    settle(&session("", breaks), None)
}

/// Upload passes until the accepted state stops changing.
fn settle(requests: &[OwnedRequest], mut prior: Option<Value>) -> Value {
    loop {
        let (wire, state) = upload(requests, prior.as_ref());
        assert_eq!(retracted(&wire), 0);
        if prior.as_ref() == Some(&state) {
            return state;
        }
        prior = Some(state);
    }
}

/// [behaviour] The detector keeps every break. One upload sends them all,
/// up to the server's per-session state bound, past which the count is exact.
#[test]
fn long_session_uploads_every_break_in_one_upload_with_exact_omitted_count() {
    // A list sent whole, one past it, longer ones, the per-session row bound
    // and one past it.
    for breaks in [64, 65, 210, MAX_ROWS, MAX_ROWS + 1] {
        let requests = session("", breaks);
        let wire = cache_wire("s", &requests, true);
        assert_eq!(upserted(&wire), colds(0..breaks), "{breaks}");
        assert_eq!(wire.coverage, "complete", "{breaks}");
        let (sent, state) = upload(&requests, None);
        assert_eq!(sent.operations.len(), breaks.min(MAX_ROWS), "{breaks}");
        let left_out = (breaks > MAX_ROWS).then_some(1);
        assert_eq!(sent.omitted_observation_count, left_out, "{breaks}");
        assert_eq!(settle(&requests, None), state, "one upload settles");
        let rows = state["observations"].as_array().unwrap();
        let omitted = state["omitted_observation_count"].as_u64().unwrap_or(0);
        assert_eq!(
            rows.len() as u64 + omitted,
            breaks as u64,
            "every break is either accepted or counted"
        );
        let mut refs = rows
            .iter()
            .map(|row| row["affected_request_ref"].as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        refs.sort_by_key(|name| name["cold_".len()..].parse::<usize>().unwrap());
        assert_eq!(refs, colds(0..rows.len()), "earliest breaks first");
        assert_eq!(rows.len(), breaks.min(MAX_ROWS), "{breaks}");
        let coverage = if breaks <= MAX_ROWS {
            "complete"
        } else {
            "partial"
        };
        assert_eq!(state["coverage"], coverage, "{breaks}");
    }
}

/// [money] A tool name with the shape of a key is left out of an upload. The
/// cache rows that go with it and the rows the server keeps stay the same, also
/// when the server holds a row of a request this Mac did not read.
#[test]
fn a_hidden_tool_name_changes_no_cache_row() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}IA{}", "AK", "7Q2M".repeat(4));
    let requests = session("", 2);
    let prior = settle(&session("", 3), None);
    let [plain, hidden] = ["Read", shaped.as_str()].map(|name| {
        let mut item = crate::snapshots::tests::sample_session_artifact_item();
        item.tool_usage = Some(vec![SnapshotActivityCount {
            name: name.to_string(),
            count: 3,
        }]);
        item.cache_observations = Some(cache_wire("s", &requests, true));
        item.cache_requests = requests.clone();
        apply_upload_policy(
            SnapshotSource::ClaudeCode,
            std::slice::from_mut(&mut item),
            SnapshotUploadPolicy::default(),
        );
        prepare_cache_observations(&mut item, Some(&prior));
        item
    });
    assert_eq!(plain.tool_usage.as_ref().unwrap()[0].name, "Read");
    let rows = hidden.tool_usage.as_ref().unwrap();
    assert!(rows[0].name != shaped && rows[0].count == 3);
    assert_eq!(hidden.cache_observations, plain.cache_observations);
    assert_eq!(hidden.cache_observations_state.as_ref(), Some(&prior));
    assert_eq!(plain.cache_observations_state.as_ref(), Some(&prior));
    let wire = hidden.cache_observations.as_ref().unwrap();
    assert_eq!((upserted(wire), retracted(wire)), (colds(0..2), 0));
}

#[test]
fn over_cap_duplicates_and_out_of_order_times_keep_session_order() {
    let requests = session("", 65);
    let expected = cache_wire("s", &requests, true);
    // A replayed request, adjacent or far back, is one request.
    let mut replayed = requests
        .iter()
        .flat_map(|request| [request.clone(), request.clone()])
        .collect::<Vec<_>>();
    replayed.push(requests[1].clone());
    assert_eq!(cache_wire("s", &replayed, true), expected);
    // A replay with different counters stays a lossy parse with no rows.
    let mut conflicting = requests.clone();
    let mut changed = requests[1].clone();
    changed.slot.output_tokens = Some(1);
    conflicting.push(changed);
    let lossy = cache_wire("s", &conflicting, true);
    assert!(lossy.operations.is_empty());
    assert_eq!(
        (lossy.coverage.as_str(), lossy.omitted_observation_count),
        ("partial", None)
    );
    // Clock order never reorders the session, and a backwards clock reports
    // no gap.
    let mut reversed = requests;
    let count = reversed.len() as i64;
    for (index, request) in reversed.iter_mut().enumerate() {
        request.slot.occurred_at = request_time(count - index as i64);
    }
    let wire = cache_wire("s", &reversed, true);
    assert_eq!(upserted(&wire), colds(0..65));
    assert_eq!(wire.omitted_observation_count, None);
    assert!(wire.operations.iter().all(|operation| matches!(
        operation,
        Operation::Upsert { observation } if observation.report_gap_seconds.is_none()
    )));
}

fn request_time(second: i64) -> String {
    request("t", 0, second).slot.occurred_at
}

#[test]
fn growing_session_uploads_match_full_uploads_without_retractions() {
    // Within the server's state bound: every break is accepted either way.
    let full = session("", 90);
    let fresh = settle(&full, None);
    assert_eq!(fresh["observations"].as_array().unwrap().len(), 90);
    assert_eq!(fresh["coverage"], "complete");
    // The daemon before this fix left an empty partial state for big sessions.
    let empty = json!({"schema_version":1,"observations":[],"coverage":"partial","omitted_observation_count":131});
    for start in [None, Some(empty)] {
        let mut prior = start;
        // 128 ends at row 64 awaiting its next request; 129 completes it.
        // 130 ends on the 65th break awaiting its next request.
        for length in [21, 127, 128, 129, 130, 131, 141, full.len()] {
            let (wire, state) = upload(&full[..length], prior.as_ref());
            assert_eq!(retracted(&wire), 0, "length {length}");
            let row_64 = state["observations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["affected_request_ref"] == "cold_63");
            if length == 127 {
                assert!(row_64.is_none());
            } else if length >= 128 {
                let row_64 = row_64.unwrap();
                assert_eq!(
                    row_64["event_id"],
                    cache_observations::event_id("s", "cold_63")
                );
                if length == 128 {
                    assert_eq!(row_64["status"], "awaiting_next");
                    assert!(row_64["immediate_next"].is_null());
                } else {
                    assert_eq!(row_64["status"], "complete");
                    assert_eq!(row_64["immediate_next"]["request_ref"], "warm_64");
                }
            }
            prior = Some(state);
        }
        assert_eq!(settle(&full, prior), fresh, "tail passes equal full reads");
    }
}

/// [behaviour] A session that sent the first rows of its list as a cut patch
/// sends the rest in one upload, and none of the rows the server holds.
#[test]
fn a_list_first_sent_cut_completes_in_one_upload() {
    let requests = session("", 210);
    let mut first = partial(first_patch(&requests));
    first.omitted_observation_count = Some(210 - MAX_OPERATIONS as u64);
    let prior = cache_state_from_patch(None, &first).unwrap();
    let (wire, state) = upload(&requests, Some(&prior));
    // A complete patch goes in event-id order.
    let (mut sent, mut rest) = (upserted(&wire), colds(MAX_OPERATIONS..210));
    sent.sort();
    rest.sort();
    assert_eq!(sent, rest);
    assert_eq!(retracted(&wire), 0);
    assert_eq!(
        (wire.coverage.as_str(), wire.omitted_observation_count),
        ("complete", None)
    );
    assert_eq!(state, upload(&requests, None).1);
    let (again, settled) = upload(&requests, Some(&state));
    assert!(again.operations.is_empty());
    assert_eq!(settled, state);
}

/// [behaviour] A full list still takes the last row's completion, and counts
/// the events after it.
#[test]
fn a_full_list_takes_a_changed_row_and_counts_the_rest() {
    let all = session("", MAX_ROWS + 5);
    // The last kept break still awaits its next request.
    let (_, prior) = upload(&all[..2 * MAX_ROWS], None);
    assert_eq!(prior["observations"].as_array().unwrap().len(), MAX_ROWS);
    let (wire, state) = upload(&all, Some(&prior));
    assert_eq!(upserted(&wire), colds(MAX_ROWS - 1..MAX_ROWS));
    assert_eq!(
        (wire.coverage.as_str(), wire.omitted_observation_count),
        ("partial", Some(5))
    );
    assert_eq!(state["observations"].as_array().unwrap().len(), MAX_ROWS);
}

/// [behaviour] A short list of wide rows sends only what the server lacks.
#[test]
fn a_short_wide_list_sends_only_the_rows_the_server_lacks() {
    let mut wide = cache_wire("s", &session("", 40), true);
    for op in &mut wide.operations {
        if let Operation::Upsert { observation } = op {
            **observation = large_row(observation.as_ref().clone(), 32);
        }
    }
    assert!(wide.validate() && !wide.goes_whole());
    let prepared = |prior: Option<&Value>| {
        let mut item = crate::snapshots::tests::sample_session_artifact_item();
        item.cache_observations = Some(wide.clone());
        prepare_cache_observations(&mut item, prior);
        (
            item.cache_observations.unwrap(),
            item.cache_observations_state.unwrap(),
        )
    };
    let (first, state) = prepared(None);
    assert_eq!(
        (first.operations.len(), first.coverage.as_str()),
        (40, "complete")
    );
    let (again, settled) = prepared(Some(&state));
    assert!(again.operations.is_empty());
    assert_eq!(settled, state);
}

#[test]
fn partial_never_retracts_prior_and_extra_prior_ids_make_count_unknown() {
    let (_, prior) = upload(&session("old_", 10), None);
    let (wire, state) = upload(&session("", MAX_ROWS + 1), Some(&prior));
    assert_eq!(wire.coverage, "partial");
    assert_eq!(retracted(&wire), 0);
    assert_eq!(wire.omitted_observation_count, None);
    assert_eq!(upserted(&wire), colds(0..MAX_ROWS - 10));
    assert_eq!(state["observations"].as_array().unwrap().len(), MAX_ROWS);
    for row in prior["observations"].as_array().unwrap() {
        assert!(state["observations"].as_array().unwrap().contains(row));
    }
}

fn large_row(
    mut row: cache_observations::Observation,
    conditions: usize,
) -> cache_observations::Observation {
    // All fields remain schema-valid: <=32 conditions of <=256 characters.
    row.supporting_conditions = vec!["x".repeat(256); conditions];
    row
}

fn rows(wire: &CacheObservations) -> Vec<cache_observations::Observation> {
    wire.operations
        .iter()
        .filter_map(|op| match op {
            Operation::Upsert { observation } => Some(observation.as_ref().clone()),
            _ => None,
        })
        .collect()
}

/// The rows a version that cut a patch at `MAX_OPERATIONS` sent first.
fn first_patch(requests: &[OwnedRequest]) -> Vec<cache_observations::Observation> {
    let mut rows = rows(&cache_wire("s", requests, true));
    rows.truncate(MAX_OPERATIONS);
    rows
}

fn partial(rows: Vec<cache_observations::Observation>) -> CacheObservations {
    CacheObservations {
        schema_version: 1,
        operations: rows
            .into_iter()
            .map(|row| Operation::Upsert {
                observation: Box::new(row),
            })
            .collect(),
        coverage: "partial".into(),
        omitted_observation_count: Some(1),
        full_replacement: false,
    }
}

fn encoded(state: &Value) -> usize {
    crate::canonical_json::canonicalize(state).unwrap().len()
}

/// Grow the state's condition strings, within the schema's 256 characters,
/// until it encodes to exactly `target` bytes.
fn pad_to(state: &mut Value, target: usize) {
    let mut remaining = target - encoded(state);
    for row in state["observations"].as_array_mut().unwrap() {
        for condition in row["supporting_conditions"].as_array_mut().unwrap() {
            let text = condition.as_str().unwrap();
            let add = remaining.min(256 - text.len());
            *condition = json!(format!("{text}{}", "x".repeat(add)));
            remaining -= add;
        }
    }
    assert_eq!(remaining, 0);
}

pub(crate) fn large_prior_and_replacement_fixture() -> (CacheObservations, Value) {
    let desired = first_patch(&session("", 65));
    // Place shrinking replacements last, so trimming first restores their larger
    // accepted versions. Unrelated accepted rows cannot be deleted under S3.
    let mut selected = desired[10..].to_vec();
    selected.extend_from_slice(&desired[..10]);
    let candidate = partial(selected);
    // The replaced rows hold one full condition, so padding skips them; the
    // unrelated rows take the padding.
    let mut old = desired[..10]
        .iter()
        .cloned()
        .map(|row| large_row(row, 1))
        .collect::<Vec<_>>();
    for mut row in rows(&cache_wire("s", &session("old_", 96), true)) {
        row.supporting_conditions = vec!["x".into(); 32];
        old.push(row);
    }
    let mut prior = cache_state_from_patch(None, &partial(old)).unwrap();
    // Padding unrelated rows moves prior and merge alike, so measure the
    // merge's growth once and place the cap halfway through it.
    let growth =
        encoded(&cache_state_from_patch(Some(&prior), &candidate).unwrap()) - encoded(&prior);
    pad_to(&mut prior, MAX_STATE_BYTES - growth / 2);
    (candidate, prior)
}

#[test]
fn large_accepted_prior_small_replacements_validate_actual_merge_after_every_trim() {
    let (candidate, prior) = large_prior_and_replacement_fixture();
    assert!(candidate.validate(), "small replacement patch itself fits");
    let merged = cache_state_from_patch(Some(&prior), &candidate).unwrap();
    assert!(
        !cache_state_within_limits(&merged),
        "but actual cumulative state does not"
    );
    let mut trimmed = candidate.clone();
    trimmed.operations.pop();
    assert!(
        encoded(&cache_state_from_patch(Some(&prior), &trimmed).unwrap()) > encoded(&merged),
        "discarding a shrinking replacement increases cumulative bytes"
    );
    let mut item = crate::snapshots::tests::sample_session_artifact_item();
    item.cache_observations = Some(candidate);
    prepare_cache_observations(&mut item, Some(&prior));
    let wire = item.cache_observations.unwrap();
    assert!(wire.validate());
    assert_eq!(retracted(&wire), 0);
    assert_eq!(wire.omitted_observation_count, None);
    let state = item.cache_observations_state.unwrap();
    assert!(cache_state_within_limits(&state));
    assert_eq!(state, cache_state_from_patch(Some(&prior), &wire).unwrap());
    for row in prior["observations"].as_array().unwrap() {
        assert!(state["observations"].as_array().unwrap().contains(row));
    }
}

/// What a receiver that keeps the rows that fit returns: each row is added to
/// the ones it holds if the list stays within the limits, else left out.
fn returned(rows: &[cache_observations::Observation]) -> Value {
    let mut kept = Vec::new();
    for row in rows {
        kept.push(row.clone());
        let mut list = partial(Vec::new());
        list.omitted_observation_count = None;
        list.operations = partial(kept.clone()).operations;
        if !cache_state_within_limits(&cache_state_from_patch(None, &list).unwrap()) {
            kept.pop();
        }
    }
    let mut list = partial(kept);
    list.omitted_observation_count = None;
    cache_state_from_echo(&cache_state_from_patch(None, &list).unwrap()).unwrap()
}

/// [behaviour] A list that never fits settles from the list the receiver
/// returned: one upload states how many rows are left out, and after it the
/// same session makes the same body. This holds for the row limit, for the
/// byte limit, and for a longer version of a row that no longer fits.
#[test]
fn a_returned_list_that_is_full_settles_after_one_upload() {
    let all = rows(&cache_wire("s", &session("", MAX_ROWS + 30), true));
    let large = all[..90]
        .iter()
        .map(|row| large_row(row.clone(), 32))
        .collect::<Vec<_>>();
    // The receiver holds later rows than the ones this file starts with.
    let mut by_rows = all[20..].to_vec();
    by_rows.extend_from_slice(&all[..20]);
    let mut by_bytes = large[10..].to_vec();
    by_bytes.extend_from_slice(&large[..10]);
    let mut older_version = vec![all[0].clone()];
    older_version.extend_from_slice(&large[1..]);
    for (label, desired, held) in [
        ("rows", &all, by_rows),
        ("bytes", &large, by_bytes),
        ("longer version", &large, older_version),
    ] {
        let returned = returned(&held);
        let kept = returned["observations"].as_array().unwrap().len();
        assert!(kept < desired.len(), "{label}");
        let project = |prior: &Value| {
            let mut item = crate::snapshots::tests::sample_session_artifact_item();
            let mut list = partial(desired.clone());
            (list.coverage, list.omitted_observation_count) = ("complete".into(), None);
            item.cache_observations = Some(list);
            prepare_cache_observations(&mut item, Some(prior));
            assert!(item.cache_observations.as_ref().unwrap().validate());
            item
        };
        let first = project(&returned);
        let state = first.cache_observations_state.as_ref().unwrap();
        assert!(
            first
                .cache_observations
                .as_ref()
                .unwrap()
                .operations
                .is_empty(),
            "{label}"
        );
        assert_eq!(state["observations"], returned["observations"], "{label}");
        assert_eq!(state["coverage"], "partial", "{label}");
        assert_eq!(
            state["omitted_observation_count"],
            json!(desired.len() - kept),
            "{label}"
        );
        let second = project(state);
        assert_eq!(
            second.cache_observations_state.as_ref(),
            Some(state),
            "{label}"
        );
        assert_eq!(
            snapshot_upload_body_witness(&second),
            snapshot_upload_body_witness(&first),
            "{label}"
        );
    }
}

#[test]
fn dropped_replacement_is_present_and_not_counted_as_omitted() {
    // Wide rows, more than the server's list keeps.
    let desired = rows(&cache_wire("s", &session("", 100), true));
    let prior = cache_state_from_patch(None, &partial(desired[..10].to_vec())).unwrap();
    let mut selected = desired[10..].to_vec();
    selected.extend_from_slice(&desired[..10]);
    let mut candidate = partial(selected);
    for op in &mut candidate.operations {
        if let Operation::Upsert { observation } = op {
            **observation = large_row(observation.as_ref().clone(), 32);
        }
    }
    let mut item = crate::snapshots::tests::sample_session_artifact_item();
    item.cache_observations = Some(candidate);
    prepare_cache_observations(&mut item, Some(&prior));
    let wire = item.cache_observations.unwrap();
    let state = item.cache_observations_state.unwrap();
    assert!(wire.validate() && cache_state_within_limits(&state));
    let present = state["observations"].as_array().unwrap().len();
    assert_eq!(wire.omitted_observation_count, Some(101 - present as u64));
    assert!(wire.operations.len() < 90, "rows are left out for the size");
}

#[test]
fn cumulative_row_cap_and_metadata_only_refusal_preserve_accepted_evidence() {
    let mut accepted = rows(&cache_wire("s", &session("old_", MAX_ROWS), true));
    // Use short witnesses so MAX_ROWS rows fit the byte budget independently.
    for row in &mut accepted {
        row.previous = None;
        row.immediate_next = None;
        row.status = "next_unavailable".into();
    }
    let prior = cache_state_from_patch(None, &partial(accepted)).unwrap();
    assert!(cache_state_within_limits(&prior));
    let (wire, state) = upload(&session("", 65), Some(&prior));
    assert!(wire.operations.is_empty());
    assert_eq!(wire.omitted_observation_count, None);
    assert_eq!(state["observations"], prior["observations"]);

    // An accepted prior exactly at the byte cap can fit partial/0 metadata,
    // while unknown omission (partial/null) needs three more bytes. Refuse the
    // cache member entirely rather than publishing a false exact count.
    let mut exact = cache_state_from_patch(
        None,
        &partial(rows(&cache_wire("s", &session("old_", 10), true))),
    )
    .unwrap();
    exact["omitted_observation_count"] = json!(0);
    // This fixture targets refusal, so the prior is a server-sized state rather
    // than a detector output. Spread schema-valid padding over many rows.
    let mut base = rows(&cache_wire("s", &session("old_", 96), true));
    for row in &mut base {
        row.supporting_conditions = vec!["x".into(); 32];
    }
    exact["observations"] = serde_json::to_value(base).unwrap();
    pad_to(&mut exact, MAX_STATE_BYTES);
    assert_eq!(encoded(&exact), MAX_STATE_BYTES);
    let mut item = crate::snapshots::tests::sample_session_artifact_item();
    item.cache_observations = Some(CacheObservations {
        schema_version: 1,
        operations: vec![],
        coverage: "partial".into(),
        omitted_observation_count: None,
        full_replacement: false,
    });
    prepare_cache_observations(&mut item, Some(&exact));
    assert!(item.cache_observations.is_none());
    assert!(item.cache_observations_state.is_none());
}

#[test]
fn a_long_complete_patch_keeps_rows_of_requests_outside_this_read() {
    let (_, prior) = upload(&session("old_", 10), None);
    let (wire, state) = upload(&session("", MAX_OPERATIONS + 1), Some(&prior));
    assert_eq!(wire.coverage, "complete");
    assert_eq!(wire.omitted_observation_count, None);
    assert_eq!(retracted(&wire), 0);
    assert_eq!(
        state["observations"].as_array().unwrap().len(),
        10 + MAX_OPERATIONS + 1
    );
}

#[test]
fn partial_retracted_status_is_not_a_deletion_backdoor() {
    let (mut wire, prior) = upload(&session("", 1), None);
    if let Operation::Upsert { observation } = &mut wire.operations[0] {
        observation.status = "retracted".into();
    }
    wire.coverage = "partial".into();
    let mut item = crate::snapshots::tests::sample_session_artifact_item();
    item.cache_observations = Some(wire);
    prepare_cache_observations(&mut item, Some(&prior));
    assert!(item.cache_observations.unwrap().operations.is_empty());
    assert_eq!(
        item.cache_observations_state.unwrap()["observations"],
        prior["observations"]
    );
}

#[test]
fn malformed_accepted_rows_refuse_complete_and_partial_cache_updates() {
    let candidate = cache_wire("s", &session("", 2), true);
    let valid = cache_state_from_patch(None, &candidate).unwrap();
    let mut malformed = valid.clone();
    // Keep the accepted ID but break a required field. Previously this row was
    // silently dropped, even when its raw size exceeded the cumulative budget.
    malformed["observations"][0]["affected"] = Value::Null;
    let mut oversized = malformed.clone();
    oversized["observations"][0]["supporting_conditions"] = json!(["x".repeat(MAX_STATE_BYTES)]);
    assert!(encoded(&oversized) > MAX_STATE_BYTES);
    let mut wrong_shape = valid.clone();
    wrong_shape["observations"] = Value::Null;
    for prior in [malformed, oversized, wrong_shape] {
        for coverage in ["complete", "partial"] {
            let mut patch = candidate.clone();
            patch.coverage = coverage.into();
            assert!(cache_state_from_patch(Some(&prior), &patch).is_none());
            let before = prior.clone();
            let mut item = crate::snapshots::tests::sample_session_artifact_item();
            item.cache_observations = Some(patch);
            // A previously projected state must be cleared on refusal too.
            item.cache_observations_state = Some(valid.clone());
            prepare_cache_observations(&mut item, Some(&prior));
            assert!(item.cache_observations.is_none());
            assert!(item.cache_observations_state.is_none());
            assert_eq!(prior, before);
        }
    }
}

#[test]
fn byte_trim_keeps_the_session_prefix_even_with_backwards_clocks() {
    let mut requests = session("", 100);
    let count = requests.len() as i64;
    for (index, request) in requests.iter_mut().enumerate() {
        request.slot.occurred_at = request_time(count - index as i64);
    }
    let candidate = cache_wire("s", &requests, true);
    assert_eq!(candidate.coverage, "complete");
    // Fitting complete patches retain the preexisting event-ID wire order.
    let mut item = crate::snapshots::tests::sample_session_artifact_item();
    item.cache_observations = Some(candidate.clone());
    prepare_cache_observations(&mut item, None);
    let complete = item.cache_observations.unwrap();
    assert_eq!(complete.coverage, "complete");
    let ids = rows(&complete)
        .into_iter()
        .map(|row| row.event_id)
        .collect::<Vec<_>>();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);

    let mut padded = candidate;
    for op in &mut padded.operations {
        if let Operation::Upsert { observation } = op {
            **observation = large_row(observation.as_ref().clone(), 32);
        }
    }
    assert!(
        !cache_state_within_limits(&cache_state_from_patch(None, &padded).unwrap()),
        "force a byte-budget fallback below 100 rows"
    );
    item.cache_observations = Some(padded);
    prepare_cache_observations(&mut item, None);
    let wire = item.cache_observations.unwrap();
    assert_eq!(wire.coverage, "partial");
    assert!(wire.validate());
    assert!(!wire.operations.is_empty());
    assert!(wire.operations.len() < 100);
    assert_eq!(upserted(&wire), colds(0..wire.operations.len()));
    assert_eq!(
        wire.omitted_observation_count,
        Some((100 - wire.operations.len()) as u64)
    );
    assert_eq!(retracted(&wire), 0);
    let state = item.cache_observations_state.unwrap();
    assert!(cache_state_within_limits(&state));
    assert_eq!(state, cache_state_from_patch(None, &wire).unwrap());
}
