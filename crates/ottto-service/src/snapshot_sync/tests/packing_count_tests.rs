use serde_json::{json, Value};
use std::io::Write;

#[derive(Clone, Serialize)]
struct PackingItem {
    fingerprint: String,
    payload: Value,
    ordinal: usize,
    #[serde(skip)]
    class: bool,
}

fn item(ordinal: usize, payload: Value, class: bool) -> PackingItem {
    PackingItem {
        fingerprint: format!("{ordinal:064x}"),
        payload,
        ordinal,
        class,
    }
}

// Frozen buffer-based packing from the previous main implementation. Keep its
// serialization and retained bodies independent of the counting writer under
// test. Actual upload callbacks below are compared with this old-path oracle.
type PreviousPending = BTreeMap<String, (usize, Vec<u8>, String)>;

fn previous_pending(items: &[PackingItem], progress: &SnapshotUploadProgress) -> PreviousPending {
    let mut pending = BTreeMap::new();
    for (index, item) in items.iter().enumerate() {
        let witness = item.fingerprint.clone();
        if progress.contains_body(&item.fingerprint, &witness) {
            continue;
        }
        if let std::collections::btree_map::Entry::Vacant(entry) =
            pending.entry(item.fingerprint.clone())
        {
            entry.insert((index, serde_json::to_vec(item).unwrap(), witness));
        }
    }
    pending
}

fn previous_batches(items: &[PackingItem], progress: &SnapshotUploadProgress) -> Vec<Vec<usize>> {
    let mut batches = Vec::new();
    let mut batch = Vec::new();
    let mut bytes = 2usize;
    let mut class = None;
    // Bodies are grouped by request class (stable within a class) before the
    // count and byte cuts, so each class travels in its own requests.
    let mut pending = previous_pending(items, progress)
        .into_values()
        .collect::<Vec<_>>();
    pending.sort_by_key(|(index, _, _)| items[*index].class);
    for (index, body, _) in pending {
        let item_bytes = body.len().saturating_add(1);
        let item_class = items[index].class;
        if !batch.is_empty()
            && (batch.len() == SNAPSHOT_BATCH_LIMIT
                || bytes.saturating_add(item_bytes) > SNAPSHOT_BATCH_MAX_BYTES
                || class != Some(item_class))
        {
            batches.push(std::mem::take(&mut batch));
            bytes = 2;
        }
        class = Some(item_class);
        batch.push(items[index].ordinal);
        bytes = bytes.saturating_add(item_bytes);
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    batches
}

fn actual_batches(
    items: &[PackingItem],
    mut progress: SnapshotUploadProgress,
) -> (Vec<Vec<usize>>, u64) {
    let mut batches = Vec::new();
    let mut accepted = 0;
    let result = upload_resumable_batches_with_literal_families(
        items,
        &unique_poison_scope(),
        &mut progress,
        &mut accepted,
        |item| item.fingerprint.as_str(),
        |item| item.fingerprint.clone(),
        |_| None,
        |item| u8::from(item.class),
        |_| None,
        &mut InplaceRetryBudget::default(),
        |batch| {
            batches.push(batch.iter().map(|item| item.ordinal).collect());
            Ok(accept_batch_with(batch, |item| item.fingerprint.as_str()))
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(result, ResumableUploadResult::Completed);
    (batches, accepted)
}

fn assert_previous_oracle(
    items: &[PackingItem],
    progress: SnapshotUploadProgress,
) -> Vec<Vec<usize>> {
    let expected = previous_batches(items, &progress);
    let (actual, accepted) = actual_batches(items, progress);
    assert_eq!(actual, expected);
    assert_eq!(accepted, actual.iter().map(Vec::len).sum::<usize>() as u64);
    actual
}

#[test]
fn snapshot_packing_count_matches_json_oracle_and_actual_duplicate_class_uploads() {
    let nested = json!({
        "control": "\u{0}\n\r\t\"\\",
        "unicode": "שלום 🦀 café \u{2028}",
        "nested": [null, true, -123, 3.25, {"escaped/key": ["a", "b"]}]
    });
    for payload in [
        nested.clone(),
        json!(""),
        json!([]),
        json!({}),
        json!(1e100),
    ] {
        let value = item(0, payload, false);
        let (counted, allocation) = crate::retry_allocation_probe::measure(|| {
            snapshot_packing_json_length(&value).unwrap()
        });
        assert_eq!(counted, serde_json::to_vec(&value).unwrap().len());
        assert_eq!(allocation.allocations, 0);
    }
    let mut first = item(2, nested, true);
    first.ordinal = 20;
    let mut duplicate = first.clone();
    duplicate.ordinal = 200;
    duplicate.payload = json!("observation-only difference".repeat(100));
    let items = vec![
        first,
        item(0, json!("first by fingerprint"), false),
        duplicate,
        item(1, json!([1, 2, 3]), false),
        item(3, json!(false), true),
        item(4, json!(null), false),
    ];
    let actual = assert_previous_oracle(&items, test_upload_progress());
    assert_eq!(actual, vec![vec![0, 1, 4], vec![20, 3]]);

    let mut progress = test_upload_progress();
    progress
        .accepted_fingerprints
        .insert(items[1].fingerprint.clone());
    progress
        .accepted_body_witnesses
        .insert(items[1].fingerprint.clone(), items[1].fingerprint.clone());
    assert_eq!(
        assert_previous_oracle(&items, progress),
        vec![vec![1, 4], vec![20, 3]]
    );
    assert!(assert_previous_oracle(&[], test_upload_progress()).is_empty());
}

#[test]
fn snapshot_packing_count_preserves_exact_byte_count_and_oversize_boundaries() {
    let mut first = item(0, json!(""), false);
    let second = item(1, json!("small"), false);
    let empty_first_size = serde_json::to_vec(&first).unwrap().len();
    let second_size = serde_json::to_vec(&second).unwrap().len();
    let exact_payload_size = SNAPSHOT_BATCH_MAX_BYTES - 2 - 2 - empty_first_size - second_size;
    first.payload = json!("x".repeat(exact_payload_size));
    assert_eq!(
        2 + serde_json::to_vec(&first).unwrap().len() + 1 + second_size + 1,
        SNAPSHOT_BATCH_MAX_BYTES
    );
    assert_eq!(
        assert_previous_oracle(&[first.clone(), second.clone()], test_upload_progress()),
        vec![vec![0, 1]]
    );
    first.payload = json!("x".repeat(exact_payload_size + 1));
    assert_eq!(
        assert_previous_oracle(&[first.clone(), second.clone()], test_upload_progress()),
        vec![vec![0], vec![1]]
    );
    first.payload = json!("x".repeat(SNAPSHOT_BATCH_MAX_BYTES + 1));
    assert_eq!(
        assert_previous_oracle(&[first, second], test_upload_progress()),
        vec![vec![0], vec![1]]
    );

    let items = (0..51)
        .rev()
        .map(|n| item(n, json!("tiny"), false))
        .collect::<Vec<_>>();
    let batches = assert_previous_oracle(&items, test_upload_progress());
    assert_eq!(batches, vec![(0..50).collect::<Vec<_>>(), vec![50]]);
    assert_eq!(SNAPSHOT_BATCH_LIMIT, 50);
}

/// [behaviour] A receiver-sized 3 MiB item exceeds the packing target, passes
/// the unchanged 4 MiB wire bound and ships alone between small items.
#[test]
fn advertised_cap_single_item_ships_alone() {
    let mut large = item(1, json!(""), false);
    let framing = serde_json::to_vec(&large).unwrap().len();
    large.payload = json!("x".repeat(3_145_728 - framing));
    assert_eq!(serde_json::to_vec(&large).unwrap().len(), 3_145_728);
    assert!(
        serde_json::to_vec(&large).unwrap().len() < crate::snapshots::MAX_SNAPSHOT_BATCH_WIRE_BYTES
    );
    let (batches, accepted) = actual_batches(
        &[
            item(0, json!("before"), false),
            large,
            item(2, json!("after"), false),
        ],
        test_upload_progress(),
    );
    assert_eq!(batches, vec![vec![0], vec![1], vec![2]]);
    assert_eq!(accepted, 3);
}

#[derive(Clone)]
struct FailingPackingItem {
    fingerprint: String,
    prefix: String,
}
impl Serialize for FailingPackingItem {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("FailingPackingItem", 2)?;
        state.serialize_field("prefix", &self.prefix)?;
        Err(serde::ser::Error::custom("synthetic failure after prefix"))
    }
}

#[test]
fn snapshot_packing_count_serialization_failure_keeps_local_error_and_no_upload() {
    // Failure after an oversize prefix must not be hidden by an early size cap.
    let item = FailingPackingItem {
        fingerprint: "f".repeat(64),
        prefix: "x".repeat(SNAPSHOT_BATCH_MAX_BYTES + 1),
    };
    assert!(serde_json::to_vec(&item).is_err());
    assert!(snapshot_packing_json_length(&item).is_err());
    let mut progress = test_upload_progress();
    let before = serde_json::to_vec(&progress).unwrap();
    let mut accepted = 0;
    let mut uploads = 0;
    let mut saves = 0;
    let error = upload_resumable_batches_with_literal_families(
        &[item],
        &unique_poison_scope(),
        &mut progress,
        &mut accepted,
        |item| item.fingerprint.as_str(),
        |item| item.fingerprint.clone(),
        |_| None,
        |_| 0,
        |_| None,
        &mut InplaceRetryBudget::default(),
        |_| {
            uploads += 1;
            panic!("oversize projection must not be uploaded")
        },
        |_| {
            saves += 1;
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<SnapshotLocalStateRejected>()
            .unwrap()
            .operation,
        "serialize snapshot for batch packing"
    );
    assert_eq!(
        snapshot_upload_error_class(&error),
        Some(SnapshotUploadErrorClass::LocalState)
    );
    assert_eq!((uploads, saves, accepted), (0, 0, 0));
    assert_eq!(serde_json::to_vec(&progress).unwrap(), before);
}

#[test]
fn snapshot_packing_count_refuses_length_overflow_without_wrapping() {
    let mut length = SnapshotPackingLength {
        bytes: usize::MAX - 1,
    };
    assert_eq!(length.write(b"x").unwrap(), 1);
    assert_eq!(length.bytes, usize::MAX);
    assert_eq!(
        length.write(b"x").unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(length.bytes, usize::MAX);
    assert_eq!(length.write(&[]).unwrap(), 0);
}

// ---- counted request positions at the item cap ------------------------------

fn counted_request(snapshots: Vec<&SnapshotItem>) -> SnapshotBatchRequest<&SnapshotItem> {
    crate::snapshot_sync::upload::snapshot_batch_request(
        SnapshotSource::Codex,
        "machine",
        snapshots,
        SnapshotUploadPolicy::default(),
        crate::client_report::ClientReport::empty(),
    )
}

/// Each body's wire bytes in `request`, its semantic envelope included: what
/// the item preflight measures.
fn counted_wire_sizes(request: &SnapshotBatchRequest<&SnapshotItem>) -> Vec<usize> {
    let wire = serde_json::to_value(request).unwrap();
    wire["snapshots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| serde_json::to_vec(item).unwrap().len())
        .collect()
}

/// The Codex cache fixture body, with or without its cache patch and with no
/// counted request position, padded to `room` wire bytes under the item cap.
fn counted_cap_body(cache: bool, room: usize) -> SnapshotItem {
    let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
    assert!(item
        .cache_observations
        .as_ref()
        .is_some_and(|patch| !patch.operations.is_empty()));
    if !cache {
        item.cache_observations = None;
    }
    crate::snapshots::clear_counted_request_positions(&mut item);
    // Sized without session-start token fields: a case that needs them adds
    // its own.
    clear_start_tokens(&mut item);
    let pad = |item: &mut SnapshotItem, chars: usize| {
        item.session_display_name = Some("x".repeat(chars));
        item.snapshot_fingerprint =
            crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, item);
        counted_wire_sizes(&counted_request(vec![&*item]))[0]
    };
    let bare = pad(&mut item, 0);
    assert_eq!(pad(&mut item, cap - room - bare), cap - room);
    item
}

/// Clears every session-start token field of `item`, so a case controls them.
fn clear_start_tokens(item: &mut SnapshotItem) {
    if let Some(start) = item.session_start.as_deref_mut() {
        start.start_tokens_method = None;
        [
            start.start_tokens_system,
            start.start_tokens_instructions,
            start.start_tokens_skills,
            start.start_tokens_mcp_names,
            start.start_tokens_hooks_env,
            start.start_tokens_prompt,
            start.start_tokens_other,
        ] = [None; 7];
        start.start_tokens_unavailable = None;
    }
}

/// The session-start token reason `item` carries.
fn start_token_reason(item: &SnapshotItem) -> Option<&'static str> {
    item.session_start
        .as_ref()
        .and_then(|start| start.start_tokens_unavailable)
}

/// [money] [behaviour] The session-start token reason is never shed at the
/// item cap. A body that would fit only without it loses its counted
/// positions instead and keeps the reason; every other byte stays.
#[test]
fn start_token_reason_is_never_shed_at_the_item_cap() {
    let plain = with_counted_total(&counted_cap_body(true, 60));
    let mut tokened = plain.clone();
    tokened
        .session_start
        .get_or_insert_with(Default::default)
        .start_tokens_unavailable = Some("request1_unproven");
    let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let refused = |item: &SnapshotItem| {
        let request = counted_request(vec![item]);
        crate::snapshots::snapshot_items_refused_at(&request, cap, |_| true)
    };
    assert!(refused(&plain).is_empty(), "the positions fit on their own");
    assert_eq!(refused(&tokened), [0], "the token reason crosses the cap");
    let (posts, _) = counted_pass(&[tokened.clone()], test_upload_progress());
    assert_eq!(posts.len(), 1, "one POST, no refusal");
    let sent = posts[0][0].clone();
    assert_eq!(start_token_reason(&sent), Some("request1_unproven"));
    assert!(!crate::snapshots::has_counted_request_positions(&sent));
    let mut expected = tokened.clone();
    crate::snapshots::clear_counted_request_positions(&mut expected);
    assert_eq!(
        serde_json::to_value(&sent).unwrap(),
        serde_json::to_value(&expected).unwrap(),
        "every other byte stays"
    );
}

/// `item` with a counted request total 45 wire bytes wide.
fn with_counted_total(item: &SnapshotItem) -> SnapshotItem {
    let mut item = item.clone();
    item.context_request_count = Some(u64::MAX);
    item
}

/// The ledger a pass leaves: ACKs, witnesses and every owed or held body.
fn counted_ledger(progress: &SnapshotUploadProgress) -> Value {
    json!({
        "accepted": progress.accepted_fingerprints,
        "witnesses": progress.accepted_body_witnesses,
        "cache_states": progress.accepted_cache_states,
        "pending_cache_heads": progress.pending_cache_heads,
        "quarantined": progress.quarantined_fingerprints,
        "permanent": progress.permanent_rejections,
    })
}

/// One pass over `items` through the real selector, packer and ACK
/// settlement, each POST behind the production item preflight: the bodies
/// each POST sent, and the ledger after.
fn counted_pass(
    items: &[SnapshotItem],
    progress: SnapshotUploadProgress,
) -> (Vec<Vec<SnapshotItem>>, SnapshotUploadProgress) {
    counted_pass_for(SnapshotSource::Codex, items, progress)
}

fn counted_pass_for(
    source: SnapshotSource,
    items: &[SnapshotItem],
    mut progress: SnapshotUploadProgress,
) -> (Vec<Vec<SnapshotItem>>, SnapshotUploadProgress) {
    let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let mut posts = Vec::new();
    let mut accepted = 0;
    let result = upload_resumable_batches_with_literal_families(
        items,
        &unique_poison_scope(),
        &mut progress,
        &mut accepted,
        |item| item.snapshot_fingerprint.as_str(),
        snapshot_upload_body_witness,
        |_| None,
        |_| 0,
        |_| None,
        &mut InplaceRetryBudget::default(),
        |batch| {
            let mut request = counted_request(batch.to_vec());
            request.source = source.api_slug().into();
            crate::snapshot_sync::upload::preflight_snapshot_request(&request, cap, |sent, _| {
                // The bytes the POST carries: every body within the cap.
                assert!(counted_wire_sizes(sent).iter().all(|bytes| *bytes <= cap));
                posts.push(sent.snapshots.iter().copied().cloned().collect());
                Ok(accept_batch_with(batch, |item| {
                    item.snapshot_fingerprint.as_str()
                }))
            })
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(result, ResumableUploadResult::Completed);
    (posts, progress)
}

/// [money] [behaviour] Through the real selector, packer and item preflight,
/// for a Codex body with and without a cache patch that fits the item cap
/// only without its counted request positions: one POST sends it without
/// them and otherwise unchanged (cache patch, fingerprint, witness), a small
/// sibling in the same POST keeps its positions, and the ledger is the one
/// the undecorated bodies leave. A body accepted before and now decorated
/// only with positions is not offered at all.
#[test]
fn counted_positions_at_the_item_cap_never_refuse_or_offer() {
    let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    for (label, cache) in [("cache patch", true), ("no cache patch", false)] {
        let plain = counted_cap_body(cache, 16);
        let mut charted = with_counted_total(&plain);
        charted.active_seconds = Some(12);
        assert_eq!(
            crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &charted),
            plain.snapshot_fingerprint,
            "{label}: positions stay outside the fingerprint"
        );
        let refused = |item: &SnapshotItem| {
            let request = counted_request(vec![item]);
            crate::snapshots::snapshot_items_refused_at(&request, cap, |_| true)
        };
        assert!(refused(&plain).is_empty(), "{label}");
        assert_eq!(refused(&charted), [0], "{label}: only the positions cross");
        let mut sibling = crate::snapshots::cache_adapter_tests::cache_fixture_item();
        sibling.source_session_id = "00000000-0000-7000-8000-000000000002".into();
        sibling.snapshot_fingerprint =
            crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &sibling);
        let small = with_counted_total(&sibling);

        let (plain_posts, plain_ledger) =
            counted_pass(&[plain.clone(), sibling.clone()], test_upload_progress());
        let (posts, ledger) =
            counted_pass(&[charted.clone(), small.clone()], test_upload_progress());
        assert_eq!(plain_posts.len(), 1, "{label}");
        assert_eq!(posts.len(), 1, "{label}: one POST, no refusal");
        let sent = |fingerprint: &str| {
            posts[0]
                .iter()
                .find(|item| item.snapshot_fingerprint == fingerprint)
                .unwrap()
                .clone()
        };
        let big = sent(&plain.snapshot_fingerprint);
        assert!(
            !crate::snapshots::has_counted_request_positions(&big),
            "{label}"
        );
        assert_eq!(
            serde_json::to_value(&big).unwrap(),
            serde_json::to_value(&plain).unwrap(),
            "{label}: every other byte stays"
        );
        assert_eq!(big.cache_observations.is_some(), cache, "{label}");
        assert_eq!(
            snapshot_upload_body_witness(&big),
            snapshot_upload_body_witness(&charted),
            "{label}"
        );
        assert_eq!(
            sent(&sibling.snapshot_fingerprint).context_request_count,
            Some(u64::MAX),
            "{label}: a body under the cap keeps its positions"
        );
        assert_eq!(
            counted_ledger(&ledger),
            counted_ledger(&plain_ledger),
            "{label}"
        );

        // Accepted before; decorated only with positions now: no offer.
        let (posts, again) = counted_pass(&[charted, small], plain_ledger.clone());
        assert!(posts.is_empty(), "{label}");
        assert_eq!(
            counted_ledger(&again),
            counted_ledger(&plain_ledger),
            "{label}"
        );
    }
}

/// [behaviour] A body over the item cap even without its counted request
/// positions is still refused at the preflight and never sent.
#[test]
fn counted_positions_never_hide_an_item_cap_refusal() {
    let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let mut over = with_counted_total(&counted_cap_body(true, 0));
    let title = over.session_display_name.take().unwrap_or_default();
    over.session_display_name = Some(title + &"x".repeat(64));
    over.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &over);
    let request = counted_request(vec![&over]);
    let send = |_: &SnapshotBatchRequest<&SnapshotItem>, _: usize| -> Result<()> {
        panic!("a refused body was sent")
    };
    let error =
        crate::snapshot_sync::upload::preflight_snapshot_request(&request, cap, send).unwrap_err();
    assert!(error
        .downcast_ref::<crate::snapshot_sync::upload::SnapshotBatchPreflightRejected>()
        .is_some());
}

/// [money] [regress] A session that fits with the paths of its opening files,
/// and not with the longer ids in their place, goes up without the list. The
/// files count as not listed, and its usage stays.
#[test]
fn a_list_of_opening_files_never_holds_a_session_back() {
    let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let make = |by_id: bool, pad: usize| {
        let mut item = counted_cap_body(true, 2_000);
        let name = item.session_display_name.as_mut().unwrap();
        name.push_str(&"x".repeat(pad));
        let files = (0..3).map(|n| crate::snapshots::SnapshotOpeningFile {
            request: 2,
            tool: "Read".to_string(),
            repo_path: (!by_id).then(|| format!("docs/{n}.md")),
            path_hash: by_id.then(|| format!("{n:058}")),
            ext: by_id.then(|| "md".to_string()),
            ..Default::default()
        });
        item.session_start = Some(Box::new(crate::snapshots::SnapshotSessionStart {
            opening_request_count: Some(1),
            opening_files: files.collect(),
            opening_file_overflow: Some(4),
            ..Default::default()
        }));
        item.snapshot_fingerprint =
            crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &item);
        item
    };
    let size = |item: &SnapshotItem| counted_wire_sizes(&counted_request(vec![item]))[0];
    let pad = cap - size(&make(false, 0));
    let (named, by_id) = (make(false, pad), make(true, pad));
    assert_eq!(size(&named), cap);
    assert!(size(&by_id) > cap);

    let send = |request: &SnapshotBatchRequest<&SnapshotItem>, _| Ok(request.snapshots[0].clone());
    let preflight = crate::snapshot_sync::upload::preflight_snapshot_request;
    let sent = preflight(&counted_request(vec![&named]), cap, send).unwrap();
    assert_eq!(sent.session_start, named.session_start);
    let sent = preflight(&counted_request(vec![&by_id]), cap, send).unwrap();
    let start = sent.session_start.as_ref().unwrap();
    assert!(start.opening_files.is_empty());
    assert_eq!(start.opening_file_overflow, Some(7));
    let mut without_start = by_id.clone();
    without_start.session_start.clone_from(&sent.session_start);
    assert_eq!(
        serde_json::to_value(&sent).unwrap(),
        serde_json::to_value(&without_start).unwrap(),
        "every other byte stays"
    );

    // Bytes that count for files no longer there, with no list left.
    let mut gone = named.clone();
    let start = gone.session_start.as_mut().unwrap();
    start.opening_files.clear();
    start.bytes_left_out = cap;
    let sent = preflight(&counted_request(vec![&gone]), cap, send).unwrap();
    assert_eq!(
        serde_json::to_value(&sent).unwrap(),
        serde_json::to_value(&gone).unwrap()
    );
}

/// [regress] The roster fits normally. An item that only fits without its
/// roster keeps chart positions and its original money and witness.
#[test]
fn mcp_roster_gives_up_wire_space_before_chart_positions() {
    use crate::snapshots::{
        snapshot_fingerprint, snapshot_upload_body_witness, MAX_SNAPSHOT_ITEM_WIRE_BYTES,
    };
    let cap = MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let make = |room| {
        let mut item = with_counted_total(&counted_cap_body(true, room));
        item.session_start
            .get_or_insert_with(Default::default)
            .start_mcp_servers = Some(
            (0..128)
                .map(|n| crate::snapshots::McpServerRow {
                    server: Some(format!("server-{n:03}{}", "x".repeat(118))),
                    ..Default::default()
                })
                .collect(),
        );
        item.session_start
            .as_mut()
            .unwrap()
            .start_mcp_servers_method = Some("mcp_servers_v1");
        item
    };
    let send = |request: &SnapshotBatchRequest<&SnapshotItem>, chart_trimmed| {
        assert_eq!(chart_trimmed, 0);
        Ok(request.snapshots[0].clone())
    };
    let fits = make(48 * 1024);
    let over = make(256);
    let held = make(0);
    let (sent, records) = crate::local_resource_diagnostics::capture(|| {
        use crate::local_resource_diagnostics::{source_finish, source_prepare};
        source_prepare("codex", || (), |_| false);
        source_finish("codex", false, || {
            let preflight = crate::snapshot_sync::upload::preflight_snapshot_request;
            let normal = preflight(&counted_request(vec![&fits]), cap, send)?;
            let shed = preflight(&counted_request(vec![&over]), cap, send)?;
            let mut held = held.clone();
            held.session_display_name
                .as_mut()
                .unwrap()
                .push_str(&"x".repeat(128));
            held.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::Codex, &held);
            assert!(preflight(&counted_request(vec![&held]), cap, send).is_err());
            Ok((normal, shed))
        })
        .unwrap()
    });
    let (normal, shed) = sent;
    assert_eq!(
        normal
            .session_start
            .as_ref()
            .unwrap()
            .start_mcp_servers
            .as_ref()
            .map_or(0, Vec::len),
        128
    );
    assert!(shed.session_start.as_ref().is_none_or(|start| {
        start.start_mcp_servers.is_none() && start.start_mcp_servers_method.is_none()
    }));
    assert_eq!(shed.context_request_count, over.context_request_count);
    assert_eq!(shed.tool_usage, over.tool_usage);
    assert_eq!(shed.snapshot_fingerprint, over.snapshot_fingerprint);
    assert_eq!(
        snapshot_upload_body_witness(&shed),
        snapshot_upload_body_witness(&over)
    );
    let counts = &records
        .iter()
        .find(|record| record["stage"] == "source_finish")
        .unwrap()["counts"]["pass"];
    assert_eq!(counts["mcp_rows_trimmed_items"], 2);
}

/// [money] [behaviour] One shed order at the item cap: MCP roster, then
/// counted positions, each only while the body is still refused, then hold.
/// The session-start token group is never shed: not with the roster, not
/// before or after the positions, not even when only it stands between a body
/// and the cap. Every other byte stays.
#[test]
fn mcp_roster_sheds_before_positions_and_start_tokens_stay() {
    use crate::snapshots::{
        clear_counted_request_positions, has_counted_request_positions, snapshot_fingerprint,
        snapshot_upload_body_witness, McpServerRow, SnapshotSessionStart,
        MAX_SNAPSHOT_ITEM_WIRE_BYTES,
    };
    let cap = MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let rows = || {
        vec![McpServerRow {
            server: Some("server-a".into()),
            ..Default::default()
        }]
    };

    // The "nothing left" check counts the token fields.
    let mut both = SnapshotSessionStart {
        start_mcp_servers: Some(rows()),
        start_mcp_servers_method: Some("mcp_servers_v1"),
        start_tokens_unavailable: Some("request1_unproven"),
        ..Default::default()
    };
    assert!(!both.clear_mcp_servers(), "the token reason is left");
    assert_eq!(both.start_tokens_unavailable, Some("request1_unproven"));
    assert!(both.start_mcp_servers.is_none());
    let mut roster_only = SnapshotSessionStart {
        start_mcp_servers: Some(rows()),
        start_mcp_servers_method: Some("mcp_servers_v1"),
        ..Default::default()
    };
    assert!(roster_only.clear_mcp_servers(), "nothing is left");

    let size = |item: &SnapshotItem| counted_wire_sizes(&counted_request(vec![item]))[0];
    let has_roster = |item: &SnapshotItem| {
        item.session_start
            .as_ref()
            .is_some_and(|start| start.start_mcp_servers.is_some())
    };
    // The cache fixture body with positions, a roster and (if `tokens`) a
    // token reason, padded so that `strip` of it is `target` wire bytes.
    let body = |tokens: bool, strip: fn(&mut SnapshotItem), target: usize| {
        let mut item = with_counted_total(&counted_cap_body(true, 4096));
        let start = item.session_start.get_or_insert_with(Default::default);
        start.start_mcp_servers = Some(rows());
        start.start_mcp_servers_method = Some("mcp_servers_v1");
        if tokens {
            start.start_tokens_unavailable = Some("request1_unproven");
        }
        let pad = |item: &mut SnapshotItem, chars: usize| {
            item.session_display_name = Some("x".repeat(chars));
            item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::Codex, item);
            let mut stripped = item.clone();
            strip(&mut stripped);
            size(&stripped)
        };
        let bare = pad(&mut item, 0);
        assert_eq!(pad(&mut item, target - bare), target);
        item
    };
    let no_roster: fn(&mut SnapshotItem) = |item| {
        if let Some(start) = item.session_start.as_deref_mut() {
            start.clear_mcp_servers();
        }
    };
    let no_roster_or_positions: fn(&mut SnapshotItem) = |item| {
        if let Some(start) = item.session_start.as_deref_mut() {
            start.clear_mcp_servers();
        }
        clear_counted_request_positions(item);
    };
    // Sends `item` alone through the preflight: the body sent (or the
    // refusal), the positions trimmed, and the roster shed counter.
    let shed = |item: &SnapshotItem| {
        let (sent, records) = crate::local_resource_diagnostics::capture(|| {
            use crate::local_resource_diagnostics::{source_finish, source_prepare};
            source_prepare("codex", || (), |_| false);
            source_finish("codex", false, || {
                Ok(crate::snapshot_sync::upload::preflight_snapshot_request(
                    &counted_request(vec![item]),
                    cap,
                    |request, positions| Ok((request.snapshots[0].clone(), positions)),
                ))
            })
            .unwrap()
        });
        let rosters = records
            .iter()
            .filter(|record| record["stage"] == "source_finish")
            .map(|record| {
                record["counts"]["pass"]["mcp_rows_trimmed_items"]
                    .as_u64()
                    .unwrap_or(0)
            })
            .sum::<u64>();
        (sent, rosters)
    };
    let unchanged = |sent: &SnapshotItem, item: &SnapshotItem| {
        assert_eq!(sent.snapshot_fingerprint, item.snapshot_fingerprint);
        assert_eq!(
            snapshot_upload_body_witness(sent),
            snapshot_upload_body_witness(item)
        );
    };

    // Roster and tokens, fits without the roster: tokens and positions kept.
    let item = body(true, no_roster, cap);
    assert!(size(&item) > cap);
    let (sent, rosters) = shed(&item);
    let (sent, positions) = sent.unwrap();
    assert!(!has_roster(&sent));
    assert_eq!(start_token_reason(&sent), Some("request1_unproven"));
    assert!(has_counted_request_positions(&sent));
    assert_eq!((positions, rosters), (0, 1));
    unchanged(&sent, &item);

    // A recorded-empty roster (the method beside `[]`) sheds the same way.
    let mut item = body(true, no_roster, cap);
    item.session_start.as_deref_mut().unwrap().start_mcp_servers = Some(Vec::new());
    assert!(size(&item) > cap, "the empty pair crosses the cap");
    let (sent, rosters) = shed(&item);
    let (sent, positions) = sent.unwrap();
    assert!(sent.session_start.as_ref().is_some_and(|start| {
        start.start_mcp_servers.is_none() && start.start_mcp_servers_method.is_none()
    }));
    assert_eq!(start_token_reason(&sent), Some("request1_unproven"));
    assert!(has_counted_request_positions(&sent));
    assert_eq!((positions, rosters), (0, 1));
    unchanged(&sent, &item);

    // Still refused without the roster: the positions go next, never the
    // token reason.
    let item = body(true, no_roster_or_positions, cap);
    let mut positioned = item.clone();
    no_roster(&mut positioned);
    assert!(size(&positioned) > cap, "the positions cross the cap");
    let (sent, rosters) = shed(&item);
    let (sent, positions) = sent.unwrap();
    assert!(!has_roster(&sent));
    assert_eq!(start_token_reason(&sent), Some("request1_unproven"));
    assert!(!has_counted_request_positions(&sent));
    assert_eq!((positions, rosters), (1, 1));
    unchanged(&sent, &item);
    let mut expected = item.clone();
    no_roster_or_positions(&mut expected);
    assert_eq!(
        serde_json::to_value(&sent).unwrap(),
        serde_json::to_value(&expected).unwrap(),
        "every other byte stays"
    );

    // Still refused without both, though it would fit without the token
    // reason too: held whole, the reason is not shed to make room.
    let item = body(true, no_roster_or_positions, cap + 1);
    let mut bare = item.clone();
    no_roster_or_positions(&mut bare);
    clear_start_tokens(&mut bare);
    assert!(
        size(&bare) <= cap,
        "only the token reason stays over the cap"
    );
    let (sent, _) = shed(&item);
    assert!(sent
        .unwrap_err()
        .downcast_ref::<crate::snapshot_sync::upload::SnapshotBatchPreflightRejected>()
        .is_some());

    // Roster only: the roster goes and the measured start stays.
    let item = body(false, no_roster, cap);
    assert!(size(&item) > cap);
    let (sent, rosters) = shed(&item);
    let (sent, positions) = sent.unwrap();
    assert!(!has_roster(&sent));
    assert!(has_counted_request_positions(&sent));
    assert!(sent.session_start.is_some(), "the measured start stays");
    assert_eq!((positions, rosters), (0, 1));
    unchanged(&sent, &item);
}

/// [behaviour] Wire packing preserves the first fitting body, exact ACK and shed counts.
#[test]
#[serial_test::serial(client_report)]
fn item_cap_shedding_preserves_upload_and_refusal_boundaries() {
    use crate::local_resource_diagnostics::{capture, source_finish, source_prepare};
    use crate::snapshot_client::snapshot_ack_body_witness_version;
    use crate::snapshot_sync::upload::{
        item_specific_local_preflight_index, preflight_snapshot_request,
    };
    use crate::snapshots::{
        clear_counted_request_positions, snapshot_fingerprint, McpServerRow, SnapshotSessionStart,
        MAX_SNAPSHOT_ITEM_WIRE_BYTES, SNAPSHOT_ENTITY_ACK_CONTRACT,
    };
    use std::net::TcpListener;

    let _guard = crate::snapshot_sync::status_test_scan_lock();
    let cap = MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let roster = vec![McpServerRow {
        server: Some("server-a".into()),
        ..Default::default()
    }];
    let fingerprint = |item: &SnapshotItem| snapshot_fingerprint(SnapshotSource::Codex, item);
    let body = counted_cap_body(true, 4096);
    let mut sibling = body.clone();
    sibling.source_session_id = "00000000-0000-7000-8000-000000000002".into();
    sibling.session_display_name = None;
    sibling.context_request_count = Some(8);
    sibling.session_start = Some(Box::new(SnapshotSessionStart {
        start_mcp_servers: Some(roster.clone()),
        start_mcp_servers_method: Some("mcp_servers_v1"),
        start_tokens_method: Some("o200k_base_v1"),
        start_tokens_system: Some(100),
        start_tokens_instructions: Some(30),
        start_tokens_skills: Some(20),
        start_tokens_mcp_names: Some(10),
        start_tokens_hooks_env: Some(40),
        start_tokens_prompt: Some(5),
        start_tokens_other: Some(15),
        ..Default::default()
    }));
    // Display leaves on the first item, the leaves removed, and the expected refusal index.
    for (label, (has_roster, has_positions), (trim_roster, trim_positions), refusal) in [
        ("original fit", (true, true), (false, false), None),
        ("roster fit", (true, true), (true, false), None),
        ("positions fit", (false, true), (false, true), None),
        ("both needed", (true, true), (true, true), None),
        ("still refused", (true, true), (true, true), Some(0)),
        ("none eligible", (false, false), (false, false), Some(0)),
        ("invalid sibling", (true, true), (true, false), Some(1)),
    ] {
        let mut item = body.clone();
        let mut sibling = sibling.clone();
        sibling.snapshot_fingerprint = if refusal == Some(1) {
            "0".repeat(64)
        } else {
            fingerprint(&sibling)
        };
        item.context_request_count = has_positions.then_some(u64::MAX);
        item.session_start = Some(Box::new(SnapshotSessionStart {
            start_mcp_servers: has_roster.then(|| roster.clone()),
            start_mcp_servers_method: has_roster.then_some("mcp_servers_v1"),
            start_tokens_unavailable: Some("request1_unproven"),
            ..Default::default()
        }));
        item.session_display_name = Some(String::new());
        let mut expected = item.clone();
        if trim_roster {
            assert!(!expected.session_start.as_mut().unwrap().clear_mcp_servers());
        }
        if trim_positions {
            assert!(clear_counted_request_positions(&mut expected));
        }
        let target = cap + usize::from(refusal == Some(0));
        let bare = counted_wire_sizes(&counted_request(vec![&expected]))[0];
        item.session_display_name = Some("x".repeat(target - bare));
        item.snapshot_fingerprint = fingerprint(&item);
        expected
            .session_display_name
            .clone_from(&item.session_display_name);
        expected.snapshot_fingerprint = fingerprint(&expected);
        let items = [item, sibling];
        let final_request = counted_request(vec![&expected, &items[1]]);
        assert_eq!(counted_wire_sizes(&final_request)[0], target, "{label}");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = SnapshotApiClient::new(format!("http://{}", listener.local_addr().unwrap()));
        let server = refusal.is_none().then(|| {
            let receiver = listener.try_clone().unwrap();
            let body = serde_json::to_vec(&final_request.wire_with_head_cas()).unwrap();
            let entities = final_request.items().map(|item| json!({
                "source_session_id": item.source_session_id,
                "snapshot_fingerprint": item.snapshot_fingerprint,
                "head_etag": "a".repeat(64),
                "body_witness_version": snapshot_ack_body_witness_version(item).unwrap().unwrap(),
                "body_witness_digest": snapshot_upload_body_witness(item),
            })).collect::<Vec<_>>();
            let ack = json!({"accepted": 2, "disabled": false,
                "entity_ack_contract": SNAPSHOT_ENTITY_ACK_CONTRACT, "accepted_entities": entities});
            std::thread::spawn(move || {
                let (mut stream, _) = receiver.accept().unwrap();
                let request = read_complete_http_request(&mut stream);
                let (headers, posted) = request.split_once("\r\n\r\n").unwrap();
                assert!(headers.starts_with("POST /api/v1/agent-session-snapshots/batches "));
                let reason = headers.lines().filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("X-Ottto-Upload-Reason"));
                assert_eq!(reason.map(|(_, value)| value.trim()), Some("unattributed=2"));
                assert!(posted.as_bytes() == body.as_slice(), "{label}: exact posted bytes");
                loopback_response(&mut stream, "200 OK", &ack.to_string());
            })
        });
        let mut upload = |batch: &[&SnapshotItem]| {
            let request = counted_request(batch.to_vec());
            preflight_snapshot_request(&request, cap, |sent, count| {
                assert!(
                    refusal.is_none(),
                    "{label}: refused batch reached the client"
                );
                client.upload_batch_with_item_cap(
                    "synthetic",
                    sent,
                    crate::snapshots::BatchSendOptions {
                        enforce_head_cas: false,
                        item_cap: cap,
                        trimmed_items: count,
                    },
                    || None,
                    || Ok(()),
                )
            })
        };
        let witnesses = final_request
            .items()
            .map(|item| {
                (
                    item.snapshot_fingerprint.clone(),
                    snapshot_upload_body_witness(item),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let (mut progress, mut accepted, mut saved) = (test_upload_progress(), 0, false);
        let (result, rows) = capture(|| {
            source_prepare("codex", || (), |_| false);
            source_finish("codex", false, || {
                attempt_snapshot_page(
                    &items,
                    &[0, 1],
                    "codex",
                    &mut progress,
                    &mut accepted,
                    &|item| item.snapshot_fingerprint.as_str(),
                    &snapshot_upload_body_witness,
                    &|item| Some(item.source_session_id.as_str()),
                    &mut upload,
                    &mut |state| {
                        assert!(!std::mem::replace(&mut saved, true));
                        assert_eq!(state.accepted_body_witnesses, witnesses, "{label}");
                        Ok(())
                    },
                )
            })
        });
        let counts = &rows
            .iter()
            .find(|row| row["stage"] == "source_finish")
            .unwrap()["counts"]["pass"];
        // The roster count is omitted at zero; the positions count is always present.
        let observed = [
            counts
                .get("mcp_rows_trimmed_items")
                .map_or(0, |count| count.as_u64().unwrap()),
            counts["counted_positions_trimmed_items"].as_u64().unwrap(),
        ];
        let positions_sent = trim_positions && refusal.is_none();
        assert_eq!(
            observed,
            [u64::from(trim_roster), u64::from(positions_sent)],
            "{label}"
        );
        if let Some(index) = refusal {
            let error = result.unwrap_err();
            assert_eq!(
                item_specific_local_preflight_index(&error),
                Some(index),
                "{label}"
            );
            let reason = if index == 0 {
                format!("snapshot[0] wire body is {target} bytes; maximum is {cap}")
            } else {
                "snapshot[1] fingerprint does not match semantic components".into()
            };
            assert_eq!(
                error
                    .downcast_ref::<SnapshotBatchPreflightRejected>()
                    .unwrap()
                    .reason,
                reason
            );
            assert!(!saved);
            assert_eq!(accepted, 0);
        } else {
            result.unwrap();
            server.unwrap().join().unwrap();
            assert!(saved);
            assert_eq!(accepted, 2);
        }
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

/// [regress] One Codex start, every item disposition. The footprint drops
/// the measured deferred block from System from the prelude alone, and the
/// item keeps the block in its own scalar, so the block counts once: labels
/// off, a preflight that sheds the roster, and a held or suppressed item that
/// sends nothing on this pass leave the footprint value unchanged.
#[test]
fn codex_deferred_block_counts_once_for_every_item_disposition() {
    use crate::codex_prelude_footprint::{parse_prelude, BlockKind};
    use crate::snapshot_sync::upload::preflight_snapshot_request;
    use crate::snapshots::{apply_upload_policy, parse_codex_jsonl_file};
    let id = "019e253c-7777-7000-9000-cccccccccccc";
    let block = "<tools>\nDeferred tool namespaces:\n- mcp__docs: Find 🗂\n</tools>";
    let message = |role: &str, kind: &str, text: &str| {
        json!({"type":"response_item","payload":{"type":"message","role":role,
            "content":[{"type":"input_text","text":text}],
            "internal_chat_message_metadata_passthrough":{"content_item_kinds":[kind]}}})
    };
    let tokens = json!({"input_tokens":1000,"cached_input_tokens":800,"output_tokens":50});
    let body: String = [
        json!({"type":"session_meta","payload":{"id":id,"cwd":"/w/repo",
            "cli_version":"0.160.0","base_instructions":"BASE"}}),
        message("developer", "tools.deferred_namespaces", block),
        json!({"type":"world_state","payload":{"full":true,"state":{"tools":{"mcp__docs":"Find 🗂"}}}}),
        message("user", "user.text", "go"),
        json!({"type":"response_item","payload":{"type":"reasoning"}}),
        json!({"type":"event_msg","payload":{"type":"token_count","info":{
            "total_token_usage":tokens,"last_token_usage":tokens,"model":"gpt-5.5"}}}),
    ]
    .into_iter()
    .map(|mut row| {
        row["timestamp"] = json!("2026-10-18T10:00:00Z");
        row.to_string() + "\n"
    })
    .collect();
    let footprint = parse_prelude(std::io::Cursor::new(body.as_bytes())).unwrap();
    let deferred = footprint.chars(BlockKind::DeferredTools);
    let system = footprint.system_prompt_chars();
    assert!(deferred > 0);
    assert_eq!(
        system + deferred,
        footprint.base_instructions_chars + footprint.other_harness_chars
    );

    let dir = crate::test_scratch::ScratchDir::new("roster-codex-dispositions");
    let path = dir.join(format!("rollout-2026-10-18T10-00-00-{id}.jsonl"));
    std::fs::write(&path, &body).unwrap();
    let item = parse_codex_jsonl_file(&path, "2026-10-18T10:05:00Z", "fp".into())
        .unwrap()
        .remove(0);
    let scalar = |item: &SnapshotItem| {
        item.session_start
            .as_ref()
            .and_then(|start| start.start_chars_mcp_names)
    };
    let roster = |item: &SnapshotItem| {
        item.session_start
            .as_ref()
            .and_then(|start| start.start_mcp_servers.as_ref())
            .map_or(0, Vec::len)
    };
    let sent = |policy| {
        let mut item = item.clone();
        apply_upload_policy(
            SnapshotSource::Codex,
            std::slice::from_mut(&mut item),
            policy,
        );
        item
    };
    let open = sent(SnapshotUploadPolicy::default());
    let private = sent(SnapshotUploadPolicy::MOST_PRIVATE);
    assert_eq!((roster(&open), roster(&private)), (1, 0));

    // The preflight refuses only a body over the default item cap. Carry the
    // parsed start on the valid fixture item, padded so the body without its
    // instruction list or roster is `cap + over` bytes, with no chart positions.
    let cap = crate::snapshots::MAX_SNAPSHOT_ITEM_WIRE_BYTES;
    let bare = |item: &SnapshotItem| {
        let mut item = item.clone();
        item.session_start.as_mut().unwrap().instruction_files = None;
        if item
            .session_start
            .as_deref_mut()
            .is_some_and(crate::snapshots::SnapshotSessionStart::clear_mcp_servers)
        {
            item.session_start = None;
        }
        item
    };
    let size = |item: &SnapshotItem| counted_wire_sizes(&counted_request(vec![item]))[0];
    let carrier = |over: usize| {
        let mut carrier = crate::snapshots::cache_adapter_tests::cache_fixture_item();
        crate::snapshots::clear_counted_request_positions(&mut carrier);
        carrier.session_start = open.session_start.clone();
        let pad = |item: &mut SnapshotItem, chars: usize| {
            item.session_display_name = Some("x".repeat(chars));
            item.snapshot_fingerprint =
                crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, item);
            size(&bare(item))
        };
        let unpadded = pad(&mut carrier, 0);
        assert_eq!(pad(&mut carrier, cap + over - unpadded), cap + over);
        carrier
    };
    let preflight = |item: &SnapshotItem| {
        preflight_snapshot_request(&counted_request(vec![item]), cap, |request, _| {
            Ok(request.snapshots[0].clone())
        })
    };
    check_finish_dispatch_limit(&open);
    check_missing_files_make_no_room(&open);
    // At the item limit a list with a missing file sheds what the whole list
    // sheds, though its own bytes fit.
    let mut full = carrier(0);
    let spare = size(&with_opening_files(&full, false, "Read", true)) - cap - 1;
    let name = full.session_display_name.as_mut().unwrap();
    name.truncate(name.len() - spare);
    full.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::Codex, &full);
    let [whole, short] =
        [false, true].map(|missing| with_opening_files(&full, missing, "Read", true));
    assert!(size(&whole) == cap + 1 && size(&short) < cap);
    for item in [whole, short] {
        let sent = preflight(&item).unwrap();
        assert!(sent.session_start.unwrap().instruction_files.is_none());
    }
    // An item that fit before the list still sends every earlier field.
    let open = carrier(0);
    let mut before = open.clone();
    assert!(before
        .session_start
        .as_mut()
        .unwrap()
        .instruction_files
        .take()
        .is_some());
    let sent = preflight_snapshot_request(
        &counted_request(vec![&open]),
        size(&before),
        |request, _| Ok(request.snapshots[0].clone()),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(sent).unwrap(),
        serde_json::to_value(before).unwrap()
    );
    // At the tighter limit both display fields have to go.
    assert!(size(&open) > cap);
    let trimmed = preflight(&open).unwrap();
    assert_eq!(roster(&trimmed), 0);
    // Held: over the cap even without the roster, refused whole,
    // nothing sent now; the scalar waits on the item.
    assert!(preflight(&carrier(1)).is_err());

    for item in [&item, &open, &private, &trimmed] {
        assert_eq!(scalar(item), Some(deferred));
    }
    let again = parse_prelude(std::io::Cursor::new(body.as_bytes())).unwrap();
    assert_eq!(again.system_prompt_chars(), system);
}

/// `item` after the upload policy, with two opening files of `tool`, the second
/// one missing or not, and names on or off.
fn with_opening_files(item: &SnapshotItem, missing: bool, tool: &str, names: bool) -> SnapshotItem {
    let mut item = item.clone();
    let start = item.session_start.as_mut().unwrap();
    start.policy_applied = false;
    start.opening_request_count = Some(2);
    start.files_missing = u64::from(missing);
    start.file_candidates = vec![Default::default(), Default::default()];
    for (index, file) in start.file_candidates.iter_mut().enumerate() {
        file.repo_path = Some(format!("docs/{index}.md"));
        file.path_hash = Some(format!("hash{index}"));
        file.row.tool = tool.into();
        file.row.missing = missing && index == 1;
    }
    let policy = SnapshotUploadPolicy {
        session_titles_enabled: names,
        workspace_labels_enabled: names,
        session_attribution_enabled: true,
        ..Default::default()
    };
    crate::upload_policy::apply_upload_policy_with_scheduler_labels(
        SnapshotSource::Codex,
        std::slice::from_mut(&mut item),
        policy,
        false,
        true,
    );
    let files = &item.session_start.as_ref().unwrap().opening_files;
    assert_eq!(files.len(), 2 - usize::from(missing));
    let sent = if names { tool } else { "other" };
    assert!(files.iter().all(|file| file.tool == sent));
    item
}

/// [money] A missing opening file makes no room: at each limit the item keeps
/// the dispatch, instruction files and fingerprint it has with the whole list,
/// also when the tool of the missing file is sent under another name.
fn check_missing_files_make_no_room(open: &SnapshotItem) {
    use crate::snapshots::{claude_request_identity::item_bytes, snapshot_fingerprint};
    let source = SnapshotSource::Codex;
    let mut item = open.clone();
    item.host_dispatch = Some(Default::default());
    item.snapshot_fingerprint = snapshot_fingerprint(source, &item);
    for (tool, names) in [("Read", true), ("x", false), ("a_longer_tool_name", false)] {
        let [whole, short] =
            [false, true].map(|missing| with_opening_files(&item, missing, tool, names));
        let all = item_bytes(&whole);
        assert_eq!(item_bytes(&short), all, "{tool}");
        let mut unlisted = whole.clone();
        unlisted.session_start.as_mut().unwrap().instruction_files = None;
        let without_files = item_bytes(&unlisted);
        for (limit, dispatch, files) in [
            (all, true, true),
            (all - 1, true, false),
            (without_files - 1, false, false),
        ] {
            let [whole, short] = [&whole, &short].map(|item| {
                let mut item = item.clone();
                crate::snapshot_sync::finish::fit_host_dispatch(source, &mut item, 0, limit);
                let start = item.session_start.unwrap();
                let kept = (
                    item.host_dispatch.is_some(),
                    start.instruction_files.is_some(),
                );
                assert_eq!(kept, (dispatch, files), "{tool} {limit}");
                item.snapshot_fingerprint
            });
            assert_eq!(whole, short, "{tool} {limit}");
        }
    }
}

/// [money] Finish after policy with a supported dispatch and nonzero reserve.
/// At the old limit the entire old item, including its fingerprint, survives.
fn check_finish_dispatch_limit(open: &SnapshotItem) {
    use crate::snapshots::{claude_request_identity::item_bytes, snapshot_fingerprint};
    let source = SnapshotSource::Codex;
    let mut item = open.clone();
    item.host_dispatch = Some(Default::default());
    crate::upload_policy::apply_upload_policy_with_scheduler_labels(
        source,
        std::slice::from_mut(&mut item),
        SnapshotUploadPolicy {
            session_attribution_enabled: true,
            ..Default::default()
        },
        false,
        true,
    );
    assert!(item.host_dispatch.is_some());
    let mut old = item.clone();
    assert!(old
        .session_start
        .as_mut()
        .unwrap()
        .instruction_files
        .take()
        .is_some());
    old.snapshot_fingerprint = snapshot_fingerprint(source, &old);
    item.snapshot_fingerprint = snapshot_fingerprint(source, &item);
    let reserve = 37;
    let cap = item_bytes(&old) + reserve;
    assert!(item_bytes(&item) + reserve > cap);
    for limit in [cap, cap - 1] {
        let mut actual = item.clone();
        crate::snapshot_sync::finish::fit_host_dispatch(source, &mut actual, reserve, limit);
        if limit < cap {
            old.host_dispatch = None;
            old.snapshot_fingerprint = snapshot_fingerprint(source, &old);
        }
        assert_eq!(json!(actual), json!(old));
    }
}

/// [behaviour] Active time travels on the next ordinary send, never on its own.
#[test]
fn active_seconds_leave_identity_and_the_send_decision_unchanged() {
    use crate::snapshots::{snapshot_fingerprint, snapshot_semantic_component_hashes};
    for source in [SnapshotSource::ClaudeCode, SnapshotSource::Codex] {
        let progress = || SnapshotUploadProgress::new(
            format!("{:064x}", 99),
            snapshot_quarantine_witness(source),
        );
        let mut plain = crate::snapshots::cache_adapter_tests::cache_fixture_item();
        plain.active_seconds = None;
        plain.snapshot_fingerprint = snapshot_fingerprint(source, &plain);
        let mut timed = plain.clone();
        timed.active_seconds = Some(0);
        assert_eq!(snapshot_fingerprint(source, &timed), plain.snapshot_fingerprint);
        assert_eq!(snapshot_semantic_component_hashes(source, &timed),
            snapshot_semantic_component_hashes(source, &plain));
        assert_eq!(snapshot_upload_body_witness(&timed), snapshot_upload_body_witness(&plain));
        let (posts, ack) = counted_pass_for(source, &[plain], progress());
        assert_eq!(posts.len(), 1);
        assert!(counted_pass_for(source, std::slice::from_ref(&timed), ack).0.is_empty());
        let (posts, _) = counted_pass_for(source, &[timed], progress());
        assert_eq!(serde_json::to_value(&posts[0][0]).unwrap()["active_seconds"], 0);
    }
}
