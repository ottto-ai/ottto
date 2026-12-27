use super::*;
use crate::snapshot_sync::head_conflict_answer_tests::{self, selected_page};
use crate::snapshot_sync::tests::class_split_tests::{fresh_progress, HeadStore};
use crate::snapshot_sync::ResumableUploadResult;
use crate::snapshots::SnapshotActivityCount;
use serde_json::{json, Value};

const FIRST: &str = "12345678-abcd-4234-8234-123456789abc";
const SECOND: &str = "22345678-abcd-4234-8234-123456789abc";

/// A session with calls of two connectors logged by id, of one that has the
/// shared name in the log, and of two other tools.
fn session(cache: bool, first: u64) -> SnapshotItem {
    let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
    if !cache {
        item.cache_observations = None;
        item.cache_observations_state = None;
    }
    item.request_count += first;
    item.snapshot_fingerprint =
        crate::snapshots::snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
    item.tool_usage = Some(
        [
            (format!("mcp__{FIRST}__search"), first),
            (format!("mcp__{SECOND}__search"), 2),
            ("Read".to_string(), 4),
            ("mcp__demo__search".to_string(), 1),
            ("mcp__other-connectors__search".to_string(), 1),
        ]
        .map(|(name, count)| SnapshotActivityCount { name, count })
        .into(),
    );
    item
}

type Request<'a, 'b> = &'a SnapshotBatchRequest<&'b SnapshotItem>;

/// One upload page of the real uploader, whose every answer is also checked
/// against the session as read. Returns the bodies `send` posted.
fn page(
    progress: &mut SnapshotUploadProgress,
    item: &SnapshotItem,
    send: impl FnMut(Request, &mut Vec<Value>) -> Result<SnapshotBatchResponse>,
) -> Vec<Value> {
    let (result, sent) = page_result(progress, item, send);
    assert_eq!(result, ResumableUploadResult::Completed);
    sent
}

fn page_result(
    progress: &mut SnapshotUploadProgress,
    item: &SnapshotItem,
    mut send: impl FnMut(Request, &mut Vec<Value>) -> Result<SnapshotBatchResponse>,
) -> (ResumableUploadResult, Vec<Value>) {
    let mut sent = Vec::new();
    let (result, _) = selected_page(
        progress,
        std::slice::from_ref(item),
        1_800_000_000,
        |_| 0,
        |_| false,
        |request, _| send(request, &mut sent),
        false,
        Some(SnapshotSource::ClaudeCode),
    );
    (result.unwrap(), sent)
}

/// The server's side: stores the body and answers, checked as the client does.
fn post(
    store: &mut HeadStore,
    request: Request,
    sent: &mut Vec<Value>,
) -> Result<SnapshotBatchResponse> {
    let wire = serde_json::to_value(request)?;
    sent.extend(wire["snapshots"].as_array().unwrap().iter().cloned());
    let response = store.post(request, &wire);
    response.validate_entity_ack_with_head_cas(request, false)?;
    Ok(response)
}

/// [money] A settled session is not sent again for its names, with cache rows
/// and without. When it grows it goes up once, as a whole
/// list under the shared name with every call in it, and then stays quiet.
#[test]
fn a_session_is_not_sent_again_for_the_name_it_goes_up_under() {
    for cache in [false, true] {
        let mut store = HeadStore::default();
        let mut progress = fresh_progress();
        let item = session(cache, 3);
        let before = page(&mut progress, &item, |r, sent| post(&mut store, r, sent));
        assert!(before[0]["tool_usage"].to_string().contains(FIRST));

        let named = |progress: &mut _, store: &mut HeadStore, item: &_| {
            page(progress, item, |request, sent| {
                send_named(request, |request| post(store, request, sent))
            })
        };
        assert!(named(&mut progress, &mut store, &item).is_empty());

        let grown = session(cache, 5);
        let sent = named(&mut progress, &mut store, &grown);
        assert_eq!(sent.len(), 1);
        assert!(!sent[0].to_string().contains("2345678-"));
        assert_eq!(
            sent[0]["tool_usage"],
            json!([
                {"name": "mcp__other-connectors__search", "count": 8},
                {"name": "Read", "count": 4},
                {"name": "mcp__demo__search", "count": 1},
            ])
        );
        assert_eq!(sent[0]["snapshot_fingerprint"], grown.snapshot_fingerprint);
        // The body the server holds for the session is the new one alone.
        let held = &store.bodies[&grown.source_session_id].1;
        assert_eq!(held["tool_usage"], sent[0]["tool_usage"]);
        assert!(named(&mut progress, &mut store, &grown).is_empty());
    }
}

/// The server can hold cache rows this Mac never learned. Its answer then
/// carries that state and the digest it gives the sent body. The digest kept
/// is the one the session as read has with that state.
#[test]
fn an_answer_with_the_servers_cache_rows_keeps_the_logged_names_digest() {
    let mut item = session(true, 3);
    let mut state = item.cache_observations_state.clone().unwrap();
    state["coverage"] = "partial".into();
    state["omitted_observation_count"] = 1.into();
    let mut store = HeadStore::default();
    let mut progress = fresh_progress();
    let sent = page(&mut progress, &item, |request, sent| {
        send_named(request, |request| {
            let mut response = post(&mut store, request, sent)?;
            let reference = &mut response.accepted_entities[0];
            reference.cache_observations_state = Some(state.clone());
            reference.body_witness_digest =
                snapshot_upload_body_witness_with_cache_state(request.snapshots[0], &state);
            response.validate_entity_ack_with_head_cas(request, false)?;
            Ok(response)
        })
    });
    assert_eq!(sent.len(), 1);
    // The next read of the session has the server's rows.
    item.cache_observations_state = Some(state);
    let again = page(&mut progress, &item, |_, _| panic!("sent again"));
    assert!(again.is_empty());
}

/// The names can change between the two probes that fetch a session's head.
/// The second probe is held, nothing is stored for it, and its retry settles.
#[test]
fn a_second_probe_that_conflicts_settles_on_its_retry() {
    let probe = cache_head_probe(&session(true, 3));
    let mut store = HeadStore::default();
    let mut progress = fresh_progress();
    page(&mut progress, &probe, |r, sent| post(&mut store, r, sent));

    let probes = |progress: &mut _, store: &mut HeadStore| {
        let mut sent = Vec::new();
        bootstrap_cache_heads(
            std::slice::from_ref(&probe),
            "connector-names",
            progress,
            |items, cas| {
                let mut request = head_conflict_answer_tests::request(items.to_vec());
                request.source = SnapshotSource::ClaudeCode.api_slug().into();
                send_named(&request, |request| {
                    let wire = if cas {
                        serde_json::to_value(request.wire_with_head_cas())?
                    } else {
                        serde_json::to_value(request)?
                    };
                    assert!(!wire.to_string().contains("2345678-"));
                    sent.push(cas);
                    let response = store.post(request, &wire);
                    response.validate_entity_ack_with_head_cas(request, cas)?;
                    Ok(response)
                })
            },
            |_| Ok(()),
        )
        .unwrap();
        sent
    };
    store.stored.clear();
    assert_eq!(probes(&mut progress, &mut store), [true]);
    assert!(cache_head_probe_held(&progress, &probe) && store.stored.is_empty());
    let due = progress
        .active_quarantine_retries
        .insert(probe.snapshot_fingerprint.clone());
    assert!(due);
    assert_eq!(probes(&mut progress, &mut store), [false, true]);
    let head = progress
        .accepted_cache_heads
        .get(&cache_session_key(&probe.source_session_id));
    assert_eq!(head, Some(&store.heads[&probe.source_session_id].0));
}

/// The server stores a grown session, its answer is lost, and the names change
/// before the next send. That send conflicts, one more full send settles it,
/// and the session is then quiet.
#[test]
fn a_lost_answer_before_the_names_change_costs_one_more_full_send() {
    let mut store = HeadStore::default();
    let mut progress = fresh_progress();
    let item = session(true, 3);
    page(&mut progress, &item, |r, sent| post(&mut store, r, sent));

    let grown = session(true, 5);
    let mut unanswered = grown.clone();
    unanswered.cache_base_head_etag = Some(store.heads[&item.source_session_id].0.clone());
    let mut request = head_conflict_answer_tests::request(vec![&unanswered]);
    request.source = SnapshotSource::ClaudeCode.api_slug().into();
    let lost = post(&mut store, &request, &mut Vec::new()).unwrap();
    assert_eq!(lost.accepted_entities.len(), 1);
    store.stored.clear();

    let named = |progress: &mut _, store: &mut HeadStore| {
        page_result(progress, &grown, |request, sent| {
            send_named(request, |request| post(store, request, sent))
        })
    };
    let (result, sent) = named(&mut progress, &mut store);
    assert!(matches!(
        result,
        ResumableUploadResult::Deferred { count: 1, .. }
    ));
    assert!(sent.len() == 1 && store.stored.is_empty());
    let refused = sent[0]["semantic_envelope"]["revision_v2_hash"].clone();

    let due = progress
        .active_quarantine_retries
        .insert(grown.snapshot_fingerprint.clone());
    assert!(due);
    let (result, sent) = named(&mut progress, &mut store);
    assert_eq!(result, ResumableUploadResult::Completed);
    assert!(sent.len() == 1 && store.stored.len() == 1);
    // The answer names the very revision the server refused.
    let answer = &sent[0]["semantic_envelope"];
    assert!(refused.is_string() && answer["rescan_from_revision_hash"] == refused);
    assert_eq!(answer["forced_full_rescan"], true);
    assert!(sent[0]["cache_observations"].is_object());
    progress.active_quarantine_retries.clear();
    assert!(named(&mut progress, &mut store).1.is_empty());
}

/// Only Claude Code logs a connector by id. A request of another app, and one
/// without such a name, goes out as it is.
#[test]
fn a_request_without_such_a_name_is_not_copied() {
    let named = session(false, 3);
    let mut plain = named.clone();
    plain.tool_usage.as_mut().unwrap().drain(..2);
    for (source, item) in [
        (SnapshotSource::Codex, &named),
        (SnapshotSource::ClaudeCode, &plain),
    ] {
        let mut request = crate::snapshot_sync::head_conflict_answer_tests::request(vec![item]);
        request.source = source.api_slug().into();
        let result = send_named(&request, |request| {
            assert!(std::ptr::eq(request.snapshots[0], item));
            Err(anyhow::anyhow!("not sent"))
        });
        assert!(result.is_err());
    }
}

/// The server refuses a whole request for one repeated, too long or oddly
/// spelled name. Names cut at the reader's limit can become equal here.
#[test]
fn the_shared_names_are_ones_the_server_accepts() {
    let long = |server: &str| {
        let name = format!("mcp__{server}__{}", "x".repeat(128));
        name[..128].to_string()
    };
    let names = [
        long(FIRST),
        long(SECOND),
        long(&format!("claude_ai_{FIRST}")),
        long("0123456789abcdef"),
        long(&format!("demo__{FIRST}")),
    ];
    let mut item = session(false, 3);
    let rows = names.map(|name| SnapshotActivityCount { name, count: 2 });
    item.tool_usage = Some(rows.into());
    item.tool_usage_truncated = true;
    let sent = crate::upload_policy::name_connectors(&item).unwrap();
    // Fewer rows after adding up: the list was still cut by the reader.
    assert!(sent.tool_usage_truncated);
    let sent = sent.tool_usage.unwrap();
    assert_eq!(sent.iter().map(|row| row.count).sum::<u64>(), 10);
    let names: BTreeSet<&str> = sent.iter().map(|row| row.name.as_str()).collect();
    // The first two are one row.
    assert_eq!((names.len(), sent.len()), (4, 4));
    for name in names {
        let plain = |c: char| c.is_ascii_alphanumeric() || "_.:-".contains(c);
        assert!(name.len() <= 128 && name.chars().all(plain), "{name}");
        assert!(name.contains("__other-connectors__x"), "{name}");
    }
}
