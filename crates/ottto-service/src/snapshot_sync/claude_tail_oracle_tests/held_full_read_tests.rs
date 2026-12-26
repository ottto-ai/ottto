//! A family an identity-incomplete census record holds, through the production
//! scan: its money rows while held, and what its one verifying Full restores
//! when the file keeps growing and when the session has ended.
use super::*;

const LATER: &str = "2026-08-02T07:04:00Z";
const LAST: &str = "2026-08-02T07:06:00Z";

fn child() -> String {
    format!("{ROOT}_agent-000")
}

/// A response line of the subagent, marked as its transcript marks it.
fn side_line(request: &str, at: &str, tokens: u64) -> String {
    let mut line: serde_json::Value =
        serde_json::from_str(&line(ROOT, request, at, tokens)).unwrap();
    line["isSidechain"] = json!(true);
    line["agentId"] = json!("000");
    line.to_string() + "\n"
}

/// A response that writes a large prompt to the cache and reads none of it: a
/// cache rebuild row.
fn rebuild_line(request: &str, at: &str) -> String {
    let mut line: serde_json::Value = serde_json::from_str(&line(ROOT, request, at, 6)).unwrap();
    let usage = &mut line["message"]["usage"];
    usage["cache_read_input_tokens"] = json!(0);
    usage["cache_creation_input_tokens"] = json!(40_000);
    usage["cache_creation"] =
        json!({"ephemeral_5m_input_tokens": 40_000, "ephemeral_1h_input_tokens": 0});
    line.to_string() + "\n"
}

/// Two accounts, a switch, a side call, an evidence gap and tagged rows
/// (`placement_corpus`), plus one response without any request identity.
fn held_family(name: &str) -> (Corpus, PathBuf, PathBuf) {
    let (c, root) = placement_corpus(name);
    let agent = c.root.join(format!("{ROOT}/subagents/agent-000.jsonl"));
    std::fs::write(&agent, side_line("agent", "2026-08-02T07:03:00Z", 5)).unwrap();
    let mut unnamed: serde_json::Value =
        serde_json::from_str(&line(ROOT, "unnamed", "2026-08-02T07:03:30Z", 4)).unwrap();
    unnamed.as_object_mut().unwrap().remove("requestId");
    unnamed["message"].as_object_mut().unwrap().remove("id");
    append(&root, &(unnamed.to_string() + "\n"));
    (c, root, agent)
}

fn holds(index: &ScanIndex, key: &str) -> bool {
    use crate::snapshots::claude_request_census::ClaudeRequestCensusShape;
    let record = index.claude_request_census_for_test().get(key).unwrap();
    assert_eq!(
        record.shape_for_test(),
        ClaudeRequestCensusShape::IdentityIncomplete
    );
    record.unverified_for_test()
}

/// The committed first read with the root's record unverified, as a Tail
/// without a verified predecessor leaves it.
fn held_first_read(c: &Corpus, session: &StateV2ColdSession, index: ScanIndex, key: &str) -> ScanIndex {
    let mut prior = commit(session, page(c, index, 100, true));
    assert!(!holds(&prior, key), "a first Full verifies its record");
    let record = prior
        .claude_request_census_for_test()
        .get(key)
        .unwrap()
        .clone();
    prior
        .claude_request_census_mut_for_test()
        .insert_for_test(key, record.with_unverified_for_test(true));
    prior
}

/// `commit`, with the held files' re-reads queued where the service's finish
/// queues them: after the accepted fingerprints, before the context ACKs.
fn commit_queued(c: &Corpus, session: &StateV2ColdSession, mut page: Page) -> ScanIndex {
    page.finish();
    let mut progress = e2_progress();
    assert_eq!(
        upload(&page.scan.snapshots, &mut progress, ack).0.unwrap(),
        ResumableUploadResult::Completed
    );
    page.index
        .record_accepted_snapshot_fingerprints(&progress.accepted_fingerprints);
    page.scan
        .queue_identity_hold_rereads(&mut page.index, &c.roots(), 183);
    accept_upload_context_acks_for_test(
        &mut page.index,
        &page.scan.snapshots,
        &progress.fresh_context_body_acks,
    );
    session.save_reload(&mut page.index)
}

fn rebuild_rows(result: &RouteResult) -> usize {
    result.snapshots[ROOT]["cache_observations"]["operations"]
        .as_array()
        .map_or(0, Vec::len)
}

fn cold_result(c: &Corpus) -> RouteResult {
    let cold = result(&page(c, ScanIndex::default(), 100, false), Mode::ColdFull);
    assert!(accounts(&cold).len() >= 2, "two placed accounts");
    for session in [ROOT.to_owned(), child()] {
        assert!(
            cold.snapshots[&session]["cache_observations"].is_object(),
            "positive control: the cold Full carries {session}'s cache rows"
        );
    }
    assert!(rebuild_rows(&cold) > 0, "positive control: a rebuild row");
    cold
}

/// A held page carries every money row the cold Full does and keeps back the
/// cache rows and context numbers of the whole family.
fn assert_held_page(c: &Corpus, held: &Page) {
    assert_eq!(held.modes.0, 0, "the growth is read by Tail");
    let cold = cold_result(c);
    let read = result(held, Mode::Restart);
    let mut differences = Vec::new();
    money_oracle::entity_differences(&cold, &read, &mut differences);
    assert_eq!(differences, Vec::<String>::new(), "money rows while held");
    money_oracle::assert_placement_equivalent(&cold, &read);
    for session in [ROOT.to_owned(), child()] {
        let body = &read.snapshots[&session];
        assert_eq!(body["context_posture_withheld"], "unknown_birth");
        assert!(body["cache_observations"].is_null(), "{session}");
    }
}

/// [money] A held session in constant use: the page read while it is held
/// carries the cold Full's money rows, and its verifying read happens although
/// the file grew again after it was queued. That page's bodies, cache rows
/// included, equal the cold Full's.
#[test]
fn a_held_growing_session_gets_its_full_read_and_every_row_back() {
    with_e2(|| {
        let (c, root, agent) = held_family("held-growing");
        let key = root.to_string_lossy().into_owned();
        let (session, index) = StateV2ColdSession::publish(
            Source::Claude,
            &ScanIndex::default(),
            &c.base.join("state"),
        );
        let prior = held_first_read(&c, &session, index, &key);
        let hints = [root.clone(), agent.clone()];

        append(&root, &rebuild_line("while-held", LATER));
        append(&agent, &side_line("agent-while-held", LATER, 3));
        let held = hinted(&c, prior, 100, true, &hints);
        assert_held_page(&c, &held);
        let prior = commit_queued(&c, &session, held);
        assert!(holds(&prior, &key));
        assert!(
            prior.files[&key].source_file_fingerprint.is_empty(),
            "the re-read is queued"
        );

        append(&root, &line(ROOT, "after-queue", LAST, 8));
        append(&agent, &side_line("agent-after-queue", LAST, 2));
        let read = hinted(&c, prior, 100, true, &hints);
        assert_eq!(read.modes.0, 1, "one Full: the held file");
        assert!(read.modes.1 > 0, "the subagent still reads by Tail");
        assert!(!holds(&read.index, &key), "the Full verifies the record");
        money_oracle::assert_equivalent(&cold_result(&c), &result(&read, Mode::Restart));
        let prior = commit_queued(&c, &session, read);
        assert!(!prior.files[&key].source_file_fingerprint.is_empty());
        let quiet = page(&c, prior, 100, true);
        assert_eq!(quiet.modes.0, 0, "no further Full");
        assert!(quiet.scan.snapshots.is_empty(), "nothing is owed");
    });
}

/// [money] A session that ended while held still gets its verifying read,
/// without any new line in the file, and is offered again with the cold
/// Full's money rows and context numbers. That read is of the held file only.
/// Its cache rows come back with it unless another family file, read on from
/// its saved place, is outside the page: the cache rows' in-batch rule.
#[test]
fn a_session_that_ended_while_held_is_read_full_and_offered_again() {
    for subagent_grew in [false, true] {
        with_e2(|| {
            let (c, root, agent) = held_family(&format!("held-ended-{subagent_grew}"));
            let key = root.to_string_lossy().into_owned();
            let (session, index) = StateV2ColdSession::publish(
                Source::Claude,
                &ScanIndex::default(),
                &c.base.join("state"),
            );
            let prior = held_first_read(&c, &session, index, &key);

            append(&root, &rebuild_line("last", LATER));
            if subagent_grew {
                append(&agent, &side_line("agent-last", LATER, 3));
            }
            let held = hinted(&c, prior, 100, true, &[root.clone(), agent]);
            assert_eq!(held.modes.0, 0, "the growth is read by Tail");
            let withheld = result(&held, Mode::Restart).snapshots[ROOT].clone();
            assert_eq!(withheld["context_posture_withheld"], "unknown_birth");
            assert!(withheld["cache_observations"].is_null());
            let prior = commit_queued(&c, &session, held);

            // No append and no watcher hint: the queue alone selects the file.
            let read = page(&c, prior, 100, true);
            assert_eq!(read.modes, (1, 0, 0), "one Full: the held file");
            assert!(!holds(&read.index, &key), "the Full verifies the record");
            assert!(body(&read, &child()).is_none(), "the held file only");
            let mut offered = twin(&read);
            offered.finish();
            assert!(
                body(&offered, ROOT).is_some(),
                "the released body differs from the accepted one, so it goes up"
            );
            let (cold, read) = (cold_result(&c), result(&read, Mode::Restart));
            let (cold, read) = (&cold.snapshots[ROOT], &read.snapshots[ROOT]);
            let context = [
                "context_posture_withheld",
                "peak_context_fill_tokens",
                "context_request_count",
            ];
            for field in money_oracle::FIELDS.iter().chain(&context) {
                assert_eq!(read[*field], cold[*field], "{field}");
            }
            if subagent_grew {
                assert!(read["cache_observations"].is_null());
            } else {
                for field in ["cache_observations", "cache_pause_counts"] {
                    assert_eq!(read[field], cold[field], "{field}");
                }
            }
        });
    }
}
