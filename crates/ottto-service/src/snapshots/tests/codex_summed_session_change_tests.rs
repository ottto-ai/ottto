/// One session in two compressed files: the person went back to an earlier
/// message, and the provider went on in a second file named after both ids.
fn reverted_session(c: &Corpus) -> [PathBuf; 2] {
    let paths = [
        c.sessions
            .join(format!("rollout-2026-10-07T09-00-00-{MAIN}.jsonl.zst")),
        c.sessions.join(format!(
            "rollout-2026-10-07T09-01-00-{MAIN}_{OTHER}.jsonl.zst"
        )),
    ];
    let mut second: Value = serde_json::from_str(header(MAIN, Some("a")).trim_end()).unwrap();
    second["timestamp"] = json!("2026-10-07T09:01:00Z");
    second["payload"]["timestamp"] = json!("2026-10-07T09:01:00Z");
    second["payload"]["history_base"] =
        json!({"thread_id": MAIN, "end_ordinal_exclusive": 1, "end_byte_offset": 1});
    let later = (turn(1) + &turn(2) + &turn(3)).replace("T10:00:00Z", "T10:01:00Z");
    let bodies = [
        rollout(MAIN, Some("a")),
        (second.to_string() + "\n" + &later).into_bytes(),
    ];
    for (path, body) in paths.iter().zip(bodies) {
        fs::write(path, codex_rollout_carry::codex_archive_bytes(&body)).unwrap();
    }
    paths
}

/// Settle that session's one summed body, then reload as a restart does.
fn settled_reverted_session(c: &Corpus) -> ([PathBuf; 2], StateV2ColdSession, ScanIndex) {
    let paths = reverted_session(c);
    let (session, prior) = c.publish();
    let (_, first, posts, _) = accepted_page(&c.roots(), prior, 100, &[]);
    assert_eq!(posts.len(), 1, "one summed body");
    assert_eq!(first.snapshots.len(), 1);
    assert_eq!(first.snapshots[0].request_count, 5);
    let index = ScanIndex::load(session.path()).unwrap();
    (paths, session, index)
}

/// How often this test counted `label` for joined Codex sessions.
fn joined_count(label: &'static str) -> u64 {
    tail_source::counters::total("codex_joined_session", label)
}

/// [regress] [money] The provider moves the files of a settled summed session
/// to its archive folder, at once or one by one across restarts, or after a
/// walk saw them under both names and left freshness debt under the new one.
/// The saved records follow each file: every walk completes with no loss,
/// replays no usage and sends nothing again.
#[test]
fn moved_summed_session_keeps_its_records_and_the_walk_completes() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, moves) in [
        ("at once", &[&[0, 1][..]][..]),
        ("one by one", &[&[1][..], &[0][..]][..]),
        ("both names first", &[&[0, 1][..]][..]),
    ] {
        let c = Corpus::new();
        let (mut paths, session, mut index) = settled_reverted_session(&c);
        let accepted = index.accepted_snapshot_fingerprints.clone();
        let archived = |path: &Path| c.archived.join(path.file_name().unwrap());
        if case == "both names first" {
            for path in &paths {
                fs::hard_link(path, archived(path)).unwrap();
            }
            e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
            let (_, _, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
            assert!(posts.is_empty(), "{case}: nothing is sent again");
            index = ScanIndex::load(session.path()).unwrap();
            for path in &paths {
                let key = local_index_key(&archived(path));
                let head = state_v2::load_head(&index, &key, u32::MAX).unwrap();
                assert!(
                    head.is_some_and(|head| {
                        head.table.contains_key(&state_v2::Collection::Revisions)
                    }),
                    "{case}: the new name holds freshness debt"
                );
            }
        }
        for step in moves.iter().chain([&[][..]].iter()) {
            for file in *step {
                let to = archived(&paths[*file]);
                let linked = fs::hard_link(&paths[*file], &to);
                assert!(linked.is_ok() || case == "both names first", "{linked:?}");
                fs::remove_file(&paths[*file]).unwrap();
                paths[*file] = to;
            }
            e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
            let (next, scan, posts, consumed) = accepted_page(&c.roots(), index, 100, &[]);
            assert!(posts.is_empty(), "{case} {step:?}: nothing is sent again");
            assert_eq!(consumed, 0, "{case} {step:?}: no usage is replayed");
            assert_eq!(
                (
                    scan.census_complete,
                    scan.unreadable_path_count,
                    scan.ownership_incomplete_file_count
                ),
                (true, 0, 0),
                "{case} {step:?}"
            );
            let keys = paths.each_ref().map(|path| local_index_key(path));
            assert_eq!(
                next.files.keys().cloned().collect::<BTreeSet<_>>(),
                BTreeSet::from(keys)
            );
            let mark = codex_file_join::member_set_witness_of(
                next.files
                    .iter()
                    .map(|(key, entry)| (key.clone(), entry.source_file_fingerprint.as_str())),
            );
            assert!(
                next.files
                    .values()
                    .all(|entry| entry.codex_joined_member_set.as_ref() == Some(&mark)),
                "{case} {step:?}: one mark names the files where they are"
            );
            assert_eq!(next.accepted_snapshot_fingerprints, accepted);
            index = ScanIndex::load(session.path()).unwrap();
        }
    }
    assert_eq!(joined_count("move_not_carried"), 0);
}

/// [money] A file under a moved file's name that is another file on disk never
/// takes over the saved records, not even as an exact copy with the same size
/// and mtime. The session stays held and nothing is sent.
#[test]
fn another_file_under_a_moved_name_never_takes_the_saved_records() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, other_content) in [("copy", false), ("other content", true)] {
        let c = Corpus::new();
        let (paths, _session, mut index) = settled_reverted_session(&c);
        let files = serde_json::to_value(&index.files).unwrap();
        let to = c.archived.join(paths[1].file_name().unwrap());
        let body = if other_content {
            grown_archive(&paths[1])
        } else {
            fs::read(&paths[1]).unwrap()
        };
        fs::write(&to, body).unwrap();
        let modified = fs::metadata(&paths[1]).unwrap().modified().unwrap();
        fs::File::options()
            .write(true)
            .open(&to)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        fs::remove_file(&paths[1]).unwrap();
        let before = joined_count("move_not_carried");
        e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
        let (next, scan, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
        assert!(posts.is_empty(), "{case}: nothing is sent");
        assert!(!scan.census_complete, "{case}: the session stays held");
        assert_eq!(serde_json::to_value(&next.files).unwrap(), files, "{case}");
        assert_eq!(joined_count("move_not_carried"), before + 1, "{case}");
    }
}

/// The saved state of an older version: the sum's counts were not saved.
fn without_sent_counts(session: &StateV2ColdSession, mut index: ScanIndex) -> ScanIndex {
    for (_, entry) in index.files.slots_mut() {
        entry.make_mut().codex_sent_counts = None;
    }
    session.save_reload(&mut index)
}

/// A later time for this test's clock; the real clock returns on drop.
struct Later;
impl Later {
    fn by(seconds: u64) -> Self {
        sampled_scan::set_test_now(Some(sampled_scan::now_seconds() + seconds));
        Self
    }
    /// The next full read of a summed session is due.
    fn read_is_due() -> Self {
        Self::by(sampled_audit::GROWTH_FULL_INTERVAL + 1)
    }
}
impl Drop for Later {
    fn drop(&mut self) {
        sampled_scan::set_test_now(None);
    }
}

/// `path`'s rollout with one more request, as the provider would archive it.
fn grown_archive(path: &Path) -> Vec<u8> {
    let plain = zstd::stream::decode_all(fs::File::open(path).unwrap()).unwrap();
    codex_rollout_carry::codex_archive_bytes(&[plain, turn(4).into_bytes()].concat())
}

/// [money] A settled summed session lost one file and another one grew. That
/// is not proof of a change alone, so the walk stays open and nothing moves.
#[test]
fn changed_summed_session_with_a_lost_file_stays_held() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (paths, _session, mut index) = settled_reverted_session(&c);
    let files = serde_json::to_value(&index.files).unwrap();
    fs::write(&paths[1], grown_archive(&paths[1])).unwrap();
    fs::remove_file(&paths[0]).unwrap();
    e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
    let (next, scan, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
    assert!(posts.is_empty(), "nothing is sent");
    assert!(!scan.census_complete, "the session stays held");
    assert_eq!(serde_json::to_value(&next.files).unwrap(), files);
}

/// Codex goes on in a compressed rollout: it unpacks the file under its plain
/// name, removes the compressed one and appends `later`.
fn resume_compressed(path: &Path, later: &str) -> PathBuf {
    let plain = path.with_extension("");
    let body = zstd::stream::decode_all(fs::File::open(path).unwrap()).unwrap();
    fs::write(&plain, [body, later.as_bytes().to_vec()].concat()).unwrap();
    fs::remove_file(path).unwrap();
    plain
}

/// The provider compresses a resumed rollout again.
fn compress_again(plain: &Path) {
    let body = fs::read(plain).unwrap();
    let path = plain.with_extension("jsonl.zst");
    fs::write(path, codex_rollout_carry::codex_archive_bytes(&body)).unwrap();
    fs::remove_file(plain).unwrap();
}

/// Two walks over a session resumed after its usage was accepted. Each one
/// completes, holds exactly the files named by `held` and counts them as not
/// fully counted, keeps the saved records and reads and sends no usage.
fn assert_resume_is_disclosed(
    c: &Corpus,
    session: &StateV2ColdSession,
    mut index: ScanIndex,
    held: &[&Path],
) -> ScanIndex {
    let losses = held.len();
    let held = held
        .iter()
        .map(|path| local_index_key(path))
        .collect::<BTreeSet<_>>();
    let files = serde_json::to_value(&index.files).unwrap();
    let accepted = index.accepted_snapshot_fingerprints.clone();
    for walk in 1..=2 {
        e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
        let (next, scan, posts, consumed) = accepted_page(&c.roots(), index, 100, &[]);
        assert!(posts.is_empty(), "walk {walk}: nothing is sent");
        assert_eq!(consumed, 0, "walk {walk}: no usage is read");
        assert_eq!(
            (
                scan.census_complete,
                scan.unreadable_path_count,
                scan.ownership_incomplete_file_count,
                scan.terminal_ownership_incomplete_file_count
            ),
            (true, 0, losses, losses),
            "walk {walk}"
        );
        assert_eq!(
            next.scan_residue_witness
                .as_ref()
                .map(|residue| residue.index_keys.clone()),
            Some(held.clone()),
            "walk {walk}: the held files"
        );
        assert_eq!(serde_json::to_value(&next.files).unwrap(), files);
        assert_eq!(next.accepted_snapshot_fingerprints, accepted);
        index = ScanIndex::load(session.path()).unwrap();
    }
    index
}

/// [regress] [money] The person goes on in one file of a settled summed
/// session. Its compressed name is gone, but the file is not lost.
#[test]
fn resumed_summed_session_is_disclosed_and_the_walk_completes() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (paths, session, index) = settled_reverted_session(&c);
    let plain = resume_compressed(&paths[1], &turn(4));
    assert_resume_is_disclosed(&c, &session, index, &[&paths[0], &plain]);
}

/// Settled compressed single-file sessions whose saved records protect a
/// priority tier.
fn settled_priority_sessions<const N: usize>(
    c: &Corpus,
    ids: [&str; N],
) -> ([PathBuf; N], StateV2ColdSession, ScanIndex) {
    let paths = ids.map(|id| {
        c.sessions
            .join(format!("rollout-2026-10-07T09-00-00-{id}.jsonl.zst"))
    });
    let mut priority: Value = serde_json::from_str(turn(2).trim_end()).unwrap();
    priority["payload"]["service_tier"] = json!("priority");
    for (path, id) in paths.iter().zip(ids) {
        let body = header(id, Some("a")) + &turn(1) + &priority.to_string() + "\n";
        let archive = codex_rollout_carry::codex_archive_bytes(body.as_bytes());
        fs::write(path, archive).unwrap();
    }
    let (session, prior) = c.publish();
    let (_, first, _, _) = accepted_page(&c.roots(), prior, 100, &[]);
    assert_eq!(first.snapshots.len(), N);
    assert!(first.snapshots.iter().all(|item| item.request_count == 2));
    let index = ScanIndex::load(session.path()).unwrap();
    for path in &paths {
        assert!(
            index.files[&local_index_key(path)].codex_applied_tier_receipt_required,
            "the saved record protects the tier"
        );
    }
    (paths, session, index)
}

/// [regress] [money] The person goes on in a compressed session whose saved
/// record protects a priority tier. The walk completes while the file is
/// plain. Once it is compressed again the body equals a cold read of it, with
/// the later request, and the next walk is quiet.
#[test]
fn resumed_priority_session_completes_and_counts_after_compression() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let ([path], session, index) = settled_priority_sessions(&c, [MAIN]);
    let plain = resume_compressed(&path, &turn(3));
    let mut index = assert_resume_is_disclosed(&c, &session, index, &[&plain]);
    compress_again(&plain);
    e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
    let (index, scan, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
    assert_eq!((posts.len(), scan.snapshots[0].request_count), (1, 3));
    assert_eq!(
        (scan.census_complete, scan.ownership_incomplete_file_count),
        (true, 0)
    );
    let (_, cold, _, _, _) = page(&c, ScanIndex::default(), Arc::default());
    let counted = route(&index, &scan, posts);
    money_oracle::assert_equivalent(&emitted(&index, &cold), &counted);
    let mut index = ScanIndex::load(session.path()).unwrap();
    e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
    let (_, scan, posts, consumed) = accepted_page(&c.roots(), index, 100, &[]);
    assert_eq!(
        (posts.len(), consumed, scan.census_complete),
        (0, 0, true),
        "nothing is counted or sent again"
    );
}

/// [money] A plain file under the old name excuses nothing by its name alone:
/// not when it is too old for this walk to hold and count it, and not when it
/// holds another session, also when this walk holds it for that session. The
/// walk stays open and the saved record stays.
#[test]
fn plain_name_that_is_not_held_keeps_the_walk_open() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for case in ["aged", "other session", "held for the other session"] {
        let c = Corpus::new();
        let ([path, other], _session, mut index) = settled_priority_sessions(&c, [MAIN, OTHER]);
        let plain = resume_compressed(&path, &turn(3));
        match case {
            "aged" => aged_mtime(&plain),
            "other session" => fs::write(&plain, rollout(GAP, Some("a"))).unwrap(),
            _ => {
                fs::write(&plain, rollout(OTHER, Some("a"))).unwrap();
                resume_compressed(&other, &turn(3));
            }
        }
        let key = local_index_key(&path);
        let record = serde_json::to_value(&index.files[&key]).unwrap();
        e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
        let (next, scan, _, _) = accepted_page(&c.roots(), index, 100, &[]);
        assert!(!scan.census_complete, "{case}");
        assert_eq!(serde_json::to_value(&next.files[&key]).unwrap(), record);
        assert!(
            scan.snapshots
                .iter()
                .all(|item| item.source_session_id != MAIN),
            "{case}: nothing of the held session is sent"
        );
    }
}

/// [money] A resumed file of a summed session that is then deleted is lost:
/// the walk stays open and the saved record stays.
#[test]
fn resumed_session_that_then_disappears_stays_held() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (paths, session, mut index) = settled_reverted_session(&c);
    let files = serde_json::to_value(&index.files).unwrap();
    let plain = resume_compressed(&paths[1], "");
    for lost in [false, true] {
        if lost {
            fs::remove_file(&plain).unwrap();
        }
        e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
        let (next, scan, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
        assert!(posts.is_empty(), "lost {lost}: nothing is sent");
        assert_eq!(scan.census_complete, !lost);
        assert_eq!(serde_json::to_value(&next.files).unwrap(), files);
        index = ScanIndex::load(session.path()).unwrap();
    }
}

/// The usual order of events: a session is counted while its only file is
/// plain, the person goes back to an earlier message, the provider goes on in a
/// second file and later compresses both. `answer` is the server's answer to the
/// body of the first file. Ready for the walk that sums them.
fn session_counted_before_a_revert(
    c: &Corpus,
    answer: &str,
) -> ([PathBuf; 2], StateV2ColdSession, ScanIndex) {
    let archives = reverted_session(c);
    let bodies = archives
        .each_ref()
        .map(|path| zstd::stream::decode_all(fs::File::open(path).unwrap()).unwrap());
    let plain = archives.each_ref().map(|path| path.with_extension(""));
    for path in &archives {
        fs::remove_file(path).unwrap();
    }
    fs::write(&plain[0], &bodies[0]).unwrap();
    let (session, prior) = c.publish();
    let (working, first, _, _, _) = page(c, prior.clone(), Arc::default());
    let (_, posts) = working.checkpoint_with_captured_posts(&first, &prior, answer);
    assert_eq!((posts.len(), first.snapshots[0].request_count), (1, 2));

    fs::write(&plain[1], &bodies[1]).unwrap();
    let (_, _, posts, _) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
    assert!(posts.is_empty(), "held while a file is plain");

    for (path, body) in archives.iter().zip(&bodies) {
        fs::write(path, codex_rollout_carry::codex_archive_bytes(body)).unwrap();
        fs::remove_file(path.with_extension("")).unwrap();
    }
    let index = next_walk(&session);
    (archives, session, index)
}

/// The saved state after a restart, due for its next walk.
fn next_walk(session: &StateV2ColdSession) -> ScanIndex {
    let mut index = ScanIndex::load(session.path()).unwrap();
    e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
    index
}

/// [regress] [money] A session counted before the person went back is sent once
/// as the sum of both files, equal to a cold read of them. Then nothing is read
/// or sent again, also not after the provider moves the files to its archive
/// folder. A later change is counted from every file's first line, not from the
/// first file's old reading: once, when the next full read is due. Until then
/// the session is shown as not fully counted.
#[test]
fn session_counted_before_a_revert_is_summed_once_compressed() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (paths, session, index) = session_counted_before_a_revert(&c, "accept");
    let (index, scan, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
    assert_eq!(
        (
            posts.len(),
            scan.snapshots.first().map(|item| item.request_count),
            scan.census_complete,
            scan.ownership_incomplete_file_count
        ),
        (1, Some(5), true, 0),
        "one summed body and a finished walk"
    );
    let (cold_index, cold, _, _, _) = page(&c, ScanIndex::default(), Arc::default());
    money_oracle::assert_equivalent(&emitted(&cold_index, &cold), &route(&index, &scan, posts));

    let moved = paths
        .each_ref()
        .map(|path| c.archived.join(path.file_name().unwrap()));
    let mut later = None;
    for step in ["quiet", "moved", "changed", "due", "settled"] {
        match step {
            "moved" => {
                for (from, to) in paths.iter().zip(&moved) {
                    fs::rename(from, to).unwrap();
                }
            }
            "changed" => {
                let archive = fs::File::open(&moved[1]).unwrap();
                let mut body = zstd::stream::decode_all(archive).unwrap();
                body.extend(turn(4).into_bytes());
                fs::write(&moved[1], codex_rollout_carry::codex_archive_bytes(&body)).unwrap();
            }
            "due" => later = Some(Later::read_is_due()),
            _ => {}
        }
        let (index, scan, posts, consumed) =
            accepted_page(&c.roots(), next_walk(&session), 100, &[]);
        if step == "due" {
            assert_eq!((posts.len(), scan.snapshots[0].request_count), (1, 6));
            let (cold_index, cold, _, _, _) = page(&c, ScanIndex::default(), Arc::default());
            let counted = route(&index, &scan, posts);
            money_oracle::assert_equivalent(&emitted(&cold_index, &cold), &counted);
            continue;
        }
        assert_eq!(
            (posts.len(), consumed, scan.census_complete),
            (0, 0, true),
            "{step}: nothing is read or sent again"
        );
        assert_eq!(
            scan.ownership_incomplete_file_count > 0,
            step == "changed",
            "{step}: only a change that is not read yet is shown as not fully counted"
        );
    }
    drop(later);
}

/// [regress] [money] The sum got no answer. The next walk sends the same bytes
/// once more, and then is quiet:
/// - "stopped": the service stopped after it saved the pending sum;
/// - "shed", "shed again": the server put the sum off, once or three times, and
///   nothing else was saved. Each walk reads the files once and sends once;
/// - "outage", "outage over": a 503 put the sum off and the finish step held it
///   for a retry, which marks both files as summed. No walk reads or sends
///   anything until the retry is due.
#[test]
fn first_sum_is_sent_again_until_it_has_an_answer() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for case in ["stopped", "shed", "shed again", "outage", "outage over"] {
        let c = Corpus::new();
        let (paths, session, previous) = session_counted_before_a_revert(&c, "accept");
        let (mut index, first, _, read, _) = page(&c, previous, Arc::default());
        // The pending sum is saved before the upload. The walk itself already
        // saved the move to the compressed names.
        let committed = ScanIndex::load(session.path()).unwrap();
        let (mut captured, changed) =
            index.stage_codex_recovery_capture(&committed, &first.snapshots);
        assert!(changed.contains(MAIN), "the sum is pending");
        let sum = crate::snapshot_sync::codex_transition_cold_batches(&first.snapshots);
        let captured = session.save_reload(&mut captured);
        if case != "stopped" {
            index.generation = captured.generation;
            index.retain_persistence_baseline_from(&captured);
            let answer = case.trim_end_matches(" again");
            let (saved, posts) = index.checkpoint_with_captured_posts(&first, &captured, answer);
            assert_eq!((posts.len(), &posts), (1, &sum), "{case}: offered once");
            assert_eq!(
                paths.iter().all(|path| {
                    let entry = saved.files.get(&local_index_key(path)).unwrap();
                    entry.codex_joined_member_set.is_some()
                }),
                answer != "shed",
                "{case}: an outage saves the files as summed"
            );
        }

        let earlier_walks = match case {
            "shed again" => Some("shed"),
            "outage" => Some("retry"),
            _ => None,
        };
        for answer in earlier_walks.into_iter().cycle().take(2) {
            let before = next_walk(&session);
            let (working, again, _, consumed, _) = page(&c, before.clone(), Arc::default());
            let (_, posts) = working.checkpoint_with_captured_posts(&again, &before, answer);
            if case == "outage" {
                assert_eq!((posts.len(), consumed), (0, 0), "the retry is not due");
            } else {
                assert!(posts == sum, "{case}: the same bytes once per walk");
                assert_eq!(consumed, read, "{case}: one read per walk");
            }
        }
        let before = next_walk(&session);
        let (working, again, _, consumed, _) = page(&c, before.clone(), Arc::default());
        let (_, posts) = working.checkpoint_with_captured_posts(&again, &before, "retry");
        if case == "outage" {
            assert_eq!((posts.len(), consumed), (0, 0), "the retry is not due");
            continue;
        }
        assert!(posts == sum, "{case}: the same bytes are sent once");
        assert_eq!(consumed, read, "{case}: one read");
        let (_, scan, posts, consumed) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
        assert_eq!(
            (posts.len(), consumed, scan.census_complete),
            (0, 0, true),
            "{case}: quiet after the answer"
        );
    }
}

/// [money] The server put off the first file's body, so it never got an answer.
/// The sum is sent in its place, and that older body is not sent after it.
#[test]
fn first_sum_replaces_a_body_that_never_got_an_answer() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (_paths, session, index) = session_counted_before_a_revert(&c, "shed");
    let (_, scan, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
    assert_eq!((posts.len(), scan.snapshots.len()), (1, 1));
    assert_eq!(scan.snapshots[0].request_count, 5, "the sum, not the first body");
    let (_, scan, posts, consumed) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
    assert_eq!((posts.len(), consumed, scan.census_complete), (0, 0, true));
}

/// [money] A replay of the whole history, or cache details that are owed after
/// the sum was accepted, clear the proof that it was accepted. The session is
/// held then, and its files are not summed again.
#[test]
fn accepted_first_sum_is_not_repeated_without_its_proof() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for cleared_by in ["history replay", "owed cache details"] {
        let c = Corpus::new();
        let (_paths, session, index) = session_counted_before_a_revert(&c, "accept");
        let (_, _, posts, _) = accepted_page(&c.roots(), index, 100, &[]);
        assert_eq!(posts.len(), 1, "the first sum");
        let mut index = next_walk(&session);
        if cleared_by == "history replay" {
            assert!(index.prepare_historical_replay("a-new-replay".into()));
        } else {
            // What `reselect_pending_cache_heads` does to the file's entry.
            for (_, entry) in index.files.slots_mut() {
                let entry = entry.make_mut();
                entry.last_snapshot_fingerprint = None;
                entry.last_upload_body_witness = None;
            }
        }
        let (_, scan, posts, consumed) = accepted_page(&c.roots(), index, 100, &[]);
        assert_eq!((posts.len(), consumed), (0, 0), "{cleared_by}");
        assert!(
            scan.ownership_incomplete_file_count > 0,
            "{cleared_by}: shown as held"
        );
    }
}

/// [regress] [money] A usage line that cannot be decoded is reported as lost
/// once, whichever file of the summed session holds it, also when a file without
/// usage follows. The sum has the rest and is not read again: its body is, byte
/// for byte, the body of the same session without that line. Only the fingerprint
/// of the file on disk is set aside, which names the longer file.
#[test]
fn summed_session_reports_a_lost_usage_line_in_every_file() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut without_lost_lines = BTreeMap::new();
    for (lossy, empty_middle) in [
        (vec![], false),
        (vec![0], false),
        (vec![1], false),
        (vec![0, 1], false),
        (vec![], true),
        (vec![0], true),
    ] {
        let c = Corpus::new();
        let paths = reverted_session(&c);
        let mut lost: Value = serde_json::from_str(turn(4).trim_end()).unwrap();
        for usage in ["total_token_usage", "last_token_usage"] {
            lost["payload"]["info"][usage] = json!({"input_tokens": "unknown"});
        }
        for file in &lossy {
            let archive = fs::File::open(&paths[*file]).unwrap();
            let mut body = zstd::stream::decode_all(archive).unwrap();
            body.extend(format!("{lost}\n").into_bytes());
            fs::write(
                &paths[*file],
                codex_rollout_carry::codex_archive_bytes(&body),
            )
            .unwrap();
        }
        if empty_middle {
            let archive = fs::File::open(&paths[1]).unwrap();
            let body = String::from_utf8(zstd::stream::decode_all(archive).unwrap()).unwrap();
            let header = body.lines().next().unwrap().replace("T09:01:00Z", "T09:00:30Z") + "\n";
            let name = format!("rollout-2026-10-07T09-00-30-{MAIN}_{SIDE}.jsonl.zst");
            let bytes = codex_rollout_carry::codex_archive_bytes(header.as_bytes());
            fs::write(c.sessions.join(name), bytes).unwrap();
        }
        let (session, prior) = c.publish();
        let (_, mut scan, posts, _) = accepted_page(&c.roots(), prior, 100, &[]);
        assert_eq!(
            (
                posts.len(),
                scan.snapshots.first().map(|item| item.request_count),
                scan.dropped_usage_record_count,
                scan.census_complete
            ),
            (1, Some(5), lossy.len() as u64, true),
            "a lost line in {lossy:?}, a middle file {empty_middle}"
        );
        let bodies = crate::snapshot_sync::codex_transition_cold_batches;
        assert!(posts == bodies(&scan.snapshots), "the compared body is the sent one");
        // The revision hash covers the file's fingerprint too, so the body is
        // built again without it, not cut afterwards.
        assert!(scan.snapshots[0].source_file_fingerprint.take().is_some());
        let body = bodies(&scan.snapshots);
        let clean = without_lost_lines
            .entry(empty_middle)
            .or_insert_with(|| body.clone());
        assert!(
            &body == clean,
            "the body with a lost line in {lossy:?}, a middle file {empty_middle}: {} and {}",
            String::from_utf8_lossy(&body[0]),
            String::from_utf8_lossy(&clean[0])
        );
        let mut index = ScanIndex::load(session.path()).unwrap();
        e2_pipeline_scan_fixture::age_listing_for_test(&mut index);
        let (_, scan, posts, consumed) = accepted_page(&c.roots(), index, 100, &[]);
        assert_eq!(
            (posts.len(), consumed, scan.census_complete),
            (0, 0, true),
            "not read or sent again"
        );
    }
}

/// `body` as the provider would archive it, written to `path`.
fn write_archive(path: &Path, body: &[u8]) {
    fs::write(path, codex_rollout_carry::codex_archive_bytes(body)).unwrap();
}

/// The person went back once more: a third file of the session with two
/// requests of its own.
fn third_file(c: &Corpus) -> PathBuf {
    let path = c.sessions.join(format!(
        "rollout-2026-10-07T09-02-00-{MAIN}_{SIDE}.jsonl.zst"
    ));
    let mut head: Value = serde_json::from_str(header(MAIN, Some("a")).trim_end()).unwrap();
    head["timestamp"] = json!("2026-10-07T09:02:00Z");
    head["payload"]["timestamp"] = json!("2026-10-07T09:02:00Z");
    head["payload"]["history_base"] =
        json!({"thread_id": MAIN, "end_ordinal_exclusive": 1, "end_byte_offset": 1});
    let turns = (turn(1) + &turn(2)).replace("T10:00:00Z", "T10:02:00Z");
    write_archive(&path, (head.to_string() + "\n" + &turns).as_bytes());
    path
}

/// One walk whose sum is saved as pending before it is sent, as the service
/// does, and then gets its answer.
fn saved_and_accepted_page(
    c: &Corpus,
    session: &StateV2ColdSession,
) -> (ScanIndex, SourceScanResult, Vec<Vec<u8>>) {
    let (mut index, scan, _, _, _) = page(c, next_walk(session), Arc::default());
    let mut committed = ScanIndex::load(session.path()).unwrap();
    let (mut captured, changed) = index.stage_codex_recovery_capture(&committed, &scan.snapshots);
    if !changed.is_empty() {
        committed = session.save_reload(&mut captured);
    }
    index.generation = committed.generation;
    index.retain_persistence_baseline_from(&committed);
    let (index, posts) = index.checkpoint_with_captured_posts(&scan, &committed, "accept");
    (index, scan, posts)
}

/// The next walk sends one sum with `requests` requests, equal to a cold read
/// of the files, and completes. The walk after a restart reads and sends
/// nothing.
fn assert_summed_once_more(c: &Corpus, session: &StateV2ColdSession, requests: u64, case: &str) {
    let (index, scan, posts) = saved_and_accepted_page(c, session);
    assert_eq!(
        (
            posts.len(),
            scan.snapshots.first().map(|item| item.request_count),
            scan.census_complete,
            scan.ownership_incomplete_file_count
        ),
        (1, Some(requests), true, 0),
        "{case}"
    );
    let (cold_index, cold, _, _, _) = page(c, ScanIndex::default(), Arc::default());
    let counted = route(&index, &scan, posts);
    money_oracle::assert_equivalent(&emitted(&cold_index, &cold), &counted);
    let _later = Later::read_is_due();
    let (_, scan, posts, consumed) = accepted_page(&c.roots(), next_walk(session), 100, &[]);
    assert_eq!(
        (
            posts.len(),
            consumed,
            scan.census_complete,
            scan.ownership_incomplete_file_count
        ),
        (0, 0, true, 0),
        "{case}: quiet afterwards"
    );
}

/// [regress] [money] A summed session goes on, and all its files are compressed
/// again: it is summed again from every file's first line and replaces its own
/// body. While a file is plain the session is held as before. A session summed
/// by an earlier version, which saved no counts, does the same, and its new sum
/// saves them.
#[test]
fn continued_summed_session_is_summed_again_once_compressed() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, requests, older) in [
        ("first file", 6, false),
        ("second file", 6, false),
        ("a third file", 7, false),
        ("a line without usage", 5, false),
        ("first file", 6, true),
        ("second file", 6, true),
        ("a third file", 7, true),
    ] {
        let c = Corpus::new();
        let (paths, session, mut index) = settled_reverted_session(&c);
        if older {
            index = without_sent_counts(&session, index);
        }
        let last = if case == "first file" { 3 } else { 4 };
        let more = turn(last).replace("T10:00:00Z", "T10:03:00Z");
        match case {
            "first file" | "second file" => {
                let file = usize::from(case == "second file");
                let plain = resume_compressed(&paths[file], &more);
                let other = &paths[1 - file];
                assert_resume_is_disclosed(&c, &session, index, &[other, &plain]);
                compress_again(&plain);
            }
            "a third file" => {
                third_file(&c);
            }
            _ => {
                let note = json!({"type":"event_msg", "timestamp":"2026-10-07T10:03:00Z",
                    "payload":{"type":"agent_message", "message":"done"}});
                let plain = resume_compressed(&paths[1], &format!("{note}\n"));
                compress_again(&plain);
            }
        }
        let _later = Later::read_is_due();
        let again = joined_count("summed_again");
        if requests > 5 {
            assert_summed_once_more(&c, &session, requests, case);
        } else {
            let (_, scan, _, _) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
            assert_eq!(scan.snapshots[0].request_count, 5, "{case}: the same usage");
            let (_, scan, posts, consumed) =
                accepted_page(&c.roots(), next_walk(&session), 100, &[]);
            assert_eq!(
                (
                    posts.len(),
                    consumed,
                    scan.census_complete,
                    scan.ownership_incomplete_file_count
                ),
                (0, 0, true, 0),
                "{case}: the hold is gone"
            );
        }
        assert_eq!(joined_count("summed_again"), again + 1, "{case}");
        let saved = ScanIndex::load(session.path()).unwrap();
        assert!(
            saved.files.values().all(|entry| entry.codex_sent_counts.is_some()),
            "{case}: the counts are saved"
        );
    }
}

/// [money] A session summed by an earlier version is not read because of its
/// age: nothing is read or sent while its files are as that sum read them.
#[test]
fn older_summed_session_that_did_not_go_on_is_not_read() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (_, session, index) = settled_reverted_session(&c);
    without_sent_counts(&session, index);
    let _later = Later::read_is_due();
    for walk in 1..=2 {
        let (_, scan, posts, consumed) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
        assert_eq!(
            (
                posts.len(),
                consumed,
                scan.census_complete,
                scan.ownership_incomplete_file_count
            ),
            (0, 0, true, 0),
            "walk {walk}"
        );
    }
}

/// [money] A file with requests the session already has joins an earlier
/// version's sum. The session is read once and refused: nothing is sent, the
/// saved records stay, and the refusal is counted.
#[test]
fn older_session_with_a_repeated_request_is_refused_and_counted() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (paths, session, index) = settled_reverted_session(&c);
    let index = without_sent_counts(&session, index);
    let name = format!("rollout-2026-10-07T09-02-00-{MAIN}_{SIDE}.jsonl.zst");
    fs::write(c.sessions.join(name), grown_archive(&paths[1])).unwrap();
    let _later = Later::read_is_due();
    let refused = joined_count("sum_refused");
    let (next, scan, posts, consumed) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
    assert!(posts.is_empty() && consumed > 0);
    assert!(scan.census_complete && scan.ownership_incomplete_file_count >= 3);
    assert_eq!(joined_count("sum_refused"), refused + 1);
    assert_eq!(
        serde_json::to_value(&next.files).unwrap(),
        serde_json::to_value(&index.files).unwrap()
    );
    assert_eq!(
        next.accepted_snapshot_fingerprints,
        index.accepted_snapshot_fingerprints
    );
}

/// [money] An earlier version's sum has no counts to compare with, so the new
/// sum of a session that went on replaces it also when it counts less. That
/// happens once: the new sum saved its counts, so a lower one after it is held.
#[test]
fn older_sum_is_replaced_once_and_then_protected() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (paths, session, index) = settled_reverted_session(&c);
    without_sent_counts(&session, index);
    larger_with_less_usage(&paths[1], 2);
    let first = Later::read_is_due();
    assert_summed_once_more(&c, &session, 4, "older");
    drop(first);
    larger_with_less_usage(&paths[0], 1);
    let _later = Later::by(3 * sampled_audit::GROWTH_FULL_INTERVAL);
    let lower = joined_count("lower_sum_held");
    let (_, scan, posts, consumed) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
    assert_eq!((posts.len(), scan.census_complete), (0, true));
    assert!(consumed > 0 && scan.ownership_incomplete_file_count >= 2);
    assert_eq!(joined_count("lower_sum_held"), lower + 1);
}

/// [money] No read, and the session stays held as not fully counted: a file was
/// only touched, or one grew while another one is smaller than its sum read it.
/// The same holds for the sum of an earlier version, which saved no counts.
#[test]
fn touched_or_shortened_summed_session_is_not_read() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, older) in [
        ("touched", false),
        ("one file smaller", false),
        ("touched", true),
        ("one file smaller", true),
    ] {
        let c = Corpus::new();
        let (paths, session, index) = settled_reverted_session(&c);
        if older {
            without_sent_counts(&session, index);
        }
        if case == "touched" {
            let file = fs::File::options().write(true).open(&paths[1]).unwrap();
            let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
            file.set_modified(later).unwrap();
        } else {
            fs::write(&paths[1], grown_archive(&paths[1])).unwrap();
            let body = header(MAIN, Some("a")) + &turn(1);
            let before = fs::metadata(&paths[0]).unwrap().len();
            write_archive(&paths[0], body.as_bytes());
            assert!(fs::metadata(&paths[0]).unwrap().len() < before);
        }
        let _later = Later::read_is_due();
        let held = joined_count("changed_after_sent");
        let (_, scan, posts, consumed) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
        assert_eq!(
            (posts.len(), consumed, scan.census_complete),
            (0, 0, true),
            "{case}"
        );
        assert_eq!(scan.ownership_incomplete_file_count, 2, "{case}");
        assert_eq!(joined_count("changed_after_sent"), held + 1, "{case}");
    }
}

/// Rewrites the archive at `path` with its first `keep` usage lines only, and
/// with text that does not compress, so that the archive is larger.
fn larger_with_less_usage(path: &Path, keep: usize) {
    let body = zstd::stream::decode_all(fs::File::open(path).unwrap()).unwrap();
    let body = String::from_utf8(body).unwrap();
    let mut lines = body
        .lines()
        .take(1 + keep)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let text = (0..64_u64)
        .map(|n| sha256_hex(&[n.to_string().as_str()]))
        .collect::<String>();
    lines.push(
        json!({"type":"event_msg", "timestamp":"2026-10-07T10:03:00Z",
            "payload":{"type":"agent_message", "message":text}})
        .to_string(),
    );
    let before = fs::metadata(path).unwrap().len();
    write_archive(path, (lines.join("\n") + "\n").as_bytes());
    assert!(fs::metadata(path).unwrap().len() > before);
}

/// [money] Larger files that count less than the last sum sent are read once
/// and not sent: the last file lost a request, the first file lost all its
/// usage, every file did, also when an earlier version made the last sum and
/// saved no counts, or the sum is above the accepted one and below one whose
/// answer was lost. The saved records stay, the count says so, and the
/// files are not read again within six hours, also not after a restart.
#[test]
fn lower_sum_of_a_continued_session_is_held() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for case in [
        "last file",
        "first file",
        "every file",
        "every file, older sum",
        "lost answer",
    ] {
        let c = Corpus::new();
        let (paths, session, index) = settled_reverted_session(&c);
        let _later = Later::read_is_due();
        match case {
            "last file" => larger_with_less_usage(&paths[1], 2),
            "first file" => {
                larger_with_less_usage(&paths[0], 0);
                let more = turn(4).replace("T10:00:00Z", "T10:03:00Z");
                compress_again(&resume_compressed(&paths[1], &more));
            }
            "every file" | "every file, older sum" => {
                if case != "every file" {
                    without_sent_counts(&session, index);
                }
                larger_with_less_usage(&paths[0], 0);
                larger_with_less_usage(&paths[1], 0);
            }
            _ => {
                let third = third_file(&c);
                let (index, first, _, _, _) = page(&c, next_walk(&session), Arc::default());
                assert_eq!(first.snapshots[0].request_count, 7);
                let committed = ScanIndex::load(session.path()).unwrap();
                let (mut captured, _) =
                    index.stage_codex_recovery_capture(&committed, &first.snapshots);
                session.save_reload(&mut captured);
                larger_with_less_usage(&third, 1);
            }
        }
        let _due = Later::read_is_due();
        let saved = ScanIndex::load(session.path()).unwrap();
        let files = serde_json::to_value(&saved.files).unwrap();
        let lower = joined_count("lower_sum_held");
        for walk in 1..=2 {
            let (next, scan, posts, consumed) =
                accepted_page(&c.roots(), next_walk(&session), 100, &[]);
            assert!(posts.is_empty(), "{case} {walk}: nothing is sent");
            assert_eq!(consumed > 0, walk == 1, "{case} {walk}: read once");
            assert!(
                scan.census_complete && scan.ownership_incomplete_file_count >= 2,
                "{case} {walk}: held and shown"
            );
            assert_eq!(serde_json::to_value(&next.files).unwrap(), files);
            assert_eq!(joined_count("lower_sum_held"), lower + 1, "{case} {walk}");
        }
    }
}

/// [money] The sum of a continued session was saved as pending and got no
/// answer: "stopped" before the upload, or "shed" by the server. The next walk
/// sends it once. When the session went on again meanwhile, in one of its files
/// or in a new one, that is a new sum: it is read once the next read is due.
#[test]
fn continued_sum_without_an_answer_is_sent_again() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (case, meanwhile, requests) in [
        ("stopped", "", 7),
        ("shed", "", 7),
        ("stopped", "grew", 8),
        ("shed", "grew", 8),
        ("stopped", "new file", 8),
    ] {
        let c = Corpus::new();
        let (paths, session, _) = settled_reverted_session(&c);
        // The first change: a third file, or one more request.
        let first_requests = if meanwhile == "new file" {
            let more = turn(4).replace("T10:00:00Z", "T10:03:00Z");
            compress_again(&resume_compressed(&paths[1], &more));
            6
        } else {
            third_file(&c);
            7
        };
        let _later = Later::read_is_due();
        let (mut index, first, _, _, _) = page(&c, next_walk(&session), Arc::default());
        assert_eq!(first.snapshots[0].request_count, first_requests);
        let committed = ScanIndex::load(session.path()).unwrap();
        let (mut captured, changed) =
            index.stage_codex_recovery_capture(&committed, &first.snapshots);
        assert!(changed.contains(MAIN), "the sum is pending");
        let captured = session.save_reload(&mut captured);
        let counts = Some(Box::new(codex_file_join::SentCounts::of(
            &first.snapshots[0],
        )));
        assert!(
            captured
                .files
                .values()
                .all(|entry| entry.codex_sent_counts == counts),
            "the pending sum's counts are saved before it is sent"
        );
        if case == "shed" {
            index.generation = captured.generation;
            index.retain_persistence_baseline_from(&captured);
            let (_, posts) = index.checkpoint_with_captured_posts(&first, &captured, case);
            assert_eq!(posts.len(), 1, "{case}: offered once");
        }
        match meanwhile {
            "grew" => {
                let more = turn(3).replace("T10:00:00Z", "T10:04:00Z");
                compress_again(&resume_compressed(&paths[0], &more));
            }
            "new file" => {
                third_file(&c);
            }
            _ => {}
        }
        let _due = (!meanwhile.is_empty()).then(|| {
            let waits = joined_count("read_waits");
            let (_, scan, posts, consumed) =
                accepted_page(&c.roots(), next_walk(&session), 100, &[]);
            assert_eq!((posts.len(), consumed), (0, 0), "{case} {meanwhile}: too early");
            assert!(scan.census_complete && scan.ownership_incomplete_file_count > 0);
            assert_eq!(joined_count("read_waits"), waits + 1);
            Later::read_is_due()
        });
        assert_summed_once_more(&c, &session, requests, &format!("{case} {meanwhile}"));
    }
}

/// [money] Both files of a summed session are gone and the person went on in a
/// third one. That file is not counted as a session of its own.
#[test]
fn file_left_of_a_summed_session_is_not_counted_alone() {
    let _lock = DECODER_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let c = Corpus::new();
    let (paths, session, _) = settled_reverted_session(&c);
    third_file(&c);
    for path in &paths {
        fs::remove_file(path).unwrap();
    }
    let _later = Later::read_is_due();
    let (_, scan, posts, _) = accepted_page(&c.roots(), next_walk(&session), 100, &[]);
    assert_eq!((posts.len(), scan.snapshots.len()), (0, 0));
    assert!(scan.ownership_incomplete_file_count > 0, "shown as held");
}
