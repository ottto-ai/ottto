// A counted Codex created thread that is compressed and then archived.
use super::*;

/// Codex compresses the created thread's rollout in place, then archives the
/// thread: the file moves and the state row names its `.zst`.
fn compress_created_thread(home: &OracleHome, session: &str) -> PathBuf {
    let plain =
        home.source.default_roots(&home.fixture.home)[0].join(format!("rollout-{session}.jsonl"));
    let body = std::fs::read(&plain).unwrap();
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    encoder
        .set_pledged_src_size(Some(body.len() as u64))
        .unwrap();
    encoder.write_all(&body).unwrap();
    let compressed = plain.with_extension("jsonl.zst");
    std::fs::write(&compressed, encoder.finish().unwrap()).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&compressed)
        .unwrap()
        .set_modified(std::fs::metadata(&plain).unwrap().modified().unwrap())
        .unwrap();
    std::fs::remove_file(plain).unwrap();
    compressed
}

fn archive_created_thread(home: &OracleHome, session: &str, compressed: &Path) {
    let archived = home.source.default_roots(&home.fixture.home)[1].clone();
    std::fs::create_dir_all(&archived).unwrap();
    let to = archived.join(compressed.file_name().unwrap());
    std::fs::rename(compressed, &to).unwrap();
    rusqlite::Connection::open(archived.parent().unwrap().join("state_5.sqlite"))
        .unwrap()
        .execute(
            "UPDATE threads SET rollout_path=?2 WHERE id=?1",
            rusqlite::params![session, to.to_string_lossy().into_owned()],
        )
        .unwrap();
}

/// [regress] [money] A created thread counted before Codex compressed and then
/// archived it is not sent again, across restarts, and stays out of the held
/// files. When both happen between two walks its saved record may not follow
/// the file: then the same entity with the same usage may go once more. A
/// destination that never counted it counts the archive once, and is quiet.
#[cfg(unix)]
#[test]
#[serial]
#[serial(source_cadences, source_manifests, client_report)]
fn codex_created_thread_archived_after_its_count_is_not_counted_twice() {
    let _decoder = transition::codex_decoder_test_lock();
    for between_two_walks in [false, true] {
        let recording = Recording::start();
        let server = OracleServer::new(SnapshotSource::Codex, recording.handle());
        let mut home = OracleHome::new(SnapshotSource::Codex, &server);
        home.row = "codex_created_thread_archived";
        install_created_thread(&home, false, IDENTITY_PIPELINE_ROOT, false);
        let first = home.cycle(&server, &recording);
        assert!(first.finish.is_ok(), "{:?}", first.finish);
        assert_durable(&first);
        let counted = money_and_identity(&posted_item(
            &first,
            &first.finalized[0].snapshot_fingerprint,
        ));
        // A cold restart needs every handle of the counted index gone.
        drop(first);

        let compressed = compress_created_thread(&home, IDENTITY_PIPELINE_ROOT);
        for (walk, archive_now) in [between_two_walks, !between_two_walks, false]
            .into_iter()
            .enumerate()
        {
            let at = format!("between two walks: {between_two_walks}, walk {walk}");
            if archive_now {
                archive_created_thread(&home, IDENTITY_PIPELINE_ROOT, &compressed);
            }
            home.cold_restart();
            home.age_listing();
            let next = home.cycle(&server, &recording);
            assert!(next.finish.is_ok(), "{at}: {:?}", next.finish);
            assert_eq!(next.gate["ownership_incomplete_file_count"], 0, "{at}");
            assert_eq!(next.dropped_usage, 0, "{at}");
            for fingerprint in posted(&next) {
                assert!(between_two_walks && walk == 0, "{at}: sent again");
                let item = posted_item(&next, &fingerprint);
                assert_eq!(money_and_identity(&item), counted, "{at}");
            }
        }

        move_destination(&mut home);
        home.restart();
        let again = home.cycle(&server, &recording);
        assert!(again.finish.is_ok(), "{:?}", again.finish);
        assert_eq!(again.gate["ownership_incomplete_file_count"], 0);
        assert_durable(&again);
        assert_eq!(posted(&again).len(), 1, "counted once");
        let item = posted_item(&again, &again.finalized[0].snapshot_fingerprint);
        assert_eq!(money_and_identity(&item), counted);
        drop(again);
        home.cold_restart();
        home.age_listing();
        let quiet = home.cycle(&server, &recording);
        assert!(quiet.finish.is_ok(), "{:?}", quiet.finish);
        assert!(quiet.batches.is_empty(), "nothing is left to send");
        assert_eq!(server.placement.lock().unwrap().len(), 1);
    }
}
