use super::*;

/// [behaviour] [money] The backend is busy five times in a row for the same
/// body. Each time the body waits the backend's own time, while the pause of
/// the whole source grows and no upload request goes out during it. The first
/// free answer then stores the body once, with the usage of the first offer.
#[test]
#[serial]
#[serial(source_cadences, source_manifests, source_upload_deadlines)]
#[serial(client_report)]
fn busy_backend_is_asked_again_in_its_own_time_under_a_growing_pause() {
    use super::super::prior_index_lifetime_tests::Guard as RetryClock;
    if !supported("busy_backend_is_asked_again_in_its_own_time_under_a_growing_pause") {
        return;
    }
    // Half of each random span: the 60 s come to 66, the ladder to 30, 60, 120, 240.
    let _midpoint = super::super::once_credit_oracle_tests::BackoffMidpoint::start();
    let mut now = current_unix_seconds();
    let mut pipeline = ReofferPipeline::new("busy-backend", Answer::Busy, now);
    let mut sent = Vec::new();
    for (round, pause) in [66, 66, 66, 120, 240].into_iter().enumerate() {
        let (cycle, records) = {
            let _clock = RetryClock::new(false, None, Some(now));
            crate::local_resource_diagnostics::capture(|| pipeline.cycle(now))
        };
        let offered = pipeline.server.offered();
        if round == 0 {
            sent = offered.clone();
            assert_eq!(sent.len(), 1);
        }
        assert_eq!(offered.len(), round + 1, "round {round}: one offer");
        let fingerprint = fingerprint_of(&sent[0]);
        assert_eq!(fingerprint_of(&offered[round]), fingerprint);
        let record = &cycle.index.quarantined_snapshot_fingerprints[&fingerprint];
        assert_eq!(record.retry_after_unix_seconds, now + 66, "round {round}");
        assert_eq!(
            record.disposition,
            SnapshotQuarantineDisposition::RetryPending
        );
        let again = records.iter().filter(|record| {
            record["stage"] == "quarantine_retry" && record["counts"]["reason"] == "busy_again"
        });
        let again = again
            .map(|record| record["counts"]["count"].as_u64().unwrap())
            .sum::<u64>();
        assert_eq!(again, u64::from(round > 0), "round {round}");

        let left = source_upload_backoff_remaining(SnapshotSource::ClaudeCode).unwrap();
        assert!(
            (pause - 30..=pause).contains(&left.as_secs()),
            "round {round}: {left:?} of {pause} s"
        );
        assert!(pipeline.prepare_as_paced(now + 1).unwrap().is_none());
        assert_eq!(pipeline.server.offered().len(), round + 1, "paused");
        now += pause;
    }
    pipeline.server.answer(Answer::Accept);
    let accepted = {
        let _clock = RetryClock::new(false, None, Some(now));
        pipeline.cycle(now)
    };
    assert!(accepted.result.is_ok(), "{:?}", accepted.result);
    let offered = pipeline.server.offered();
    assert_eq!(offered.len(), 6);
    assert_eq!(usage_of(&offered[5]), usage_of(&sent[0]));
    assert_eq!(pipeline.server.stored.lock().unwrap().len(), 1);
    assert!(accepted
        .index
        .accepted_snapshot_fingerprint_recorded(&fingerprint_of(&sent[0])));
}
