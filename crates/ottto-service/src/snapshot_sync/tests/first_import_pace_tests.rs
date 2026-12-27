// When a first import asks for its next pass: on battery, and while sessions
// wait for their account.

use super::super::SNAPSHOT_SYNC_INTERVAL;
use super::*;
use crate::adaptive_collector::CadenceConfig;

/// [behaviour] A first import on battery takes its own gap, never before the
/// server's wait; low power and unknown power take none.
#[test]
fn first_import_battery_gap_replaces_only_the_ordinary_battery_gap() {
    let now = Instant::now();
    for (power, import_gap, server, due) in [
        (PlatformState::Battery, None, None, Some(180)),
        (PlatformState::Battery, Some(30), None, Some(30)),
        (PlatformState::Battery, Some(90), None, Some(90)),
        (PlatformState::Battery, Some(30), Some(120), Some(120)),
        (PlatformState::Allowed, Some(90), None, Some(30)),
        (PlatformState::Refused, Some(30), None, None),
        (PlatformState::Unknown, Some(30), None, None),
    ] {
        let mut cadence = SourceCadence::new(CadenceConfig::cost_first(SNAPSHOT_SYNC_INTERVAL));
        cadence.set_server_min_interval(server.map(Duration::from_secs));
        cadence.record_scan_success(now, 0);
        if let Some(pacing) = resident_pacing(power, import_gap.map(Duration::from_secs)) {
            cadence.request_paced_scan(now, Duration::ZERO, pacing, true);
        }
        assert_eq!(
            cadence.paced_scan_due(),
            due.map(|due| now + Duration::from_secs(due)),
            "{power:?} {import_gap:?} {server:?}"
        );
    }
}

/// [behaviour] Sessions that wait for their account ask for five early passes
/// in a row; an accepted upload, a new account or another destination starts
/// again. A pass that accepted some and refused others counts as the first.
#[test]
fn account_wait_asks_for_a_bounded_run_of_early_passes() {
    let mut cadence = SourceCadence::new(CadenceConfig::cost_first(SNAPSHOT_SYNC_INTERVAL));
    let run = |cadence: &mut SourceCadence, first_accepted| {
        (0..8)
            .filter(|pass| {
                let accepted = if *pass == 0 { first_accepted } else { 0 };
                cadence.retry_account_wait(true, accepted, 0).is_some()
            })
            .count()
    };
    assert_eq!(run(&mut cadence, 0), 5);
    assert_eq!(run(&mut cadence, 3), 5, "the rest still waits");
    assert_eq!(cadence.retry_account_wait(false, 3, 0), None);
    assert_eq!(run(&mut cadence, 0), 5);
    cadence.record_account_switch(Instant::now());
    assert_eq!(run(&mut cadence, 0), 5);
}

/// [behaviour] The pass comes when the first refused session may be sent
/// again, not at the import pace before it. Without power for an early pass
/// no try is spent, and another destination forgets the wait.
#[test]
#[serial_test::serial(source_cadences, source_upload_deadlines)]
fn account_wait_pass_comes_at_the_retry_time_of_the_refused_sessions() {
    let _saved = super::tests::OwnedCadences::install();
    let source = SnapshotSource::ClaudeCode;
    let power = PlatformState::Allowed;
    crate::scan_clock::with_clock(1000, || {
        let now = crate::scan_clock::now();
        let cases: [(&[u64], u64); 6] = [
            (&[], 30),
            (&[1020], 30),
            (&[1070], 70),
            (&[1070, 1065], 65),
            (&[1065, 1070], 65),
            (&[990, 1070], 70),
        ];
        for (refused, due) in cases {
            with_source_cadence(source, |cadence| {
                cadence.clear_account_wait();
                cadence.record_scan_success(now, 0);
                for at in refused {
                    cadence.note_account_refusal(*at, 1000);
                }
            });
            for off in [PlatformState::Refused, PlatformState::Unknown] {
                assert_eq!(account_wait(source, true, 0, off), None);
            }
            let wait = account_wait(source, true, 0, power).unwrap();
            request_resident_scan_on_power(source, true, power, None, wait);
            with_source_cadence(source, |cadence| {
                assert_eq!(cadence.account_wait_passes, 1);
                let expected = now + Duration::from_secs(due);
                assert_eq!(cadence.paced_scan_due(), Some(expected), "{refused:?}");
            });
        }
        request_on_destination_change(source, "first-import-pace", power, || false);
        with_source_cadence(source, |cadence| {
            assert_eq!(cadence.account_wait_passes, 0);
            assert_eq!(cadence.account_retry_at, None);
        });
    });
}
