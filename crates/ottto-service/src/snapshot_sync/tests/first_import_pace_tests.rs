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
/// in a row without an accepted upload; an accepted one or a new account
/// starts again.
#[test]
fn account_wait_asks_for_a_bounded_run_of_early_passes() {
    let mut cadence = SourceCadence::new(CadenceConfig::cost_first(SNAPSHOT_SYNC_INTERVAL));
    let run = |cadence: &mut SourceCadence| {
        (0..8)
            .filter(|_| cadence.retry_account_wait(true, 0))
            .count()
    };
    assert_eq!(run(&mut cadence), 5);
    assert!(cadence.retry_account_wait(true, 3), "the rest still waits");
    assert_eq!(run(&mut cadence), 5);
    assert!(!cadence.retry_account_wait(false, 3), "nothing waits");
    assert_eq!(run(&mut cadence), 5);
    cadence.record_account_switch(Instant::now());
    assert_eq!(run(&mut cadence), 5);
}
