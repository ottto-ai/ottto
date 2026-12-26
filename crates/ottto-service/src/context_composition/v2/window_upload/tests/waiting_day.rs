//! A counted day that waits to be sent while accounts leave and connect again.
use super::*;
use crate::control::tests::connect_again::{around_connecting, Leaves, OTHER, SAME};
use serial_test::serial;

const LEAVES: [Leaves; 5] = [
    Leaves::NotBefore,
    Leaves::Ended(r#"{"detail":"Setup run expired"}"#),
    Leaves::Ended(r#"{"detail":"Telemetry device is not active"}"#),
    Leaves::SignedOut,
    Leaves::Forgotten,
];

/// What one pass did: the days it sent, and whether one still waits.
type Pass = (usize, bool);
const SENT: Pass = (1, false);
const WAITS: Pass = (0, true);
const GONE: Pass = (0, false);

/// One waiting day, day 10, of the account whose files are saved now.
fn save() -> Example {
    save_after(|_| {})
}

fn save_after(change: impl FnOnce(&mut Gate)) -> Example {
    let account = destination().unwrap().unwrap();
    let mut e = Example::new(|record| record.destination = account.clone());
    let dir = state_dir(&ottto_core::default_support_dir());
    copy_dir(&e.dir, &dir);
    e.dir = dir;
    let gate = &mut e.index.gate;
    gate.current.destination = account.clone();
    gate.latest = [(account, gate.current.at)].into();
    change(gate);
    e.relay.live = Some(gate.current.clone());
    let record = InstallRecord {
        gate: gate.clone(),
        ..Default::default()
    };
    write_json(&install_path(&e.dir, SOURCE.label()), &record).unwrap();
    e
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// One pass for the account signed in now, on the server's day `today`.
fn pass_on(e: &mut Example, today: i64) -> Pass {
    let live = e.relay.live.as_mut().unwrap();
    live.destination = destination().unwrap().unwrap();
    live.at = today * DAY * 1_000_000;
    e.relay.bodies.clear();
    e.pass(true);
    let units = |body: &Value| body["units"].as_array().unwrap().len();
    let sent = e.relay.bodies.iter().map(units).sum();
    (sent, e.index.owed_windows.contains(SCOPE))
}

fn pass(e: &mut Example) -> Pass {
    pass_on(e, 12)
}

#[test]
#[serial]
fn a_waiting_day_is_sent_once_the_same_account_connects_again() {
    for leaves in LEAVES {
        let passes = around_connecting(leaves, &[SAME], save, |e| (pass(e), pass(e)));
        assert_eq!(passes, [(SENT, GONE)], "{leaves:?}");
    }
}

#[test]
#[serial]
fn a_waiting_day_is_never_sent_for_another_account() {
    for leaves in LEAVES {
        let passes = around_connecting(leaves, &[OTHER, SAME], save, pass);
        assert_eq!(passes, [WAITS, SENT], "{leaves:?}");
    }
}

#[test]
#[serial]
fn a_waiting_day_ends_after_fourteen_days() {
    for (today, expected) in [(23, SENT), (24, GONE)] {
        let passes = around_connecting(Leaves::SignedOut, &[SAME], save, |e| pass_on(e, today));
        assert_eq!(passes, [expected], "day {today}");
    }
}

#[test]
#[serial]
fn a_day_already_discarded_stays_discarded() {
    let of_the_account: fn(&mut Gate) = |gate| {
        let account = gate.current.destination.clone();
        gate.erased_through.insert(account, gate.epoch);
    };
    let of_everyone: fn(&mut Gate) = |gate| gate.erased_all_through = gate.epoch;
    for discard in [of_the_account, of_everyone] {
        let discarded = || save_after(discard);
        let passes = around_connecting(Leaves::SignedOut, &[SAME], discarded, pass);
        assert_eq!(passes, [GONE]);
    }
}
