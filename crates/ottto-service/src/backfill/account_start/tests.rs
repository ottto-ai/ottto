//! What counts as the account's start, and what is saved of it.
use super::*;
use serde_json::json;

const AT: &str = "2026-11-01T06:00:00Z";
const LATER: &str = "2026-11-05T06:00:00Z";

fn device(id: &str) -> LocalDeviceBinding {
    LocalDeviceBinding {
        device_id: id.into(),
        machine_id: Some("machine-test".into()),
        sources: vec!["codex".into()],
    }
}

fn from(at: &str) -> Option<StartAnswer> {
    Some(StartAnswer::From(at.into()))
}

/// What `state` says for user "b" on `connection` once `answer` is in.
fn settle(
    state: &mut BackfillState,
    connection: &str,
    answer: Option<StartAnswer>,
) -> Option<StartWait> {
    let device = device(connection);
    let owner = StartOwner {
        user: Some("b"),
        device: &device,
        destination_namespace: "namespace-b",
    };
    let lost = state.prior_history_unverified;
    state.settle_start(&owner, answer.as_ref(), lost)
}

fn saved(at: Option<&str>, user: Option<&str>) -> BackfillState {
    BackfillState {
        backfill_cutoff_at: at.map(str::to_owned),
        backfill_cutoff_user_id: user.map(str::to_owned),
        ..Default::default()
    }
}

fn first_day(state: BackfillState, wait: Option<StartWait>) -> Option<i32> {
    PassStart { state, wait }.first_day()
}

#[test]
fn only_a_complete_answer_counts() {
    let decode = |state: Value, at: Value| StartAnswer::decode(Some(&state), Some(&at));
    assert_eq!(decode(json!("from"), json!(AT)), from(AT));
    assert_eq!(decode(json!("none"), Value::Null), Some(StartAnswer::None));
    assert_eq!(
        decode(json!("unclear"), Value::Null),
        Some(StartAnswer::Unclear)
    );
    for (state, at) in [
        (json!("from"), Value::Null),
        (json!("from"), json!("soon")),
        (json!("none"), json!(AT)),
        (json!("later"), Value::Null),
        (json!(1), Value::Null),
    ] {
        assert_eq!(decode(state.clone(), at), None, "{state}");
    }
    assert_eq!(StartAnswer::decode(None, None), None);
    assert_eq!(StartAnswer::decode(Some(&json!("none")), None), None);
}

/// Nothing saved, a start that lost a part, one saved for somebody else and a
/// file that cannot be read are one case: the server has to say.
#[test]
fn what_is_not_a_saved_answer_waits_for_the_server() {
    let mut destination_only = saved(None, None);
    destination_only.backfill_cutoff_destination_namespace = Some("namespace-b".into());
    let unreadable = BackfillState {
        prior_history_unverified: true,
        ..Default::default()
    };
    for state in [
        saved(None, None),
        saved(None, Some("b")),
        saved(Some("soon"), Some("b")),
        saved(Some(AT), Some("a")),
        saved(Some(AT), None),
        destination_only,
        unreadable,
    ] {
        for (answer, wait) in [
            (None, StartWait::NoAnswer),
            (Some(StartAnswer::Unclear), StartWait::Unclear),
        ] {
            let mut state = state.clone();
            let before = state.clone();
            assert_eq!(settle(&mut state, "device-b", answer), Some(wait));
            assert_eq!(state, before, "a wait changes nothing");
            assert_eq!(first_day(state, Some(wait)), Some(i32::MAX));
        }
        let mut started = state.clone();
        assert_eq!(settle(&mut started, "device-b", from(AT)), None);
        assert_eq!(started.backfill_cutoff_at.as_deref(), Some(AT));
        assert_eq!(started.backfill_cutoff_user_id.as_deref(), Some("b"));
        assert!(!started.claim_backfill_policy_full);

        let lost = state.prior_history_unverified;
        let of_nobody = state.backfill_cutoff_at.as_deref() == Some(AT)
            && state.backfill_cutoff_user_id.is_none();
        let mut whole = state.clone();
        assert_eq!(
            settle(&mut whole, "device-b", Some(StartAnswer::None)),
            None
        );
        if of_nobody {
            assert_eq!(
                whole, state,
                "\"none\" removes no start of an unknown person"
            );
            continue;
        }
        // A file that is there keeps what the last connect said.
        assert_eq!(whole.claim_backfill_policy_full, lost);
        assert_eq!(first_day(whole, None), None);
    }
}

#[test]
fn a_saved_start_never_changes() {
    for answer in [
        None,
        from(LATER),
        Some(StartAnswer::None),
        Some(StartAnswer::Unclear),
    ] {
        let mut state = saved(Some(AT), Some("b"));
        let before = state.clone();
        assert_eq!(settle(&mut state, "device-b", answer), None);
        assert_eq!(state, before);
    }
}

/// While the signed-in person is not known, or the connect that saved the
/// start did not learn the person, only a later start takes its place.
#[test]
fn a_start_only_moves_later_while_the_person_is_unknown() {
    let device = device("device-b");
    for (person, saved_for) in [(None, Some("b")), (None, None), (Some("b"), Some(""))] {
        let owner = StartOwner {
            user: person,
            device: &device,
            destination_namespace: "namespace-b",
        };
        for answer in [from("2026-10-20T06:00:00Z"), Some(StartAnswer::None)] {
            let mut state = saved(Some(AT), saved_for);
            let before = state.clone();
            let wait = state.settle_start(&owner, answer.as_ref(), true);
            assert_eq!((wait, state), (None, before), "{person:?} {saved_for:?}");
        }
        let mut state = saved(Some(AT), saved_for);
        assert_eq!(state.settle_start(&owner, from(LATER).as_ref(), true), None);
        assert_eq!(state.backfill_cutoff_at.as_deref(), Some(LATER));
    }
}

#[test]
fn a_saved_none_counts_for_its_connection_and_gives_way_to_a_start() {
    let mut state = BackfillState::default();
    settle(&mut state, "device-b", Some(StartAnswer::None));
    for answer in [None, Some(StartAnswer::Unclear)] {
        assert_eq!(settle(&mut state, "device-b", answer), None);
    }
    assert_eq!(
        settle(&mut state, "device-new", None),
        Some(StartWait::NoAnswer)
    );
    assert_eq!(settle(&mut state, "device-b", from(LATER)), None);
    assert_eq!(state.backfill_cutoff_at.as_deref(), Some(LATER));
    assert_eq!(state.no_start_device_id, None);
}

/// The first whole UTC day after the start.
#[test]
fn a_start_is_followed_by_its_first_whole_day() {
    let day = |at: &str| first_day(saved(Some(at), Some("b")), None);
    let date = time::Date::from_calendar_date(2026, time::Month::November, 2).unwrap();
    assert_eq!(day(AT), Some(date.to_julian_day()));
    // The last second of the calendar, written an hour west of UTC.
    assert_eq!(day("9999-12-31T23:59:59-01:00"), Some(i32::MAX));
}
