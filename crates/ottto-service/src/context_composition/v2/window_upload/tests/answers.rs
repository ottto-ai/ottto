//! Answers that leave a unit owed, and where the resending ends.
use super::*;

fn split_day(words: &[&str]) -> (Example, SourceStats) {
    let mut e = Example::new(|r| {
        r.units
            .insert(10, (7, rows((words.len() - 1) * PIECE_ROWS + 1, 56)));
    });
    for word in words {
        e.relay
            .replies
            .push_back(json!({"accepted":true,"results":[word]}));
    }
    let stats = e.run(false);
    assert_eq!(e.relay.bodies.len(), words.len());
    assert_eq!(e.relay.bodies[0]["units"][0]["pieces"], words.len());
    (e, stats)
}

#[test]
fn day_with_stale_and_stored_pieces_stays_owed() {
    for words in [["stale", "stored"], ["stored", "stale"]] {
        let (mut e, stats) = split_day(&words);
        assert_eq!(stats.windows["stale_mixed"], 1);
        assert!(!e.ack().windows.values().next().unwrap().answered);
        assert!(e.index.owed_windows.contains(SCOPE));

        // The whole day goes again, every piece at one higher revision.
        let first = std::mem::take(&mut e.relay.bodies);
        assert_eq!(e.run(false).windows["stored"], 2);
        assert_eq!(e.relay.bodies.len(), 2);
        for (original, retry) in first.iter().zip(&e.relay.bodies) {
            marker::assert_retry(original, retry);
        }
        assert_eq!(
            e.relay.bodies[0]["units"][0]["revision"],
            e.relay.bodies[1]["units"][0]["revision"]
        );
        assert!(e.ack().windows.values().next().unwrap().answered);
        assert!(!e.index.owed_windows.contains(SCOPE));
    }
}

#[test]
fn day_with_only_stale_pieces_is_final() {
    let (mut e, stats) = split_day(&["stale", "stale"]);
    assert_eq!(stats.windows["stale"], 2);
    assert!(!stats.windows.contains_key("stale_mixed"));
    assert!(e.ack().windows.values().next().unwrap().answered);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
}

// Nothing counts the tries of a mixed day. It ends when the server no
// longer keeps the day, if not sooner.
#[test]
fn a_day_that_stays_mixed_ends_when_the_server_no_longer_keeps_it() {
    let (mut e, _) = split_day(&["stale", "stored"]);
    let answer = |e: &mut Example, words: [&str; 2]| {
        for word in words {
            e.relay
                .replies
                .push_back(json!({"accepted":true,"results":[word]}));
        }
        e.run(false)
    };
    assert_eq!(
        answer(&mut e, ["stored", "stale"]).windows["stale_mixed"],
        1
    );
    assert!(e.index.owed_windows.contains(SCOPE));

    assert_eq!(answer(&mut e, ["expired", "expired"]).windows["expired"], 2);
    assert!(e.ack().windows.values().next().unwrap().answered);
    let sent = e.relay.bodies.len();
    e.run(false);
    assert_eq!(e.relay.bodies.len(), sent);
}

#[test]
fn an_invalid_piece_parks_the_build_whatever_the_other_pieces_say() {
    let (e, stats) = split_day(&["stale", "stored", "invalid"]);
    assert!(!stats.windows.contains_key("stale_mixed"));
    let ack = e.ack();
    let receipt = ack.windows.values().next().unwrap();
    assert!(!receipt.answered && receipt.invalid_build.is_some());
}

#[test]
fn not_applied_leaves_only_that_unit_owed() {
    let mut e = Example::new(days);
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["stored","not_applied","replaced"]}));
    let stats = e.run(false);
    assert_eq!(stats.windows["not_applied"], 1);
    let ack = e.ack();
    for u in e.relay.bodies[0]["units"].as_array().unwrap() {
        let day = u["day"].as_str().unwrap()[8..].parse::<i32>().unwrap() - 1;
        let a = &ack.windows[&format!("a/{}/{day}", u["generation"])];
        assert_eq!(a.answered, day != 11);
        assert!(a.invalid_build.is_none());
    }
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
    assert_eq!(e.relay.bodies[1]["units"].as_array().unwrap().len(), 1);
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 2);
}

#[test]
fn not_applied_three_times_ends_the_resending() {
    let mut e = Example::new(days);
    e.relay
        .replies
        .push_back(json!({"accepted":true,"results":["stored","not_applied","replaced"]}));
    for _ in 0..2 {
        e.relay
            .replies
            .push_back(json!({"accepted":true,"results":["not_applied"]}));
    }
    for sent in 1..=3 {
        e.run(false);
        assert_eq!(e.relay.bodies.len(), sent);
    }
    let ack = e.ack();
    let ended: Vec<_> = ack
        .windows
        .values()
        .filter(|a| a.invalid_build.is_some())
        .collect();
    assert_eq!(ended.len(), 1);
    assert!(!ended[0].answered);
    assert_eq!(ended[0].not_applied, Some(3));
    e.run(false);
    assert_eq!(e.relay.bodies.len(), 3);
}

/// [behaviour] A 400 or a 415 leaves that folder's session day and the folders
/// behind it owed; the next pass sends them again, compressed. Only a 400 also
/// brings back the detail lists, which travel uncompressed and so still arrive
/// where every compressed request is damaged.
#[test]
fn refused_session_days_stay_owed_and_only_a_400_resumes_the_detail_lists() {
    let folders = ["folder-1", "folder-2", "folder-3"];
    let dates = |bodies: &[Value]| -> Vec<String> {
        bodies
            .iter()
            .flat_map(|body| body["units"].as_array().unwrap())
            .map(|unit| unit["day"].as_str().unwrap().to_owned())
            .collect()
    };
    for status in [400, 415] {
        let mut e = Example::new(|_| {});
        // One accepted day confirms the receiver, so the lists stop.
        assert!(e.pass(true));
        assert_eq!((e.relay.bodies.len(), e.relay.compositions.len()), (1, 1));
        for (id, day) in folders.iter().zip(10..) {
            let (_, mut state) = counted();
            state.counts[0].units.clear();
            let sums = DaySums {
                day,
                ..Default::default()
            };
            state.counts[0].units.insert(day, (1, sums));
            rewrite_scope(&mut e, id, &state);
        }

        // The first folder is stored, the second refused, the third waits.
        e.relay.statuses = [200, status].into();
        let (stats, details) = e.execute(false, Some(true));
        assert!(!details);
        assert_eq!(stats.windows.contains_key("refused"), status == 400);
        assert_eq!(dates(&e.relay.bodies[1..]), ["1970-01-11", "1970-01-12"]);
        // The daily upload of the same pass went out and keeps its receipt.
        assert_eq!(e.relay.compositions.len(), 2);
        let daily = e.ack();
        assert!(!daily.destination.is_empty());
        let owed: Vec<_> = e.index.owed_windows.iter().cloned().collect();
        assert_eq!(owed, folders[1..]);
        for (id, answered) in folders.iter().zip([true, false, false]) {
            let ack: UploadAck = read_json(&ack_path(&e.dir, SOURCE, id))
                .unwrap()
                .unwrap_or_default();
            assert_eq!(ack.windows.values().any(|a| a.answered), answered);
            assert!(ack.windows.values().all(|a| a.invalid_build.is_none()));
        }

        // The stand-in server accepts only gzip, so the resend is compressed.
        let details = e.pass(true);
        assert_eq!(details, status == 400, "{status}");
        assert_eq!(dates(&e.relay.bodies[3..]), ["1970-01-12", "1970-01-13"]);
        assert!(e.index.owed_windows.is_empty());
        let daily_again = &e.relay.compositions[2..];
        assert_eq!(daily_again.len(), usize::from(status == 400));
        assert!(daily_again.iter().all(|d| d.get("sessions_7d").is_some()));

        e.pass(true);
        assert_eq!(e.relay.bodies.len(), 5, "every day is settled");
    }
}
