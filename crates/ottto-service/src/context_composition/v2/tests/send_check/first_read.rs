//! A transcript with lines from before the account that reads it signed in.
use super::*;

/// One measured request that calls the tool `word`, with its window closed.
/// The call has no time unless it is `timed`.
pub(super) fn request(source: Source, cwd: &str, n: i64, word: &str, timed: bool) -> Vec<Value> {
    let mut lines = work(source, cwd, n, word);
    if !timed {
        lines[1].as_object_mut().unwrap().remove("timestamp");
    }
    let stamp = ts(day(n).date(), 9);
    match source {
        Source::Claude => {
            lines[1]["message"]["usage"] = json!({"input_tokens":100});
            // The next request takes the call's result in.
            let mut next = lines[1].clone();
            next["uuid"] = json!(format!("next-{n}"));
            next["timestamp"] = json!(stamp);
            next["message"] = json!({"id":format!("next-{n}"),"content":[],
                "usage":{"input_tokens":150}});
            lines.push(next);
            lines.push(json!({"type":"system","subtype":"compact_boundary",
                "uuid":format!("closed-{n}"),"sessionId":"s1","timestamp":stamp}));
            as_session(lines, "s2")
        }
        Source::Codex => {
            lines[0]["payload"]["id"] = json!("c2");
            lines.push(json!({"timestamp":stamp,"type":"token_usage_record",
                "payload":{"usage":{"input_tokens":100,"output_tokens":1}}}));
            lines.push(json!({"timestamp":stamp,"type":"compacted",
                "payload":{"replacement_history":[]}}));
            lines
        }
    }
}

/// "b" signs in at noon of day 1. A file made after its counting began holds
/// work of days 0 and 1, a call without a time and work of day 3.
///
/// `noted`: the counting record has the account change. Without it "c" takes
/// over from "b", which no pass counted for, and the record knows neither.
fn only_its_own_days(source: Source, noted: bool) {
    let start = noted.then_some(1);
    let handover = Handover::new("first-read", source, start);
    let (env, cwd) = (&handover.env, handover.env.cwd());
    let account = if noted {
        "b"
    } else {
        save_start(env, "c", Some(1));
        handover.signed_in.set("c");
        "c"
    };
    assert!(handover.pass(1, account).session_days.is_empty());
    // File systems may date a file by a coarser clock than the one read here.
    std::thread::sleep(Duration::from_millis(50));
    let mut lines = request(source, &cwd, 0, BEFORE, true);
    lines.extend(request(source, &cwd, 1, BEFORE, true));
    lines.extend(request(source, &cwd, 2, BEFORE, false));
    lines.extend(request(source, &cwd, 3, AFTER, true));
    write_records(&transcript(env, source, "second"), &lines);

    let mut pass = pass_for(account, &handover.signed_in);
    for _ in 0..2 {
        run_pass(env, source, 3, &mut pass);
    }
    // Lines from before counting began here give session days no name at all.
    for body in &pass.session_days {
        let text = body.to_string();
        assert!(!text.contains(BEFORE) && !text.contains(AFTER), "{body}");
        for unit in body["units"].as_array().unwrap() {
            assert_eq!(unit["start_offset"], 0);
        }
    }
    let early = [0, 1].map(|n| day(n).date().to_string());
    assert!(pass.days_sent.contains(&day(3).date().to_string()));
    assert!(!pass.days_sent.iter().any(|day| early.contains(day)));
    handover.env.cleanup();
}

#[test]
fn claude_sends_only_its_own_days_of_a_file_first_read_later() {
    only_its_own_days(Source::Claude, true);
    only_its_own_days(Source::Claude, false);
}

#[test]
fn codex_sends_only_its_own_days_of_a_file_first_read_later() {
    only_its_own_days(Source::Codex, true);
    only_its_own_days(Source::Codex, false);
}

/// [privacy] A file from before the first pass, read whole once its opening is
/// answered. Its session days give each allowed name; with a first day, no line
/// from before counting began gives one.
fn names_of_an_imported_file(source: Source) {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    let refused = "folder/inner/list";
    for start in [None, Some(0)] {
        let env = Env::uninstalled(&format!("send-check-imported-{}", source.label()));
        let cwd = env.cwd();
        let signed_in = Rc::new(Cell::new("a"));
        let run = |n: i64| {
            let mut pass = pass_for("a", &signed_in);
            pass.named = start;
            run_pass(&env, source, n, &mut pass);
            pass.session_days
        };
        let path = transcript(&env, source, "session");
        write_records(&path, &request(source, &cwd, 0, BEFORE, true));
        assert!(run(0).is_empty());
        for (n, word) in [(1, &*shaped), (2, refused), (3, AFTER)] {
            append_records(&path, &request(source, &cwd, n, word, true));
        }
        record_opening_verdict(&env, source, &path, day(3), false);
        let bodies = run(3);
        assert!(!bodies.is_empty());
        let text = json!(bodies).to_string();
        assert_eq!(
            [BEFORE, &*shaped, refused, AFTER].map(|word| text.contains(word)),
            [start.is_none(), false, false, start.is_none()],
            "{source:?} {start:?} {text}"
        );
        let units = bodies.iter().flat_map(|b| b["units"].as_array().unwrap());
        assert!(units.clone().all(|unit| unit["start_offset"] == 0));
        let days: BTreeSet<_> = units.map(|unit| unit["day"].to_string()).collect();
        // The days that go begin with the first day too.
        assert_eq!(days.len(), if start.is_none() { 4 } else { 3 });
        env.cleanup();
    }
}

#[test]
fn claude_names_the_days_of_an_imported_file() {
    names_of_an_imported_file(Source::Claude);
}

#[test]
fn codex_names_the_days_of_an_imported_file() {
    names_of_an_imported_file(Source::Codex);
}

/// [privacy] One transcript that two accounts use in turn: each gets days of
/// its own only, also the first one when it comes back. Counting starts at the
/// first compaction after a sign-in.
fn each_account_gets_its_own_days(source: Source) {
    let env = Env::new(&format!("send-check-own-days-{}", source.label()));
    let signed_in = Rc::new(Cell::new("a"));
    let path = transcript(&env, source, "session");
    for (account, start, days) in [
        ("a", None, [0, 1, 2]),
        ("b", Some(2), [3, 4, 5]),
        ("a", Some(5), [6, 7, 8]),
    ] {
        if start.is_some() {
            window_upload::tests::change_account(&env.state);
            signed_in.set(account);
        }
        save_start(&env, account, start);
        let mut sent = BTreeSet::new();
        for n in days {
            let lines = request(source, &env.cwd(), n, AFTER, true);
            if path.exists() {
                append_records(&path, &lines);
            } else {
                write_records(&path, &lines);
            }
            let mut pass = pass_for(account, &signed_in);
            run_pass(&env, source, n, &mut pass);
            sent.extend(pass.days_sent);
        }
        let own = days.map(|n| day(n).date().to_string());
        assert!(!sent.is_empty(), "{account} {days:?}");
        assert!(sent.iter().all(|day| own.contains(day)), "{own:?} {sent:?}");
    }
    env.cleanup();
}

#[test]
fn claude_gives_each_account_its_own_days() {
    each_account_gets_its_own_days(Source::Claude);
}

#[test]
fn codex_gives_each_account_its_own_days() {
    each_account_gets_its_own_days(Source::Codex);
}
