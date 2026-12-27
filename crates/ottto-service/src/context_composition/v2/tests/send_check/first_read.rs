//! A transcript first read by the account that signed in after its first lines.
use super::*;

/// One measured request that calls the tool `word`, with its window closed.
/// The call has no time unless it is `timed`.
fn request(source: Source, cwd: &str, n: i64, word: &str, timed: bool) -> Vec<Value> {
    let mut lines = work(source, cwd, n, word);
    if !timed {
        lines[1].as_object_mut().unwrap().remove("timestamp");
    }
    let stamp = ts(day(n).date(), 9);
    match source {
        Source::Claude => {
            lines[1]["message"]["usage"] = json!({"input_tokens":100});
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
    let (account, device) = if noted {
        ("b", "device-b")
    } else {
        save_start(env, "c", Some(1));
        handover.signed_in.set("c");
        ("c", "device-c")
    };
    assert!(handover.pass(1, account, device).is_empty());
    // File systems may date a file by a coarser clock than the one read here.
    std::thread::sleep(Duration::from_millis(50));
    let mut lines = request(source, &cwd, 0, BEFORE, true);
    lines.extend(request(source, &cwd, 1, BEFORE, true));
    lines.extend(request(source, &cwd, 2, BEFORE, false));
    lines.extend(request(source, &cwd, 3, AFTER, true));
    write_records(&transcript(env, source, "second"), &lines);

    let mut pass = pass_for(account, &handover.signed_in);
    for _ in 0..2 {
        run_pass(env, source, 3, device, &mut pass);
    }
    let last = &pass.sent.last().unwrap().body;
    assert_eq!(has(last, 3, AFTER), (true, true), "{last}");
    for sent in &pass.sent {
        for n in [0, 1] {
            assert_eq!(has(&sent.body, n, BEFORE), (false, false), "{}", sent.body);
        }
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
