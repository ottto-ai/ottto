//! Tool results above 5,000 tokens, counted beside their row.
use super::*;
use crate::context_counter::{LargeCells, Window};
use columns::tests::decode;

/// A day's large results: command, model, count and tokens.
fn large(sums: &DaySums) -> Vec<(Option<&str>, Option<&str>, LargeCells)> {
    let list = sums.large.as_ref().unwrap();
    let rows = list.iter().flat_map(|(_, rows)| rows);
    rows.map(|(key, model, cells)| (key.2.as_deref(), model.as_deref(), *cells))
        .collect()
}

/// [behaviour] A Claude Code length unit is 1.65 tokens, so 3,031 units of
/// four characters are the first above 5,000 tokens.
#[test]
fn a_claude_result_is_large_above_5000_tokens() {
    let day = |units: usize| {
        let text = "a".repeat(4 * units);
        finish_claude([bash(), result(&text), reply("second", 9000)])
    };
    assert!(large(&day(3030)).is_empty());
    let day = day(3031);
    assert_eq!(large(&day), [(Some("git status"), None, [1, 5001])]);
}

/// [behaviour] One Codex output with two commands counts only the large one.
#[test]
fn a_codex_output_is_tested_per_command() {
    let (long, short) = ("a".repeat(24_000), "b".repeat(400));
    let day = codex_days([
        cell(1, "c1"),
        usage(2, 1, 100, 10, 0),
        inner(3, command("rg needle", &long)),
        inner(3, command("git status", &short)),
        cell_output(4, "c1", &[&long, &short]),
        usage(5, 2, 9000, 0, 0),
    ]);
    let [(command, None, [1, tokens])] = large(&day)[..] else {
        panic!("{:?}", day.large);
    };
    assert_eq!(command, Some("rg"));
    assert!((5900..=6100).contains(&tokens), "{tokens}");
}

/// [behaviour] Large results wait for the request that carries them, over a
/// save too, and land on its day and model.
#[test]
fn large_results_land_with_the_next_request() {
    let key = |command: &str| {
        Key(
            "other".into(),
            Some("Bash".into()),
            Some(command.into()),
            None,
        )
    };
    let mut window = Window::default();
    window.reply_starts(Some(1), Some("model-a"));
    let shares = [("a", 5001), ("b", 5000), ("a", 7000)];
    let shares = shares.map(|(name, tokens)| (key(name), 1, 1, tokens, None).into());
    window.tool_result_weighted(None, shares, CallStatus::Ok, None, false, 0);
    // An idle window is settled more than once and then goes on.
    for _ in 0..2 {
        window.settle_idle();
        assert!(window.drain().iter().all(|day| large(day).is_empty()));
    }
    let mut window: Window = serde_json::from_value(json!(window)).unwrap();
    window.reply_starts(Some(DAY + 1), Some("model-b"));
    let days = window.drain();
    let day = days.iter().find(|day| day.day == 1).unwrap();
    assert_eq!(large(day), [(Some("a"), Some("model-b"), [2, 12_001])]);

    let hidden = day.renamed(|_| Key::part("other"), |name| name.into());
    assert_eq!(large(&hidden), [(None, Some("model-b"), [2, 12_001])]);
    // A day an earlier build counted in part does not know.
    let mut old = json!(day);
    old.as_object_mut().unwrap().remove("large");
    let mut old: DaySums = serde_json::from_value(old).unwrap();
    old.merge(day);
    assert_eq!(old.large, None);
}

/// [format] The two numbers are the last columns of a row by type, only when
/// the server takes them and the whole day counted them.
#[test]
fn rows_by_type_end_with_the_large_results() {
    let ends = |live: bool, known: bool| {
        let mut e = Example::new(|record| {
            let mut sums = rows(2, 1);
            let window = &sums.windows[0];
            let (first, second) = (window.1[0].0.clone(), window.1[1].0.clone());
            sums.types = vec![(window.0, vec![(second, None, [0, 0, 0, 9, 0])])];
            let large = vec![(window.0, vec![(first, None, [2, 12_001])])];
            sums.large = known.then_some(large);
            record.units.clear();
            record.units.insert(10, (7, sums));
        });
        e.relay.live = Some(Hint {
            token_types: true,
            large_outputs: live,
            ..hint("a", 12)
        });
        e.run(false);
        let body = decode(&e.relay.bodies[0]);
        let rows = body["units"][0]["rows"].as_array().unwrap();
        rows.iter()
            .map(|row| row.as_array().unwrap()[20..].to_vec())
            .collect::<Vec<_>>()
    };
    let without = [[0, 0], [9, 0]];
    assert_eq!(ends(false, true), without);
    assert_eq!(ends(true, false), without);
    assert_eq!(ends(true, true), [[0, 0, 2, 12_001], [9, 0, 0, 0]]);
}
