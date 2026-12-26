//! Shares of a real result follow its row through settlement and restore.
use super::*;
use crate::context_counter::{CallStatus, Charge, HeldText, Usage, DAY_MS};
use serde_json::json;

fn named(path: &str) -> Name {
    Name(None, Some(path.into()), Some("rs".into()))
}

fn key() -> Key {
    Key(
        "shell_read".into(),
        Some("Bash".into()),
        Some("cat".into()),
        None,
    )
}

fn result(w: &mut Window, names: &[&str], weight: u64, enabled: bool) {
    let result = enabled.then(|| ResultFiles {
        weight,
        overhead: 0,
        files: names
            .iter()
            .map(|s| {
                let mut name = named(s);
                if s.is_empty() {
                    name.1 = None;
                }
                (name, 1, 1)
            })
            .collect(),
    });
    w.tool_result_weighted(
        None,
        [(key(), weight, weight, weight, result)],
        CallStatus::Ok,
        None,
        false,
        0,
    );
}

fn charge(w: &mut Window, model: &str, types: InputTypes, late: bool) {
    w.reply_starts(Some(10), Some(model));
    w.measured_with_charge(
        Usage {
            input: Some(types.iter().sum()),
            output: Some(0),
            thinking: None,
        },
        Some(Charge {
            types,
            done: true,
            at: Some(if late { DAY_MS } else { 10 }),
            ..Default::default()
        }),
    );
}

fn collect(w: &mut Window, days: &mut Vec<DaySums>) {
    w.idle();
    for day in w.drain() {
        day_sums(days, day.day).merge(&day);
    }
    *w = serde_json::from_value(json!(w)).unwrap();
    *days = serde_json::from_value(json!(days)).unwrap();
}

fn paid(day: &DaySums) -> InputTypes {
    let mut sums: BTreeMap<Parent, InputTypes> = BTreeMap::new();
    let mut total = [0; 4];
    for parents in day.file_costs.as_ref().unwrap().entries.values() {
        for (p, counts) in parents {
            let sum = sums.entry(p.clone()).or_default();
            for i in 0..4 {
                sum[i] += counts[2 + i];
                total[i] += counts[2 + i];
            }
        }
    }
    for (p, given) in sums {
        let mut row = [0; 4];
        for (key, model, types) in day.types.iter().flat_map(|(_, rows)| rows) {
            if parent(key, model) == p {
                for i in 0..4 {
                    row[i] += types[i];
                }
            }
        }
        assert!(given.iter().zip(row).all(|(&a, b)| a <= b));
    }
    total
}

fn same_items(days: &[DaySums], reference: &[DaySums]) {
    assert_eq!(days.len(), reference.len());
    for (day, plain) in days.iter().zip(reference) {
        paid(day);
        assert_eq!(day.head, plain.head);
        assert_eq!(day.windows, plain.windows);
        assert_eq!(day.starts, plain.starts);
        assert_eq!(day.types, plain.types);
        assert_eq!(day.large, plain.large);
        assert_eq!(day.tools, plain.tools);
        assert_eq!(day.wake_ups, plain.wake_ups);
    }
}

#[test]
fn running_floors_survive_passes_and_restart_on_real_payment_changes() {
    for (models, late, expected) in [
        ("AA", 9, vec![2]),
        ("ABA", 9, vec![0]),
        ("AABBAA", 9, vec![6]),
        ("AAAA", 2, vec![2, 2]),
        ("AA", 1, vec![0, 0]),
    ] {
        let run = |enabled, cuts| {
            let mut w = Window::default();
            let mut days = Vec::new();
            charge(&mut w, "A", [0, 0, 0, 1], false);
            result(&mut w, &["a.rs", "b.rs"], 2, enabled);
            if cuts {
                collect(&mut w, &mut days);
            }
            for (i, model) in models.as_bytes().iter().enumerate() {
                charge(
                    &mut w,
                    if *model == b'A' { "A" } else { "B" },
                    [1, 0, 0, 1],
                    i >= late,
                );
                if cuts {
                    collect(&mut w, &mut days);
                }
            }
            collect(&mut w, &mut days);
            assert_eq!(w.day, 0);
            assert!(w.drain().is_empty());
            days
        };
        let once = run(true, false);
        let resumed = run(true, true);
        same_items(&once, &run(false, false));
        same_items(&resumed, &run(false, true));
        assert_eq!(
            once.iter().map(|d| &d.file_costs).collect::<Vec<_>>(),
            resumed.iter().map(|d| &d.file_costs).collect::<Vec<_>>()
        );
        assert_eq!(
            once.iter().map(|d| paid(d)[3]).collect::<Vec<_>>(),
            expected
        );
        if late < 9 {
            assert!(once[1].file_costs.as_ref().unwrap().reads().is_empty());
        }
    }
}

#[test]
fn a_cleared_day_starts_its_shares_again() {
    for (cleared, expected) in [(false, 2), (true, 0)] {
        let mut w = Window::default();
        let mut days = Vec::new();
        charge(&mut w, "A", [0, 0, 0, 1], false);
        result(&mut w, &["a.rs", "b.rs"], 2, true);
        charge(&mut w, "A", [1, 0, 0, 1], false);
        collect(&mut w, &mut days);
        if cleared {
            w.restart_file_shares();
        }
        charge(&mut w, "A", [1, 0, 0, 1], false);
        collect(&mut w, &mut days);
        assert_eq!(paid(&days[0])[3], expected);
    }
}

#[test]
fn an_unnamed_result_keeps_its_part_of_the_row_through_idle() {
    let run = |enabled, idle| {
        let mut w = Window::default();
        let mut days = Vec::new();
        charge(&mut w, "A", [1, 0, 0, 0], false);
        result(&mut w, &[""], 4, enabled);
        w.reply_starts(Some(2), None);
        if idle {
            w.settle_idle();
            collect(&mut w, &mut days);
        }
        result(&mut w, &["a.rs"], 4, enabled);
        charge(&mut w, "A", [1, 0, 0, 8], false);
        collect(&mut w, &mut days);
        days
    };
    for idle in [false, true] {
        let days = run(true, idle);
        same_items(&days, &run(false, idle));
        assert_eq!(paid(&days[0]), [0, 0, 0, 4], "idle: {idle}");
    }
}

#[test]
fn a_result_beside_a_settled_one_has_its_exact_weight_wherever_runs_end() {
    let run = |saved: bool| {
        let mut w = Window::default();
        let mut days = Vec::new();
        charge(&mut w, "A", [1, 0, 0, 0], false);
        result(&mut w, &["a.rs"], 4, true);
        w.reply_starts(Some(2), None);
        w.settle_idle();
        collect(&mut w, &mut days);
        result(&mut w, &["b.rs"], 8, true);
        w.hold_text(&key(), 8, HeldText::default(), |_| Some(4));
        if saved {
            w.settle();
            collect(&mut w, &mut days);
        }
        charge(&mut w, "A", [1, 0, 0, 8], false);
        collect(&mut w, &mut days);
        days
    };
    let days = run(false);
    same_items(&days, &run(true));
    for days in [days, run(true)] {
        let costs = days[0].file_costs.as_ref().unwrap();
        for path in ["a.rs", "b.rs"] {
            let sent: u64 = costs.entries[&named(path)].iter().map(|(_, n)| n[5]).sum();
            assert_eq!(sent, 4, "{path}");
        }
    }
}

#[test]
fn corrections_shrink_and_compaction_credit_only_the_surviving_prefix() {
    let run = |enabled| {
        let mut w = Window::default();
        charge(&mut w, "A", [1, 0, 0, 0], false);
        result(&mut w, &["a.rs"], 4, enabled);
        result(&mut w, &["b.rs"], 4, enabled);
        charge(&mut w, "A", [1, 2, 2, 4], false);
        let correction = Charge {
            types: [1, 2, 2, 5],
            done: true,
            at: Some(11),
            ..Default::default()
        };
        w.recharged(correction.clone());
        w.recharged(correction);
        charge(&mut w, "A", [4, 0, 0, 0], false);
        w.compacted(Some(4), Some(12));
        assert!(w.marks.empty());
        let mut days = Vec::new();
        collect(&mut w, &mut days);
        days
    };
    let days = run(true);
    same_items(&days, &run(false));
    assert_eq!(paid(&days[0]), [3, 2, 2, 4]);
    let entries = &days[0].file_costs.as_ref().unwrap().entries;
    assert_eq!(entries[&named("b.rs")][0].1[2], 0);
}

#[test]
fn unnamed_weights_and_an_oversize_result_stay_in_the_row() {
    let run = |enabled| {
        let mut w = Window::default();
        charge(&mut w, "A", [1, 0, 0, 0], false);
        result(&mut w, &["a.rs", ""], 4, enabled);
        result(&mut w, &[&"x".repeat(LIVE_BYTES)], 4, enabled);
        w.reply_starts(Some(2), None);
        w.settle_idle();
        let mut days = Vec::new();
        collect(&mut w, &mut days);
        charge(&mut w, "A", [1, 0, 0, 8], false);
        collect(&mut w, &mut days);
        days
    };
    let _ = take_limits();
    let days = run(true);
    assert!(take_limits().any(|limit| limit == ("file_result_limit", 1)));
    same_items(&days, &run(false));
    assert_eq!(paid(&days[0]), [0, 0, 0, 2]);
    assert_eq!(
        days[0]
            .file_costs
            .as_ref()
            .unwrap()
            .reads()
            .iter()
            .map(|r| r.2)
            .sum::<u64>(),
        3
    );
}

#[test]
fn saved_limit_folds_on_merge_and_falls_back_for_distinct_parents() {
    for distinct in [false, true] {
        let mut day = DaySums::default();
        let mut more = DaySums::default();
        for i in 0..=SAVED_ROWS {
            let p = parent(
                &key(),
                &Some(if distinct {
                    format!("m{i}").into()
                } else {
                    "m".into()
                }),
            );
            let sums = if i < SAVED_ROWS { &mut day } else { &mut more };
            sums.costs()
                .unwrap()
                .add(named(&format!("f{i}")), p, [1, 1, 1, 0, 0, 0]);
        }
        day.merge(&more);
        let costs = day.costs().unwrap();
        assert_eq!(costs.by_type, distinct);
        assert!(costs.rows <= SAVED_ROWS / 2);
        assert_eq!(costs.reads().iter().map(|r| r.2).sum::<u64>(), 2001);
        assert_eq!(
            costs
                .entries
                .values()
                .map(|rows| weight(rows))
                .sum::<u128>(),
            if distinct { 0 } else { 2001 }
        );
    }
}

use crate::context_counter::{
    no_rules, CacheRow, LargeCells, Order, StartCuts, ToolHash, TypeCells, WakeClock, WakeRow,
    WindowRows, Windows,
};

// The previous checkpoint reader. Fields skipped in both directions are omitted.
#[derive(Serialize, Deserialize)]
struct PreviousDay {
    day: Day,
    head: [u64; 9],
    windows: Vec<(i64, WindowRows)>,
    tools: Vec<(Box<str>, u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cache: Vec<CacheRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    after_compaction: Vec<CacheRow>,
    #[serde(default)]
    cache_counted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    types: Windows<TypeCells>,
    #[serde(default)]
    type_rules: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    starts: Vec<StartCuts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wake_ups: Option<Vec<WakeRow>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<Vec<FileRow>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    large: Option<Windows<LargeCells>>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct PreviousWindow {
    start: i64,
    latest: Option<i64>,
    day: Day,
    model: Model,
    requests: u64,
    measured: bool,
    last_input: Option<u64>,
    output: Option<u64>,
    thinking: Option<u64>,
    previous_output: Option<u64>,
    previous_thinking: Option<u64>,
    rows: Vec<Row>,
    tools: Vec<(Box<str>, u64, bool)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_hashes: Vec<ToolHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_loads: Option<(Box<str>, u64)>,
    tools_changed: bool,
    items: [u64; 4],
    whole: [bool; 4],
    first: [Option<usize>; 4],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    out: Vec<PreviousDay>,
    #[serde(skip_serializing_if = "Order::is_empty")]
    order: Order,
    #[serde(skip_serializing_if = "no_rules")]
    type_rules: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    charge: Option<Charge>,
    wake: WakeClock,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    may_repeat: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    after_compaction: bool,
}

pub(crate) fn previous(day: &DaySums, window: &Window) -> (DaySums, Window) {
    let pair: (PreviousDay, PreviousWindow) = serde_json::from_value(json!([day, window])).unwrap();
    assert!(pair.0.files.is_none());
    let stored = json!(pair);
    assert!(stored[0].get("file_costs").is_none());
    assert!(stored[1].get("marks").is_none());
    serde_json::from_value(stored).unwrap()
}
