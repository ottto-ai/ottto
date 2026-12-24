//! What another name for a command line does to a window: tokens can stand in
//! another row or type, a day's tokens by type stay the same.
use super::*;

/// Today's names of two lines that both print `cat`, and their one new name.
const BEFORE: [&str; 2] = ["cat + head", "cat + tail"];
const AFTER: [&str; 2] = ["cat"; 2];

fn shell(name: &str) -> Key {
    Key("file_tool".into(), None, Some(name.into()), None)
}

/// A window whose steps each enter two shell results with a file read
/// between them, saved after every step. Before the second request the
/// window can have gone idle.
fn read(steps: [[&str; 2]; 2], idle: bool) -> DaySums {
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], Some(0));
    let mut day = w.drain().remove(0);
    let last = if idle {
        [124, 0, 600, 0]
    } else {
        [124, 0, 0, 24]
    };
    // The first step's cache boundary stands inside what came in.
    for (names, types) in steps.into_iter().zip([[100, 0, 10, 14], last]) {
        w.entered(shell(names[0]), 8);
        w.entered(Key::part("read"), 8);
        w.entered(shell(names[1]), 8);
        w.idle();
        if idle {
            w.settle_idle();
        }
        w.drain().iter().for_each(|more| day.merge(more));
        w = serde_json::from_value(json!(w)).unwrap();
        w.reply_starts(Some(types[0] as i64), None);
        charged(&mut w, types, Some(0));
    }
    w.close();
    w.drain().iter().for_each(|more| day.merge(more));
    assert!(day.counted_by_type());
    for (_, rows) in &day.windows {
        assert!(rows
            .iter()
            .all(|(_, _, cells)| cells[EXACT] <= cells[TOKENS]));
    }
    day
}

fn by_type(day: &DaySums) -> TypeCells {
    let mut sum = TypeCells::default();
    for (_, _, cells) in day.types.iter().flat_map(|(_, rows)| rows) {
        for (sum, tokens) in sum.iter_mut().zip(cells) {
            *sum += tokens;
        }
    }
    sum
}

fn row(day: &mut DaySums, key: &Key) -> (u64, TypeCells) {
    let tokens = day.cells(1, key, &None)[TOKENS];
    (tokens, *day.type_cells(1, key, &None))
}

#[test]
fn totals_by_type_are_the_same_under_either_name() {
    let file = Key::part("read");
    for (idle, total, before, after) in [
        (
            false,
            [224, 0, 110, 38, 0],
            (16, [8, 0, 2, 14, 0]),
            (16, [8, 0, 0, 16, 0]),
        ),
        // After an idle time each row takes an equal share: 200 of three
        // rows' 600 tokens, and 300 of two rows'.
        (
            true,
            [224, 0, 710, 14, 0],
            (208, [8, 0, 202, 6, 0]),
            (312, [12, 0, 300, 12, 0]),
        ),
    ] {
        let [mut old, mut new] = [read([BEFORE; 2], idle), read([AFTER; 2], idle)];
        assert_eq!([by_type(&old), by_type(&new)], [total; 2]);
        assert_eq!(row(&mut old, &file), before);
        assert_eq!(row(&mut new, &file), after);
        let opening = Key::part("opening");
        assert_eq!(row(&mut old, &opening), (100, [200, 0, 100, 0, 0]));
        assert_eq!(row(&mut new, &opening), (100, [200, 0, 100, 0, 0]));
    }
}

#[test]
fn a_window_started_under_rules_2_is_not_sent_by_type_after_the_update() {
    const DAY: i64 = 86_400_000;
    let mut w = Window::default();
    w.reply_starts(Some(1), None);
    charged(&mut w, [0, 0, 100, 0], Some(0));
    w.entered(shell(BEFORE[0]), 8);
    w.idle();
    let [mut day, mut saved] = [json!(w.drain().remove(0)), json!(w)];
    day["type_rules"] = json!(2);
    saved["type_rules"] = json!(2);

    // The first day goes on after the update, and the window a day longer.
    let mut w: Window = serde_json::from_value(saved).unwrap();
    for (at, types) in [(2, [100, 0, 0, 24]), (DAY + 1, [124, 0, 0, 24])] {
        w.entered(shell(AFTER[0]), 8);
        w.reply_starts(Some(at), None);
        charged(&mut w, types, Some(0));
    }
    // Only the window after the next compaction counts by type again.
    w.compacted(None, None);
    w.reply_starts(Some(2 * DAY + 1), None);
    charged(&mut w, [0, 0, 50, 0], Some(0));
    w.close();
    let mut days = w.drain();
    let mut first: DaySums = serde_json::from_value(day).unwrap();
    first.merge(&days[0]);
    days[0] = first;

    assert_eq!(days.len(), 3);
    let sent: Vec<_> = days.iter().map(DaySums::sends_types).collect();
    assert_eq!(sent, [false, false, true]);
    // The totals go as always: all of the 24 and 24 tokens that came in.
    let entered = |day: &DaySums| -> u64 {
        let rows = day.windows.iter().flat_map(|(_, rows)| rows);
        rows.map(|(_, _, cells)| cells[TOKENS]).sum()
    };
    assert_eq!([entered(&days[0]), entered(&days[1])], [124, 24]);
}
