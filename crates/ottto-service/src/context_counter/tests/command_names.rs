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
fn names_that_join_move_tokens_between_rows_and_never_between_days_types() {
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
fn a_window_open_across_the_update_keeps_its_rows() {
    let mut day = read([BEFORE, AFTER], false);
    assert_eq!(by_type(&day), [224, 0, 110, 38, 0]);
    // What entered before stands under its names, divided as it was.
    let [first, second] = BEFORE.map(shell);
    assert_eq!(row(&mut day, &first), (8, [8, 0, 8, 0, 0]));
    assert_eq!(row(&mut day, &second), (8, [8, 0, 0, 8, 0]));
    assert_eq!(row(&mut day, &shell(AFTER[0])), (16, [0, 0, 0, 16, 0]));
    assert_eq!(row(&mut day, &Key::part("read")), (16, [8, 0, 2, 14, 0]));
}
