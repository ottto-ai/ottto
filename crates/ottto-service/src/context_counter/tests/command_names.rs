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
fn totals_by_type_are_the_same_under_either_name_and_both() {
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
        // A window saved under the earlier names goes on under the new one.
        let mut both = read([BEFORE, AFTER], idle);
        assert_eq!([&old, &new, &both].map(by_type), [total; 3]);
        for name in ["cat + head", "cat + tail", "cat"] {
            assert!(row(&mut both, &shell(name)).0 > 0);
        }
        assert_eq!(row(&mut old, &file), before);
        assert_eq!(row(&mut new, &file), after);
        let opening = Key::part("opening");
        assert_eq!(row(&mut old, &opening), (100, [200, 0, 100, 0, 0]));
        assert_eq!(row(&mut new, &opening), (100, [200, 0, 100, 0, 0]));
    }
}

/// Each request of one window: when, its model, its input by type and output.
const REQUESTS: [(i64, &str, InputTypes, u64); 4] = [
    (1, "model-a", [0, 0, 100, 0], 4),
    (2, "model-a", [100, 0, 10, 18], 4),
    (DAY_MS + 1, "model-a", [128, 0, 0, 28], 4),
    (DAY_MS + 2, "model-b", [100, 28, 28, 28], 4),
];

/// Tokens by type, by day and model.
type Landed = Vec<(i64, String, TypeCells)>;

/// The tokens by type the rows got for each request, by day and model. The
/// window is saved and read again before every request but the first, and
/// `names` are those of the shell results each of these brings.
fn landed(names: [[&str; 2]; 3]) -> (Vec<Landed>, DaySums) {
    let mut w = Window::default();
    let mut requests = Vec::new();
    let mut all = DaySums::default();
    let mut collect = |w: &mut Window, sums: &mut Landed| {
        for day in w.drain() {
            let rows = day.types.iter().flat_map(|(_, rows)| rows);
            for (_, model, cells) in rows.filter(|row| row.2 != TypeCells::default()) {
                let (at, model) = (i64::from(day.day), model.as_deref().unwrap().to_owned());
                let place = sums.iter().position(|(d, m, _)| (*d, m) == (at, &model));
                let place = place.unwrap_or_else(|| {
                    sums.push((at, model, TypeCells::default()));
                    sums.len() - 1
                });
                for (sum, tokens) in sums[place].2.iter_mut().zip(cells) {
                    *sum += tokens;
                }
            }
            all.merge(&day);
        }
    };
    for (i, (at, model, input, output)) in REQUESTS.into_iter().enumerate() {
        let mut sums = Vec::new();
        if i > 0 {
            w.entered(shell(names[i - 1][0]), 8);
            w.entered(Key::part("read"), 8);
            w.entered(shell(names[i - 1][1]), 8);
            w.idle();
            collect(&mut w, &mut sums);
            w = serde_json::from_value(json!(w)).unwrap();
        }
        // The request before this one lands here at the latest.
        w.reply_starts(Some(at), Some(model));
        collect(&mut w, &mut sums);
        requests.push(sums);
        charged(&mut w, input, Some(output));
    }
    let mut sums = Vec::new();
    w.close();
    collect(&mut w, &mut sums);
    requests.push(sums);
    (requests, all)
}

#[test]
fn a_window_that_changes_names_keeps_every_requests_tokens_by_type() {
    // Nothing lands before the first request. After that the rows hold each
    // request's own numbers, on its day and under its model.
    let mut own = vec![Vec::new()];
    for (at, model, [read, hour, short, input], output) in REQUESTS {
        let types = [read, hour, short, input, output];
        own.push(vec![(at / DAY_MS, model.to_owned(), types)]);
    }
    let changed = [BEFORE, AFTER, AFTER];
    for names in [[BEFORE; 3], [AFTER; 3], changed] {
        let (requests, mut all) = landed(names);
        assert_eq!(requests, own);
        for name in names.into_iter().flatten() {
            let model = Some("model-a".into());
            assert!(all.cells(1, &shell(name), &model)[TOKENS] > 0, "{name}");
        }
    }
}
