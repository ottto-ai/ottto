//! Codex calls: every finished item is one, however results are shared out.
use super::*;

fn ran(item: Value, n: u32) -> Value {
    with(item, "id", json!(format!("exec-{n}")))
}

fn connector(status: &str) -> Value {
    json!({"type":"McpToolCall","id":"i","server":"notes","tool":"search","status":status,
        "result":{"content":[{"type":"text","text":"found"}]}})
}

/// A day's calls and failed calls per row, and all its other cells.
type Calls = Vec<(String, u64, u64)>;

fn calls(sums: &DaySums) -> (Calls, Vec<(Key, Vec<u64>)>) {
    let (mut calls, mut rest) = (Vec::new(), Vec::new());
    for (key, _, cells) in sums.windows.iter().flat_map(|(_, rows)| rows) {
        let name = key.2.as_ref().or(key.1.as_ref()).unwrap_or(&key.0);
        if cells[0] > 0 {
            calls.push((name.to_string(), cells[0], cells[4]));
        }
        // Not calls, failures, unknown statuses and the first request with a call.
        let other = |i: &usize| ![0, 4, 7, 8].contains(i);
        let other = (0..cells.len()).filter(other).map(|i| cells[i]);
        rest.push((key.clone(), other.collect()));
    }
    calls.sort();
    rest.sort_by_key(|(key, _)| format!("{key:?}"));
    (calls, rest)
}

/// Read with a save after every line, and in one go: the same day.
fn both_ways(lines: &[String]) -> DaySums {
    let read = |checkpoint| {
        let lines = lines.iter().cloned();
        read_since(
            Source::Codex,
            lines,
            true,
            CopiedMode::Own,
            (1, 0, 1),
            checkpoint,
        )
    };
    let sums = read(true);
    assert_eq!(sums, read(false));
    sums
}

fn expected(rows: &[(&str, u64, u64)]) -> Calls {
    let rows = rows
        .iter()
        .map(|&(name, n, failed)| (name.to_string(), n, failed));
    rows.collect()
}

/// [money] One result with four calls counts four. Its tokens are shared out
/// as if the items had no ids of their own.
#[test]
fn a_cell_counts_every_call_in_its_result() {
    let day = |own_ids: bool| {
        let items = [
            command("git status", "clean"),
            connector("failed"),
            command("git status", "still clean"),
            connector("completed"),
        ];
        let items = items.into_iter().zip(1..);
        let items = items.map(|(item, n)| if own_ids { ran(item, n) } else { item });
        let mut lines = vec![cell(1, "c1"), usage(2, 1, 100, 10, 0)];
        lines.extend(items.map(|item| inner(3, item)));
        lines.push(cell_output(
            4,
            "c1",
            &["clean", "found", "still clean", "found"],
        ));
        lines.push(usage(5, 2, 200, 0, 0));
        lines.push(usage(6, 3, 200, 0, 0));
        calls(&both_ways(&lines))
    };
    let ((counted, tokens), (one, same)) = (day(true), day(false));
    assert_eq!(
        counted,
        expected(&[("git status", 2, 0), ("notes/search", 2, 1)])
    );
    assert_eq!(one, expected(&[("git status", 1, 0)]));
    assert_eq!(tokens, same);
}

/// [behaviour] A cell returned while its call still ran. The call counts when
/// it ends, once, and brings no tokens. A direct call that ends after its own
/// result was counted there.
#[test]
fn a_late_finish_counts_once_without_tokens() {
    let day = |late: Option<Value>| {
        let mut lines = vec![
            cell(1, "c1"),
            usage(2, 1, 100, 10, 0),
            inner(3, ran(command("git status", "clean"), 1)),
            cell_output(4, "c1", &["clean"]),
        ];
        lines.extend(late.map(|item| inner(5, item)));
        lines.push(usage(6, 2, 200, 0, 0));
        lines.push(usage(7, 3, 200, 0, 0));
        calls(&both_ways(&lines))
    };
    let (before, tokens) = day(None);
    assert_eq!(before, expected(&[("git status", 1, 0)]));

    let (counted, same) = day(Some(ran(command("git status", "late"), 2)));
    assert_eq!(counted, expected(&[("git status", 2, 0)]));
    assert_eq!(same, tokens);

    let (counted, rows) = day(Some(ran(connector("failed"), 2)));
    assert_eq!(
        counted,
        expected(&[("git status", 1, 0), ("notes/search", 1, 1)])
    );
    let rows = rows
        .into_iter()
        .filter(|(_, cells)| cells.iter().any(|n| *n > 0));
    assert_eq!(rows.collect::<Vec<_>>(), tokens);

    let direct = with(command("git status", "late"), "id", json!("call_1"));
    assert_eq!(day(Some(direct)), (before.clone(), tokens.clone()));

    // What a person ran, and input to a running command, is no call.
    for source in ["user_shell", "unified_exec_interaction"] {
        let item = ran(with(command("git status", "x"), "source", json!(source)), 2);
        assert_eq!(day(Some(item)), (before.clone(), tokens.clone()));
    }
}

/// [behaviour] Six connector calls end one after the other, after their cell
/// returned as still running: the cell's own call and six more.
#[test]
fn six_late_connector_calls_count_six() {
    let mut lines = vec![
        cell(1, "c1"),
        cell_output(2, "c1", &["Script running"]),
        usage(3, 1, 100, 10, 0),
    ];
    lines.extend((1..=6).map(|n| inner(4, ran(connector("completed"), n))));
    lines.push(usage(5, 2, 200, 0, 0));
    lines.push(usage(6, 3, 200, 0, 0));
    let (counted, _) = calls(&both_ways(&lines));
    assert_eq!(counted, expected(&[("exec", 1, 0), ("notes/search", 6, 0)]));
}

/// [behaviour] A cell names its command and returns before that ended. The
/// command counts when it ends, not twice. Lines without an ordinal have no
/// items, so there the text is the call.
#[test]
fn a_command_named_in_a_cell_counts_when_it_ends() {
    let day = |ordinal: bool, late: bool| {
        let call = json!({"type":"custom_tool_call","name":"exec","call_id":"c1","input":
            "const r = await tools.exec_command({cmd: \"git status\", workdir: \"/w\"});"});
        let output = json!({"type":"custom_tool_call_output","call_id":"c1","output":[
            {"type":"input_text","text":"Script running"}]});
        let line = |second, payload| {
            let mut line: Value = serde_json::from_str(&item(second, payload)).unwrap();
            if ordinal {
                line["ordinal"] = json!(second);
            }
            line.to_string()
        };
        let mut lines = vec![line(1, call), usage(2, 1, 100, 10, 0), line(3, output)];
        if late {
            lines.push(inner(4, ran(command("git status", "clean"), 1)));
        }
        lines.push(usage(5, 2, 200, 0, 0));
        lines.push(usage(6, 3, 200, 0, 0));
        let sums = both_ways(&lines);
        assert!(row(&sums, "git").2[1] > 0);
        calls(&sums).0
    };
    assert_eq!(day(true, false), expected(&[("exec", 1, 0)]));
    assert_eq!(
        day(true, true),
        expected(&[("exec", 1, 0), ("git status", 1, 0)])
    );
    assert_eq!(day(false, false), expected(&[("git status", 1, 0)]));
}

/// [behaviour] A cell's command ends while a direct call runs. Each counts on
/// its own row, also when the direct call writes no item.
#[test]
fn a_direct_call_keeps_its_own_call_beside_a_late_item() {
    for own_item in [true, false] {
        let mut lines = vec![
            item(
                1,
                json!({"type":"function_call","name":"search","namespace":"mcp__notes","call_id":"d","arguments":"{}"}),
            ),
            usage(2, 1, 100, 10, 0),
            inner(3, ran(command("git status", "clean"), 1)),
        ];
        if own_item {
            lines.push(inner(3, with(connector("failed"), "id", json!("d"))));
        }
        lines.push(item(
            4,
            json!({"type":"function_call_output","call_id":"d","output":"found"}),
        ));
        lines.push(usage(5, 2, 200, 0, 0));
        // Without an item the row keeps the name on the call's own line.
        let own = if own_item {
            ("notes/search", 1, 1)
        } else {
            ("search", 1, 0)
        };
        assert_eq!(
            calls(&both_ways(&lines)).0,
            expected(&[("git status", 1, 0), own])
        );
    }
}

/// [behaviour] Another session's lines at the start of a fork add no call.
#[test]
fn copied_late_items_add_no_call() {
    let copied = inner(1, ran(command("git status", "late"), 1));
    let own = [usage(2, 10, 100, 10, 0), usage(3, 11, 200, 0, 0)];
    let day = |lines: Vec<String>| read(Source::Codex, lines, true, CopiedMode::BeforeOrdinal(10));
    let with_copy = [vec![copied], own.to_vec()].concat();
    assert_eq!(day(with_copy), day(own.to_vec()));
}
