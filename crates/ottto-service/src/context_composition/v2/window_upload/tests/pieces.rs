//! Pieces are byte-identical to the envelope-of-values pieces they replace.
use super::*;

/// The earlier split: every row a value inside its piece.
fn split_by_values<R: Serialize>(first: Value, mut base: Value, rows: &[R]) -> Vec<String> {
    let mut pieces = vec![first];
    let mut size = pieces[0].to_string().len();
    for row in rows {
        let row = json!(row);
        let bytes = row.to_string().len() + 1;
        let mut held = pieces.last_mut().unwrap()["rows"].as_array_mut().unwrap();
        if size + bytes > PIECE_BYTES || held.len() == 5000 {
            base["piece"] = json!(pieces.len());
            size = base.to_string().len();
            pieces.push(base.clone());
            held = pieces.last_mut().unwrap()["rows"].as_array_mut().unwrap();
        }
        size += bytes;
        held.push(row);
    }
    pieces[0]["pieces"] = json!(pieces.len());
    pieces
        .iter()
        .map(|piece| to_raw_value(piece).unwrap().get().to_owned())
        .collect()
}

type Row = (
    &'static str,
    String,
    Option<String>,
    Option<&'static str>,
    u64,
    i64,
    [u64; 3],
);

fn envelopes() -> (Value, Value) {
    let base = json!({
        "session_id": "s-\"quoted\"\\path",
        "day": "2026-12-21",
        "file_key": "0123456789abcdef0123456789abcdef",
        "generation": 7,
        "start_offset": 0,
        "revision": 47,
        "workspace_hash": "w",
        "agent_thread": null,
        "names_withheld": false,
        "rows": [],
        "piece": 0,
        "config_root_id": "z-last",
        "repository_hash": "r"
    });
    let mut first = base.clone();
    first["requests"] = json!(3);
    first["pieces"] = json!(9);
    first["tools"] = json!([["Read", 2, 30], ["mcp__x", 1, 5]]);
    first["cache_changes"] = json!([{"b": 1, "a": "x"}]);
    (first, base)
}

#[test]
fn pieces_match_the_value_pieces_byte_for_byte() {
    let row = |n: u64, text: String| -> Row {
        let model = (n % 3 != 0).then(|| format!("model-é-{n}"));
        let file = (n % 2 == 0).then_some("rs");
        (
            ["system", "tool_result", "user"][n as usize % 3],
            text,
            model,
            file,
            u64::MAX - n,
            -(n as i64),
            [n, 0, n * 7],
        )
    };
    // Small rows past the row cap; then rows of escapes and wide characters
    // large enough to split on bytes, with one that fills a piece alone.
    let mut rows: Vec<Row> = (0..12_001).map(|n| row(n, format!("Bash\t{n}"))).collect();
    rows.extend((0..40).map(|n| {
        row(
            n,
            format!("\"\\\u{1}✓{}", "x".repeat(20_000 + 997 * n as usize)),
        )
    }));
    rows.push(row(1, "y".repeat(PIECE_BYTES - 600)));
    rows.extend((0..3).map(|n| row(n, String::new())));
    for rows in [
        &rows[..0],
        &rows[..1],
        &rows[..5000],
        &rows[..5001],
        &rows[..],
    ] {
        let (first, base) = envelopes();
        let expected = split_by_values(first.clone(), base.clone(), rows);
        let pieces = split_pieces(first, base, rows).unwrap();
        let pieces: Vec<&str> = pieces.iter().map(|piece| piece.get()).collect();
        assert_eq!(pieces, expected);
    }
    let (first, base) = envelopes();
    assert!(split_pieces(first, base, &rows).unwrap().len() > 4);
}
