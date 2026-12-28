//! Transpose one piece at a time, then index its text when the body is known.
use super::{Piece, PIECE_BYTES, PIECE_ROWS, POST_BYTES};
use anyhow::{bail, ensure, Result};
use serde::Serialize;
use serde_json::{json, value::to_raw_value, Value};
use std::collections::HashMap;

const TABLES: [&str; 6] = [
    "rows",
    "tools",
    "cache_changes",
    "wake_ups",
    "start_parts",
    "file_reads",
];

pub(super) fn table<R: Serialize>(rows: &[R]) -> Result<Value> {
    let mut columns = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let Value::Array(cells) = serde_json::to_value(row)? else {
            bail!("expected a list of cells");
        };
        if i == 0 {
            columns.resize_with(cells.len(), || Vec::with_capacity(rows.len()));
        }
        ensure!(cells.len() == columns.len(), "inconsistent row widths");
        for (column, cell) in columns.iter_mut().zip(cells) {
            ensure!(
                matches!(cell, Value::Null | Value::String(_) | Value::Number(_)),
                "invalid table cell"
            );
            column.push(cell);
        }
    }
    let mut table = vec![Value::from(rows.len())];
    for mut column in columns {
        table.push(if column.windows(2).all(|pair| pair[0] == pair[1]) {
            column.swap_remove(0)
        } else {
            Value::Array(column)
        });
    }
    Ok(Value::Array(table))
}

// A short quoted name can grow when replaced by a position. Even a
// single large piece has fewer distinct names than bytes in its batch.
// Reserve that many digits without depending on the other pieces.
pub(super) fn position_growth(value: &Value) -> usize {
    match value {
        Value::Array(cells) => cells.iter().map(position_growth).sum(),
        Value::String(text) => {
            let digits = PIECE_BYTES.max(POST_BYTES).ilog10() as usize + 1;
            digits.saturating_sub(text.len() + 2)
        }
        _ => 0,
    }
}

/// Upper bound after expanding constant columns into rows with text inline.
pub(super) fn expanded(table: &Value) -> usize {
    let n = table[0].as_u64().unwrap_or(0) as usize;
    let mut bytes = 2 + 2 * n;
    for column in table.as_array().into_iter().flatten().skip(1) {
        let size = column.to_string().len();
        bytes += if column.is_array() {
            size
        } else {
            n * (1 + size)
        };
    }
    bytes
}

/// Choose boundaries on the independent text form. Even an empty first
/// piece can be useful when its day tables leave no room for the first row,
/// unless one of them is the list of start parts.
pub(super) fn split<R: Serialize>(first: Value, base: Value, mut rows: &[R]) -> Result<Vec<Piece>> {
    let mut pieces = Vec::new();
    let mut envelope = first;
    loop {
        let mut count = rows.len().min(PIECE_ROWS);
        let extra: usize = TABLES
            .iter()
            .filter_map(|key| envelope.get(*key))
            .map(position_growth)
            .sum();
        let mut piece = Piece {
            envelope,
            rows: Vec::new(),
            growth: 0,
            expanded: 0,
        };
        loop {
            let table = table(&rows[..count])?;
            piece.rows = table
                .as_array()
                .unwrap()
                .iter()
                .map(to_raw_value)
                .collect::<serde_json::Result<_>>()?;
            piece.growth = extra + position_growth(&table);
            if piece.bytes() + piece.growth <= PIECE_BYTES {
                piece.expanded = piece.envelope.to_string().len()
                    + expanded(&table)
                    + TABLES
                        .iter()
                        .filter_map(|key| piece.envelope.get(*key))
                        .map(expanded)
                        .sum::<usize>();
                break;
            }
            // A list of start parts is taken only beside rows of its own piece.
            let rowless = pieces.is_empty() && piece.envelope.get("start_parts").is_none();
            ensure!(count > 1 || (count == 1 && rowless), "oversize piece");
            count /= 2;
        }
        pieces.push(piece);
        rows = &rows[count..];
        if rows.is_empty() {
            break;
        }
        envelope = base.clone();
        envelope["piece"] = json!(pieces.len());
    }
    pieces[0].envelope["pieces"] = json!(pieces.len());
    Ok(pieces)
}

pub(super) fn name_positions(units: &mut [Value]) -> Vec<String> {
    let mut positions = HashMap::new();
    let mut index = |cell: &mut Value| {
        if let Value::String(text) = cell {
            let next = positions.len();
            let position = positions.entry(std::mem::take(text)).or_insert(next);
            *cell = Value::from(*position);
        }
    };
    // Reserve all existing item positions before indexing the wider file tables.
    for detail in [false, true] {
        for unit in units.iter_mut() {
            for key in TABLES {
                let Some(Value::Array(table)) = unit.get_mut(key) else {
                    continue;
                };
                if detail != (key == "file_reads" && table.len() == 17) {
                    continue;
                }
                for column in &mut table[1..] {
                    match column {
                        Value::Array(cells) => cells.iter_mut().for_each(&mut index),
                        cell => index(cell),
                    }
                }
            }
        }
    }
    let mut names = vec![String::new(); positions.len()];
    for (name, position) in positions {
        names[position] = name;
    }
    names
}

#[cfg(test)]
pub(super) mod tests;

/// The first piece, then pieces of `base` as the rows overflow a piece's
/// bytes or row count. Each row is written once; a piece is its envelope
/// with its rows' text in place of the empty list.
pub(super) fn split_pieces<R: Serialize>(
    first: Value,
    mut base: Value,
    rows: &[R],
) -> Result<Vec<Piece>> {
    let mut pieces = vec![Piece {
        envelope: first,
        rows: Vec::new(),
        growth: 0,
        expanded: 0,
    }];
    let mut size = pieces[0].envelope.to_string().len();
    ensure!(size <= PIECE_BYTES);
    for row in rows {
        let row = to_raw_value(row)?;
        let bytes = row.get().len() + 1;
        let held = pieces.last().unwrap().rows.len();
        if size + bytes > PIECE_BYTES || held == PIECE_ROWS {
            base["piece"] = json!(pieces.len());
            size = base.to_string().len();
            ensure!(size + bytes <= PIECE_BYTES);
            pieces.push(Piece {
                envelope: base.clone(),
                rows: Vec::new(),
                growth: 0,
                expanded: 0,
            });
        }
        size += bytes;
        pieces.last_mut().unwrap().rows.push(row);
    }
    pieces[0].envelope["pieces"] = json!(pieces.len());
    Ok(pieces)
}
