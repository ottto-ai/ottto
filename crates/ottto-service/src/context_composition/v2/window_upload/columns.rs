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
fn position_growth(value: &Value) -> usize {
    match value {
        Value::Array(cells) => cells.iter().map(position_growth).sum(),
        Value::String(text) => {
            let digits = PIECE_BYTES.max(POST_BYTES).ilog10() as usize + 1;
            digits.saturating_sub(text.len() + 2)
        }
        _ => 0,
    }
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
        };
        loop {
            let table = table(&rows[..count])?;
            piece.rows = table
                .as_array()
                .unwrap()
                .iter()
                .map(to_raw_value)
                .collect::<serde_json::Result<_>>()?;
            if piece.bytes() + extra + position_growth(&table) <= PIECE_BYTES {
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
    for unit in units {
        for key in TABLES {
            let Some(Value::Array(table)) = unit.get_mut(key) else {
                continue;
            };
            for column in &mut table[1..] {
                match column {
                    Value::Array(cells) => cells.iter_mut().for_each(&mut index),
                    cell => index(cell),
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
