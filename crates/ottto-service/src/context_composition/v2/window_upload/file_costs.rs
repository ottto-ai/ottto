//! Select whole names on the send copy, after the day's piece boundaries are fixed.
use super::super::file::checked_file_path;
use super::{
    columns, Piece, Receipt, EXPANDED_BYTES, NAMED_FILES, NAMED_FILE_TOKENS, PIECE_BYTES,
    POST_BYTES,
};
use crate::context_counter::files::{weight, Costs, Counts, Name, Parent, Place};
use crate::context_counter::DaySums;
use serde_json::{json, Value};
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::BTreeMap;

const SHARE: u128 = 80;
const SENT_ROWS: usize = 1000;
const FIELD: usize = ",\"file_reads\":".len();

thread_local! {
    static LIMITS: Cell<[usize; 5]> = const { Cell::new([0; 5]) };
}

fn limit(index: usize) {
    LIMITS.with(|cell| {
        let mut values = cell.get();
        values[index] += 1;
        cell.set(values);
    });
}

pub(super) fn take_limits() -> [usize; 5] {
    LIMITS.with(Cell::take)
}

fn safe(name: &Name) -> bool {
    name.1.as_deref().is_none_or(|path| {
        checked_file_path(path)
            .or_else(crate::composition_kinds::names::refused)
            .is_some()
    })
}

impl Receipt {
    pub(super) fn fit_files(&self, piece: &mut Piece, day: &mut DaySums, repository: bool) {
        let Some(costs) = &day.file_costs else { return };
        let named = !self.hides_names() && self.instruction_paths;
        let space = PIECE_BYTES.saturating_sub(piece.bytes() + piece.growth + FIELD);
        let expanded = EXPANDED_BYTES.saturating_sub(POST_BYTES + piece.expanded + FIELD);
        if self.file_costs && named && !costs.by_type && day.sends_types() {
            if let Some(table) = cut(costs, repository, space, expanded, SHARE) {
                piece.expanded += FIELD + columns::expanded(&table);
                piece.envelope["file_reads"] = table;
                return;
            }
            limit(3);
        }
        if !self.file_reads {
            return;
        }
        // Derive the older list from all reads, including those below the cut.
        day.files = Some(
            costs
                .reads()
                .into_iter()
                .map(|(path, kind, reads, size)| {
                    let path = path.filter(|s| {
                        checked_file_path(s)
                            .or_else(crate::composition_kinds::names::refused)
                            .is_some()
                    });
                    (path, kind, reads, size)
                })
                .collect(),
        );
        day.fold_files(if named { NAMED_FILES } else { 0 }, NAMED_FILE_TOKENS);
        let table = day
            .files
            .as_deref()
            .and_then(|rows| columns::table(rows).ok());
        if let Some(table) = table.filter(|t| {
            t.to_string().len() + columns::position_growth(t) <= space
                && columns::expanded(t) <= expanded
        }) {
            piece.expanded += FIELD + columns::expanded(&table);
            piece.envelope["file_reads"] = table;
        } else {
            limit(4);
        }
    }
}

type Key = (Name, Parent);

fn cells((name, parent): &Key, counts: &Counts) -> [Value; 16] {
    let (model, part, tool, command) = parent
        .as_ref()
        .map_or((None, None, None, None), |(m, p, t, c)| {
            (m.as_deref(), Some(p.as_ref()), t.as_deref(), c.as_deref())
        });
    let [reads, size, cached, hour, short, fresh] = counts.map(Value::from);
    [
        json!("file"),
        json!(name.0),
        Value::Null,
        Value::Null,
        json!(name.1),
        json!(name.2),
        json!(model),
        json!(part),
        json!(tool),
        json!(command),
        reads,
        size,
        cached,
        hour,
        short,
        fresh,
    ]
}

/// Track constant columns as rows move. Repacking after each name would
/// repeatedly serialize the entire table near the byte limit.
#[derive(Default)]
struct Size {
    values: [BTreeMap<String, usize>; 16],
    lengths: [usize; 16],
    expanded: usize,
}

impl Size {
    fn change(&mut self, key: &Key, counts: &Counts, add: bool) {
        let adjust = |n: &mut usize, by| if add { *n += by } else { *n -= by };
        adjust(&mut self.expanded, 2);
        for (i, cell) in cells(key, counts).into_iter().enumerate() {
            let encoded = cell.to_string();
            adjust(&mut self.expanded, encoded.len() + 1);
            adjust(
                &mut self.lengths[i],
                encoded.len() + 1 + columns::position_growth(&cell),
            );
            let values = &mut self.values[i];
            if add {
                *values.entry(encoded).or_default() += 1;
            } else if let Some(n) = values.get_mut(&encoded) {
                *n -= 1;
                if *n == 0 {
                    values.remove(&encoded);
                }
            }
        }
    }

    fn bytes(&self, n: usize) -> usize {
        if n == 0 {
            return 3;
        }
        let columns = self.values.iter().zip(self.lengths).map(|(values, bytes)| {
            if values.len() == 1 {
                bytes / n
            } else {
                bytes + 2
            }
        });
        2 + n.to_string().len() + columns.sum::<usize>()
    }
}

pub(super) fn cut(
    costs: &Costs,
    repository: bool,
    space: usize,
    expanded: usize,
    share: u128,
) -> Option<Value> {
    const COUNT_GROUPS: bool = true;
    let mut groups = 0;
    let mut smaller = 0;
    let mut names = Vec::new();
    let mut rows = BTreeMap::<Key, Counts>::new();
    for (name, parents) in &costs.entries {
        if !name.listed() || !safe(name) {
            continue;
        }
        let amount = weight(parents);
        if name.1.is_some() {
            if !repository {
                continue;
            }
            names.push((Reverse(amount), name));
        } else if name.0 == Some(Place::Smaller) {
            smaller += amount;
        } else if COUNT_GROUPS {
            groups += amount;
        }
        for (parent, counts) in parents {
            rows.insert((name.clone(), parent.clone()), *counts);
        }
    }
    names.sort_unstable();
    let total = groups + smaller + names.iter().map(|(Reverse(w), _)| *w).sum::<u128>();
    let mut covered = groups;
    let mut keep = 0;
    for (Reverse(w), _) in &names {
        if covered * 100 >= total * share {
            break;
        }
        if keep == NAMED_FILES {
            limit(0);
            break;
        }
        covered += *w;
        keep += 1;
    }

    let mut size = Size::default();
    for (key, counts) in &rows {
        size.change(key, counts, true);
    }
    let fits = |size: &Size, n| size.bytes(n) <= space && size.expanded + 2 <= expanded;
    let mut row_limit = false;
    let mut byte_limit = false;
    while names.len() > keep || rows.len() > SENT_ROWS || !fits(&size, rows.len()) {
        if names.len() <= keep {
            if rows.len() > SENT_ROWS {
                row_limit = true;
            } else {
                byte_limit = true;
            }
        }
        let Some((_, name)) = names.pop() else { break };
        for (parent, _) in &costs.entries[name] {
            let key = (name.clone(), parent.clone());
            let counts = rows.remove(&key)?;
            size.change(&key, &counts, false);
            let smaller = (
                Name(Some(Place::Smaller), None, name.2.clone()),
                parent.clone(),
            );
            if let Some(old) = rows.get(&smaller) {
                size.change(&smaller, old, false);
            }
            let sum = rows.entry(smaller.clone()).or_default();
            for (cell, n) in sum.iter_mut().zip(counts) {
                *cell = cell.saturating_add(n);
            }
            size.change(&smaller, sum, true);
        }
    }
    if row_limit {
        limit(1);
    }
    if byte_limit {
        limit(2);
    }
    if rows.len() > SENT_ROWS || !fits(&size, rows.len()) {
        return None;
    }
    let rows: Vec<_> = rows.iter().map(|(k, c)| cells(k, c)).collect();
    columns::table(&rows).ok()
}
