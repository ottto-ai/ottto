//! Select whole names on the send copy, after the day's piece boundaries are fixed.
use super::super::file::checked_file_path;
use super::{
    columns, Piece, Receipt, EXPANDED_BYTES, NAMED_FILES, NAMED_FILE_TOKENS, PIECE_BYTES,
    POST_BYTES,
};
use crate::context_counter::files::{count, weight, Costs, Counts, Limit, Name, Parent, Place};
use crate::context_counter::DaySums;
use serde_json::{json, Value};
use std::cmp::Reverse;
use std::collections::BTreeMap;

const SHARE: u128 = 80;
const SENT_ROWS: usize = 1000;
const FIELD: usize = ",\"file_reads\":".len();

fn sendable(path: &str) -> bool {
    checked_file_path(path)
        .or_else(crate::composition_kinds::names::refused)
        .is_some()
}

impl Receipt {
    pub(super) fn fit_files(&self, piece: &mut Piece, day: &mut DaySums, repository: bool) {
        let Some(costs) = &day.file_costs else { return };
        let named = !self.hides_names() && self.instruction_paths;
        let space = PIECE_BYTES.saturating_sub(piece.bytes() + piece.growth + FIELD);
        let expanded = EXPANDED_BYTES.saturating_sub(POST_BYTES + piece.expanded + FIELD);
        let wide = self.file_costs && named && !costs.by_type && day.sends_types();
        if wide {
            if let Some(table) = cut(costs, repository, space, expanded, SHARE) {
                piece.expanded += FIELD + columns::expanded(&table);
                piece.envelope["file_reads"] = table;
                return;
            }
        }
        if !self.file_reads {
            if wide {
                count(Limit::Omitted);
            }
            return;
        }
        if wide {
            count(Limit::Legacy);
        }
        // Derive the older list from all reads, including those below the cut.
        day.files = Some(
            costs
                .reads()
                .into_iter()
                .map(|(path, kind, reads, size)| (path.filter(|s| sendable(s)), kind, reads, size))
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
            count(Limit::Omitted);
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

/// Moves one name's rows to the row of smaller files with the same parent.
fn fold(rows: &mut BTreeMap<Key, Counts>, name: &Name, costs: &Costs, mut size: Option<&mut Size>) {
    for (parent, counts) in &costs.entries[name] {
        rows.remove(&(name.clone(), parent.clone()));
        let smaller = Name(Some(Place::Smaller), None, name.2.clone());
        let smaller = (smaller, parent.clone());
        let old = rows.get(&smaller).copied();
        let mut sum = old.unwrap_or_default();
        for (cell, n) in sum.iter_mut().zip(counts) {
            *cell = cell.saturating_add(*n);
        }
        if let Some(size) = &mut size {
            size.change(&(name.clone(), parent.clone()), counts, false);
            if let Some(old) = &old {
                size.change(&smaller, old, false);
            }
            size.change(&smaller, &sum, true);
        }
        rows.insert(smaller, sum);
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
        let named = |path: &str| repository && sendable(path);
        if !name.listed() || !name.1.as_deref().is_none_or(named) {
            // Reads and size stay, by type. What they cost has no file.
            let unknown = Name(Some(Place::Unknown), None, name.2.clone());
            for (_, [reads, size, ..]) in parents {
                if *reads > 0 || *size > 0 {
                    let row = rows.entry((unknown.clone(), None)).or_default();
                    row[0] = row[0].saturating_add(*reads);
                    row[1] = row[1].saturating_add(*size);
                }
            }
            continue;
        }
        let amount = weight(parents);
        if name.1.is_some() {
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
            count(Limit::Names);
            break;
        }
        covered += *w;
        keep += 1;
    }

    for (_, name) in names.drain(keep..) {
        fold(&mut rows, name, costs, None);
    }
    let mut size = Size::default();
    for (key, counts) in &rows {
        size.change(key, counts, true);
    }
    let fits = |size: &Size, n| size.bytes(n) <= space && size.expanded + 2 <= expanded;
    let mut row_limit = false;
    let mut byte_limit = false;
    while rows.len() > SENT_ROWS || !fits(&size, rows.len()) {
        if rows.len() > SENT_ROWS {
            row_limit = true;
        } else {
            byte_limit = true;
        }
        let Some((_, name)) = names.pop() else { break };
        fold(&mut rows, name, costs, Some(&mut size));
    }
    if row_limit {
        count(Limit::Rows);
    }
    if byte_limit {
        count(Limit::Space);
    }
    if rows.len() > SENT_ROWS || !fits(&size, rows.len()) {
        return None;
    }
    let rows: Vec<_> = rows.iter().map(|(k, c)| cells(k, c)).collect();
    columns::table(&rows).ok()
}
