//! Select whole names on the send copy, after the day's piece boundaries are fixed.
use super::super::file::{checked_file_path, checked_home_path};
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
        let fits = |table: &Value| {
            table.to_string().len() + columns::position_growth(table) <= space
                && columns::expanded(table) <= expanded
        };
        let wide = self.file_costs && named && !costs.by_type && day.sends_types();
        if wide {
            if let Some(table) = cut(costs, (repository, self.home_files), SHARE, fits) {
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
        if let Some(table) = table.filter(fits) {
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
    let [place, id, repository, path] = match name.elsewhere() {
        Some([id, repository, path]) => ["repository", id, repository, path].map(Value::from),
        None => match name.in_home() {
            Some(path) => [json!("home"), Value::Null, Value::Null, json!(path)],
            None => [json!(name.0), Value::Null, Value::Null, json!(name.1)],
        },
    };
    [
        json!("file"),
        place,
        id,
        repository,
        path,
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

fn add(rows: &mut BTreeMap<Key, Counts>, key: Key, counts: &Counts) {
    for (sum, n) in rows.entry(key).or_default().iter_mut().zip(counts) {
        *sum = sum.saturating_add(*n);
    }
}

/// Paths go out in a session with a repository, and those of the home folder
/// when the server takes them.
pub(super) fn cut(
    costs: &Costs,
    (repository, home_files): (bool, bool),
    share: u128,
    fits: impl Fn(&Value) -> bool,
) -> Option<Value> {
    let mut smaller = 0;
    let mut names = Vec::new();
    let mut fixed = BTreeMap::<Key, Counts>::new();
    for (name, parents) in &costs.entries {
        if let Some(path) = name.in_home() {
            if home_files && checked_home_path(path).is_some() {
                names.push((Reverse(weight(parents)), name));
            } else {
                let outside = Name(Some(Place::Outside), None, name.2.clone());
                for (parent, counts) in parents {
                    add(&mut fixed, (outside.clone(), parent.clone()), counts);
                }
            }
            continue;
        }
        let named = |path: &str| match name.elsewhere() {
            Some([_, folder, path]) => sendable(folder) && sendable(path),
            None => repository && sendable(path),
        };
        if !name.listed() || !name.1.as_deref().is_none_or(named) {
            // Reads and size stay, by type. What they cost has no file.
            let unknown = Name(Some(Place::Unknown), None, name.2.clone());
            for (_, [reads, size, ..]) in parents {
                if *reads > 0 || *size > 0 {
                    let counts = [*reads, *size, 0, 0, 0, 0];
                    add(&mut fixed, (unknown.clone(), None), &counts);
                }
            }
            continue;
        }
        let amount = weight(parents);
        if name.1.is_some() {
            names.push((Reverse(amount), name));
            continue;
        }
        if name.0 == Some(Place::Smaller) {
            smaller += amount;
        }
        for (parent, counts) in parents {
            add(&mut fixed, (name.clone(), parent.clone()), counts);
        }
    }
    names.sort_unstable();
    // The groups have their own rows and take no part in the share.
    let total = smaller + names.iter().map(|(Reverse(w), _)| *w).sum::<u128>();
    let mut covered = 0;
    let mut keep = 0;
    let mut limited = false;
    for (Reverse(w), _) in &names {
        if covered * 100 >= total * share {
            break;
        }
        if keep == NAMED_FILES {
            limited = true;
            break;
        }
        covered += *w;
        keep += 1;
    }

    // The table with the first names. The others join the smaller files of
    // their type and parent.
    let build = |keep: usize| {
        let mut rows = fixed.clone();
        for (i, (_, name)) in names.iter().enumerate() {
            let sent = if i < keep {
                (*name).clone()
            } else {
                Name(Some(Place::Smaller), None, name.2.clone())
            };
            for (parent, counts) in &costs.entries[*name] {
                add(&mut rows, (sent.clone(), parent.clone()), counts);
            }
        }
        if rows.len() > SENT_ROWS {
            return None;
        }
        let rows: Vec<_> = rows.iter().map(|(k, c)| cells(k, c)).collect();
        columns::table(&rows).ok().filter(&fits)
    };
    let mut table = build(keep);
    if table.is_none() {
        // Search for the most names that fit.
        limited = true;
        let mut low = 0;
        while low < keep {
            let middle = (low + keep) / 2;
            if let Some(found) = build(middle) {
                table = Some(found);
                low = middle + 1;
            } else {
                keep = middle;
            }
        }
    }
    if limited {
        count(Limit::Names);
    }
    table
}
