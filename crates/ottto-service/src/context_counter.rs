//! Counts what entered an agent's context window, per window and key, and
//! credits every number to the UTC day and model of the request that carried
//! it. Each request's tokens also land on the keys by how they were charged
//! (`order` holds the prompt's order). Knows no reader, no name list and no
//! upload: it imports `std` and `serde` only, and a test keeps it so.

use serde::ser::{SerializeTuple, Serializer};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::mem::{size_of, take};

pub(crate) mod files;
mod order;
pub(crate) use order::InputTypes;
use order::Order;

/// UTC days since 1970-01-01.
pub(crate) type Day = i32;
pub(crate) type Model = Option<Box<str>>;
const DAY_MS: i64 = 86_400_000;

/// Part, tool, command and file type. Saved as an array: it repeats on every saved row.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Key(
    pub(crate) Box<str>,
    pub(crate) Option<Box<str>>,
    pub(crate) Option<Box<str>>,
    pub(crate) Option<Box<str>>,
);

impl Key {
    pub(crate) fn part(part: &str) -> Self {
        Self(part.into(), None, None, None)
    }

    fn heap_bytes(&self) -> usize {
        self.0.len()
            + self.1.as_deref().map_or(0, str::len)
            + self.2.as_deref().map_or(0, str::len)
            + self.3.as_deref().map_or(0, str::len)
    }
}

/// A row's numbers in wire order: calls, tokens, length, token reads, failed
/// calls, cut calls, hidden tokens, status-unknown calls, first call request,
/// tokens measured alone and images.
pub(crate) type Cells = [u64; 11];
const CALLS: usize = 0;
pub(crate) const TOKENS: usize = 1;
const LENGTH: usize = 2;
pub(crate) const READS: usize = 3;
const FAILED: usize = 4;
const CUT: usize = 5;
const HIDDEN: usize = 6;
const UNKNOWN: usize = 7;
const FIRST: usize = 8;
pub(crate) const EXACT: usize = 9;
const IMAGES: usize = 10;

// A day's own numbers, in wire order.
const REQUESTS: usize = 0;
const UNMEASURED: usize = 1;
const STARTED: usize = 2;
const START_INPUT: usize = 3;
const COMPACTIONS: usize = 4;
const COMPACTION_INPUT: usize = 5;
const UNPLACED: usize = 6;
const REMOVED: usize = 7;
/// Requests that may repeat earlier ones (counted, never removed).
const SUSPECT: usize = 8;

/// One row in wire order: part, tool, command, file type, model, the first nine cells,
/// the window's start, then tokens measured alone and optional images.
/// Column tables always include images, even without token types.
pub(crate) struct WireRow<'a>(i64, &'a Key, &'a Model, &'a Cells, RowEnd<'a>);

#[derive(Clone, Copy)]
enum RowEnd<'a> {
    OptionalImages,
    Images,
    Typed(&'a TypeCells, Option<&'a LargeCells>, Option<u64>),
}

impl Serialize for WireRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let WireRow(window, Key(part, tool, command, file_type), model, cells, end) = *self;
        let width = match end {
            RowEnd::OptionalImages => 16 + usize::from(cells[IMAGES] != 0),
            RowEnd::Images => 17,
            RowEnd::Typed(_, large, extra) => {
                22 + large.map_or(0, |cells| cells.len()) + usize::from(extra.is_some())
            }
        };
        let mut row = serializer.serialize_tuple(width)?;
        row.serialize_element(part)?;
        row.serialize_element(tool)?;
        row.serialize_element(command)?;
        row.serialize_element(file_type)?;
        row.serialize_element(model)?;
        for cell in &cells[..EXACT] {
            row.serialize_element(cell)?;
        }
        row.serialize_element(&window)?;
        row.serialize_element(&cells[EXACT])?;
        if width >= 17 {
            row.serialize_element(&cells[IMAGES])?;
        }
        if let RowEnd::Typed(types, large, extra) = end {
            let ends = large.into_iter().flatten().chain(&extra);
            for &count in types.iter().chain(ends) {
                // The receiver stores signed counts. Never truncate a measured total.
                let count = i64::try_from(count).map_err(serde::ser::Error::custom)?;
                row.serialize_element(&count)?;
            }
        }
        row.end()
    }
}

/// A row's tokens by how they were charged: cache read, cache write
/// (1 hour), cache write (5 minutes), input and output. For one request the
/// rows of a type add up to the provider's number for it.
pub(crate) type TypeCells = [u64; 5];
const OUTPUT: usize = 4;

/// Of a row's results: how many are larger than [`LARGE_OUTPUT`], and their
/// tokens. Sizes are estimates made when a result arrives.
pub(crate) type LargeCells = [u64; 2];
/// Tokens above which one result, or one command's output in it, is large.
const LARGE_OUTPUT: u64 = 5000;

/// The rules tokens are counted by type under. Raise it when numbers counted
/// under both rules would be wrong together, not for a change of names only:
/// a day or a window counted under other rules, or by a build that had none
/// (zero), is never sent by type.
pub(crate) const TYPE_RULES: u8 = 2;

/// Numbers per window (its start), key and model.
pub(crate) type Windows<T> = Vec<(i64, Vec<(Key, Model, T)>)>;

/// How requests cut a window's start (the `opening` at the front of its
/// prompt): the window, the model, then the start's length and where cache
/// read, cache write (1 hour) and cache write (5 minutes) ended inside it,
/// and the requests that cut it so. What dividing a start into parts needs.
pub(crate) type StartCuts = (i64, Model, [u64; 4], u64);

/// One window's rows: key, model and cells.
pub(crate) type WindowRows = Vec<(Key, Model, Cells)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum CacheChange {
    #[serde(rename = "messages_changed")]
    Messages,
    #[serde(rename = "model_changed")]
    Model,
    #[serde(rename = "system_changed")]
    System,
    #[serde(rename = "tools_changed")]
    Tools,
    /// Our own type, never a reported or a saved one: any of the reasons above
    /// on the first reply after a compaction. Only `cache_rows` makes it.
    #[serde(rename = "after_compaction", skip_deserializing)]
    AfterCompaction,
}

// Type, replies, missed input tokens, replies with no reported size.
type CacheRow = (CacheChange, u64, u64, u64);

/// What arrived before a request, ordered as on the wire. A timer has no
/// proven arrival in either transcript, so its reserved word is never sent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WakeReason {
    OtherSession,
    User,
    BackgroundCommand,
    Several,
    #[default]
    Unknown,
}

impl WakeReason {
    fn include(&mut self, more: Self) {
        if *self == Self::Unknown {
            *self = more;
        } else if more != Self::Unknown && more != *self {
            *self = Self::Several;
        }
    }
}

type WakeRow = (WakeReason, Model, [u64; 5]);

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
enum Previous {
    #[default]
    Unseen,
    Start,
    At(i64),
}

/// One file's clock, carried through compaction. Keep the usage time before
/// the day limit is applied, and arrivals on either side of the reply.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct WakeClock {
    previous: Previous,
    at: Option<i64>,
    current: Option<WakeReason>,
    queued: WakeReason,
}

impl WakeClock {
    fn start(&mut self) {
        // Another reply began without a charge for the previous one.
        if self.current.is_some() {
            self.previous = Previous::Unseen;
        }
        self.current = Some(take(&mut self.queued));
    }

    fn land(&mut self, sums: &mut DaySums, model: &Model, types: InputTypes) {
        let reason = self.current.take().unwrap_or_default();
        let at = self.at.take();
        let previous = std::mem::replace(
            &mut self.previous,
            at.map_or(Previous::Unseen, Previous::At),
        );
        match (previous, at) {
            (Previous::Start, Some(_)) => {}
            (Previous::At(last), Some(now)) => {
                if now < last {
                    self.previous = previous;
                    sums.wake_ups = None;
                } else if now.saturating_sub(last) > 3_600_000 {
                    let [read, hour, short, input] = types;
                    sums.add_wake(reason, model, [1, read, hour, short, input]);
                }
            }
            _ => sums.wake_ups = None,
        }
    }
}

/// What one UTC day was credited with: its own numbers, the rows of each
/// window (by the window's start, unix milliseconds) and the listed tools
/// (name, latest definition size, windows that first listed it this day).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DaySums {
    pub(crate) day: Day,
    pub(crate) head: [u64; 9],
    pub(crate) windows: Vec<(i64, WindowRows)>,
    pub(crate) tools: Vec<(Box<str>, u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cache: Vec<CacheRow>,
    /// The part of `cache` that first replies after a compaction hold, by
    /// reported type. An earlier build ignores it and sends `cache` whole.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) after_compaction: Vec<CacheRow>,
    // Absent in older checkpoints, where coverage is unknown.
    #[serde(default)]
    pub(crate) cache_counted: bool,
    /// Each row's tokens by type, beside its cells in `windows`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) types: Windows<TypeCells>,
    /// The `TYPE_RULES` every request credited here was counted by type
    /// under, or zero when they differ or one was not counted by type.
    /// Absent in older checkpoints, where none was.
    #[serde(default)]
    pub(crate) type_rules: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) starts: Vec<StartCuts>,
    /// None when even one interval could not be measured, including old saves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wake_ups: Option<Vec<WakeRow>>,
    /// Read-only compatibility with the earlier list. New days save only file_costs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) files: Option<Vec<FileRow>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) file_costs: Option<files::Costs>,
    /// Large results, beside the cells in `windows`. None when an earlier
    /// build counted part of the day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) large: Option<Windows<LargeCells>>,
    /// Commands a row's program ran in beside the one the call counts under.
    /// None when an earlier build counted part of the day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) extra_calls: Option<Windows<u64>>,
}

/// Path in the repository, file type, reads and estimated tokens. Without a
/// path, all files of the type; without a type too, reads that name no file.
pub(crate) type FileRow = (Option<Box<str>>, Option<Box<str>>, u64, u64);

/// Files of one session day sent by their path. The rest go by type.
pub(crate) const NAMED_FILES: usize = 200;

impl Default for DaySums {
    fn default() -> Self {
        Self {
            day: 0,
            head: [0; 9],
            windows: Vec::new(),
            tools: Vec::new(),
            cache: Vec::new(),
            after_compaction: Vec::new(),
            cache_counted: true,
            types: Vec::new(),
            type_rules: TYPE_RULES,
            starts: Vec::new(),
            wake_ups: Some(Vec::new()),
            files: None,
            file_costs: Some(files::Costs::default()),
            large: Some(Vec::new()),
            extra_calls: Some(Vec::new()),
        }
    }
}

/// The entry `found` picks, added with `new` when missing.
fn slot<T>(list: &mut Vec<T>, found: impl Fn(&T) -> bool, new: impl FnOnce() -> T) -> &mut T {
    let index = match list.iter().position(found) {
        Some(index) => index,
        None => {
            list.push(new());
            list.len() - 1
        }
    };
    &mut list[index]
}

/// The numbers of one window, key and model, added when missing.
fn keyed<'a, T: Default>(
    list: &'a mut Windows<T>,
    window: i64,
    key: &Key,
    model: &Model,
) -> &'a mut T {
    let rows = &mut slot(list, |w| w.0 == window, || (window, Vec::new())).1;
    let found = |r: &(Key, Model, T)| r.0 == *key && r.1 == *model;
    &mut slot(rows, found, || (key.clone(), model.clone(), T::default())).2
}

fn rows_heap<T>(list: &Windows<T>) -> usize {
    let mut bytes = list.capacity() * size_of::<(i64, Vec<(Key, Model, T)>)>();
    for (_, rows) in list {
        bytes += rows.capacity() * size_of::<(Key, Model, T)>();
        for (key, model, _) in rows {
            bytes += key.heap_bytes() + model.as_deref().map_or(0, str::len);
        }
    }
    bytes
}

fn add_cells(mine: &mut Cells, more: &Cells) {
    for (i, (a, b)) in mine.iter_mut().zip(more).enumerate() {
        if i != FIRST {
            *a = a.saturating_add(*b);
        }
    }
    // One window names its first call once; merged rows keep the earliest.
    if more[FIRST] > 0 && (mine[FIRST] == 0 || more[FIRST] < mine[FIRST]) {
        mine[FIRST] = more[FIRST];
    }
}

impl DaySums {
    pub(crate) fn has_ordinary_counts(&self) -> bool {
        self.head != [0; 9] || !self.windows.is_empty() || !self.tools.is_empty()
    }

    pub(crate) fn extras_only(&self) -> bool {
        !self.has_ordinary_counts() && self.types.is_empty() && self.starts.is_empty()
    }

    /// Every request credited here was counted by type under today's rules.
    pub(crate) fn counted_by_type(&self) -> bool {
        self.type_rules == TYPE_RULES
    }

    /// Whether the day goes out with its tokens by type. When every request
    /// was measured and still no token of any type was credited, nothing was
    /// measured: a zero would read as a count, so the day goes out without types.
    /// The same holds for a day that has only a compaction.
    pub(crate) fn sends_types(&self) -> bool {
        let nothing_credited = (self.head[REQUESTS] > 0 || self.head[COMPACTIONS] > 0)
            && self.head[UNMEASURED] == 0
            && (self.types.iter()).all(|(_, rows)| rows.iter().all(|row| row.2 == [0; 5]));
        self.counted_by_type() && !nothing_credited
    }

    fn start_cut(&mut self, window: i64, model: &Model, cuts: [u64; 4], requests: u64) {
        let found = |s: &StartCuts| s.0 == window && s.1 == *model && s.2 == cuts;
        let new = || (window, model.clone(), cuts, 0);
        bump(&mut slot(&mut self.starts, found, new).3, requests);
    }

    fn add_wake(&mut self, reason: WakeReason, model: &Model, counts: [u64; 5]) {
        let Some(rows) = &mut self.wake_ups else {
            return;
        };
        let i = rows
            .binary_search_by(|row| (row.0, &row.1).cmp(&(reason, model)))
            .unwrap_or_else(|i| {
                rows.insert(i, (reason, model.clone(), [0; 5]));
                i
            });
        for (sum, count) in rows[i].2.iter_mut().zip(counts) {
            bump(sum, count);
        }
    }

    /// The cache changes as sent: the part in `after_compaction` moves from
    /// its reported types to one row of its own, the last. The totals stay.
    pub(crate) fn cache_rows(&self) -> Vec<CacheRow> {
        let mut rows = self.cache.clone();
        let mut after = Vec::new();
        for &(kind, replies, tokens, missing) in &self.after_compaction {
            if let Some(row) = rows.iter_mut().find(|row| row.0 == kind) {
                let part = (
                    CacheChange::AfterCompaction,
                    replies.min(row.1),
                    tokens.min(row.2),
                    missing.min(row.3),
                );
                row.1 -= part.1;
                row.2 -= part.2;
                row.3 -= part.3;
                add_cache(&mut after, part);
            }
        }
        rows.retain(|row| row.1 > 0);
        rows.append(&mut after);
        rows
    }

    pub(crate) fn cells(&mut self, window: i64, key: &Key, model: &Model) -> &mut Cells {
        keyed(&mut self.windows, window, key, model)
    }

    pub(crate) fn type_cells(&mut self, window: i64, key: &Key, model: &Model) -> &mut TypeCells {
        keyed(&mut self.types, window, key, model)
    }

    /// Clears every model `hide` names, in every list, and says how many
    /// ordinary rows it changed. Rows that become one key are added by `renamed`.
    pub(crate) fn hide_models(&mut self, hide: impl Fn(&str) -> bool) -> usize {
        self.hide_file_models(&hide);
        let hidden = |model: &mut Model| {
            let hit = model.as_deref().is_some_and(&hide);
            if hit {
                *model = None;
            }
            hit
        };
        for (_, rows) in &mut self.types {
            for (_, model, _) in rows {
                hidden(model);
            }
        }
        for (_, rows) in self.large.iter_mut().flatten() {
            for (_, model, _) in rows {
                hidden(model);
            }
        }
        for (_, rows) in self.extra_calls.iter_mut().flatten() {
            for (_, model, _) in rows {
                hidden(model);
            }
        }
        for (_, model, _) in self.wake_ups.iter_mut().flatten() {
            hidden(model);
        }
        for (_, model, ..) in &mut self.starts {
            hidden(model);
        }
        let mut changed = 0;
        for (_, rows) in &mut self.windows {
            for (_, model, _) in rows {
                changed += usize::from(hidden(model));
            }
        }
        changed
    }

    fn add_large(&mut self, window: i64, key: &Key, model: &Model, more: &LargeCells) {
        if let Some(list) = &mut self.large {
            let mine = keyed(list, window, key, model);
            for (sum, by) in mine.iter_mut().zip(more) {
                bump(sum, *by);
            }
        }
    }

    fn add_extra_calls(&mut self, window: i64, key: &Key, model: &Model, more: u64) {
        if let Some(list) = &mut self.extra_calls {
            bump(keyed(list, window, key, model), more);
        }
    }

    /// Keeps the paths of the `named` files with the most tokens, each with at
    /// least `tokens`. The others count under their type.
    pub(crate) fn fold_files(&mut self, named: usize, tokens: u64) {
        let Some(rows) = &mut self.files else {
            return;
        };
        rows.sort_unstable_by(|a, b| {
            (a.0.is_none(), b.3, &a.0, &a.1).cmp(&(b.0.is_none(), a.3, &b.0, &b.1))
        });
        let kept = |row: &&FileRow| row.0.is_some() && row.3 >= tokens;
        let kept = rows.iter().take(named).take_while(kept).count();
        for (_, kind, reads, tokens) in rows.split_off(kept) {
            let same = |row: &FileRow| row.0.is_none() && row.1 == kind;
            let row = slot(rows, same, || (None, kind.clone(), 0, 0));
            bump(&mut row.2, reads);
            bump(&mut row.3, tokens);
        }
    }

    fn tool(&mut self, name: &str) -> &mut (Box<str>, u64, u64) {
        slot(&mut self.tools, |t| &*t.0 == name, || (name.into(), 0, 0))
    }

    /// Adds later counts of the same day.
    pub(crate) fn merge(&mut self, more: &DaySums) {
        self.add(more, Key::clone, |tool| tool.into(), false);
    }

    /// The same sums under other names (labels off). Rows and tools that
    /// become one key are added.
    pub(crate) fn renamed(
        &self,
        key: impl Fn(&Key) -> Key,
        tool: impl Fn(&str) -> Box<str>,
    ) -> DaySums {
        let mut out = DaySums {
            day: self.day,
            type_rules: self.type_rules,
            ..DaySums::default()
        };
        out.add(self, key, tool, true);
        out
    }

    /// `sizes_add`: names that become one add their sizes; otherwise `more`
    /// is later and carries the latest size.
    fn add(
        &mut self,
        more: &DaySums,
        key: impl Fn(&Key) -> Key,
        tool: impl Fn(&str) -> Box<str>,
        sizes_add: bool,
    ) {
        self.cache_counted &= more.cache_counted;
        if let Some(rows) = &more.wake_ups {
            for (reason, model, counts) in rows {
                self.add_wake(*reason, model, *counts);
            }
        } else {
            self.wake_ups = None;
        }
        self.merge_files(more, &key);
        if let Some(list) = &more.large {
            for (window, rows) in list {
                for (k, model, cells) in rows {
                    self.add_large(*window, &key(k), model, cells);
                }
            }
        } else {
            self.large = None;
        }
        if let Some(list) = &more.extra_calls {
            for (window, rows) in list {
                for (k, model, commands) in rows {
                    self.add_extra_calls(*window, &key(k), model, *commands);
                }
            }
        } else {
            self.extra_calls = None;
        }
        // Days counted under two rule numbers are counted under neither.
        if self.type_rules != more.type_rules {
            self.type_rules = 0;
        }
        for (window, rows) in &more.types {
            for (k, model, cells) in rows {
                let mine = keyed(&mut self.types, *window, &key(k), model);
                for (a, b) in mine.iter_mut().zip(cells) {
                    *a = a.saturating_add(*b);
                }
            }
        }
        for (window, model, cuts, requests) in &more.starts {
            self.start_cut(*window, model, *cuts, *requests);
        }
        for row in &more.cache {
            add_cache(&mut self.cache, *row);
        }
        for row in &more.after_compaction {
            add_cache(&mut self.after_compaction, *row);
        }
        for (a, b) in self.head.iter_mut().zip(more.head) {
            *a = a.saturating_add(b);
        }
        for (window, rows) in &more.windows {
            for (k, model, cells) in rows {
                add_cells(self.cells(*window, &key(k), model), cells);
            }
        }
        for (name, size, loaded) in &more.tools {
            let entry = self.tool(&tool(name));
            entry.1 = if sizes_add {
                entry.1.saturating_add(*size)
            } else {
                *size
            };
            entry.2 = entry.2.saturating_add(*loaded);
        }
    }

    /// Rows in wire shape, sorted by (window, part, tool, command, file type, model).
    pub(crate) fn wire_rows(&self) -> Vec<WireRow<'_>> {
        self.ordinary_rows(RowEnd::OptionalImages)
    }

    fn ordinary_rows<'a>(&'a self, end: RowEnd<'a>) -> Vec<WireRow<'a>> {
        let mut rows: Vec<WireRow<'_>> = (self.windows.iter())
            .flat_map(|(w, keyed)| keyed.iter().map(move |(k, m, c)| WireRow(*w, k, m, c, end)))
            .filter(|row| *row.3 != [0; 11])
            .collect();
        rows.sort_unstable_by_key(|row| (row.0, row.1, row.2));
        rows
    }

    /// Join the projected lists in wire order. A reply can have only output,
    /// and a call can have no charged tokens. Both belong to their own window.
    /// `large`, `extra_calls`: with those numbers, when the whole day counted them.
    pub(crate) fn column_rows(&self, large: bool, extra_calls: bool) -> Vec<WireRow<'_>> {
        if !self.sends_types() {
            return self.ordinary_rows(RowEnd::Images);
        }
        const NONE: (&Cells, &TypeCells, &LargeCells, u64) = (&[0; 11], &[0; 5], &[0; 2], 0);
        let large = self.large.as_ref().filter(|_| large);
        let extra = self
            .extra_calls
            .as_ref()
            .filter(|_| extra_calls && large.is_some());
        let mut rows = BTreeMap::new();
        for (window, items) in &self.windows {
            for (key, model, cells) in items {
                if *cells != [0; 11] {
                    rows.entry((*window, key, model)).or_insert(NONE).0 = cells;
                }
            }
        }
        for (window, items) in &self.types {
            for (key, model, types) in items {
                if *types != [0; 5] {
                    rows.entry((*window, key, model)).or_insert(NONE).1 = types;
                }
            }
        }
        for (window, items) in large.into_iter().flatten() {
            for (key, model, cells) in items {
                rows.entry((*window, key, model)).or_insert(NONE).2 = cells;
            }
        }
        for (window, items) in extra.into_iter().flatten() {
            for (key, model, commands) in items {
                rows.entry((*window, key, model)).or_insert(NONE).3 = *commands;
            }
        }
        rows.into_iter()
            .map(|((window, key, model), (cells, types, pair, commands))| {
                let end = RowEnd::Typed(types, large.map(|_| pair), extra.map(|_| commands));
                WireRow(window, key, model, cells, end)
            })
            .collect()
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        (self.cache.capacity() + self.after_compaction.capacity()) * size_of::<CacheRow>()
            + self.wake_ups.as_ref().map_or(0, |rows| {
                rows.capacity() * size_of::<WakeRow>()
                    + rows
                        .iter()
                        .map(|r| r.1.as_deref().map_or(0, str::len))
                        .sum::<usize>()
            })
            + self.file_costs.as_ref().map_or(0, files::Costs::heap_bytes)
            + self.files.as_ref().map_or(0, |rows| {
                let text = |s: &Option<Box<str>>| s.as_deref().map_or(0, str::len);
                rows.capacity() * size_of::<FileRow>()
                    + rows.iter().map(|r| text(&r.0) + text(&r.1)).sum::<usize>()
            })
            + rows_heap(&self.windows)
            + rows_heap(&self.types)
            + self.large.as_ref().map_or(0, rows_heap)
            + self.extra_calls.as_ref().map_or(0, rows_heap)
            + self.starts.capacity() * size_of::<StartCuts>()
            + (self.starts.iter())
                .map(|start| start.1.as_deref().map_or(0, str::len))
                .sum::<usize>()
            + self.tools.capacity() * size_of::<(Box<str>, u64, u64)>()
            + self
                .tools
                .iter()
                .map(|(name, ..)| name.len())
                .sum::<usize>()
    }
}

#[derive(Default)]
pub(crate) struct Usage {
    /// The whole prompt: every input token type added.
    pub(crate) input: Option<u64>,
    pub(crate) output: Option<u64>,
    pub(crate) thinking: Option<u64>,
}

/// A single charged request. Usage can grow until the reply finishes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Charge {
    pub(crate) types: InputTypes,
    pub(crate) output: u64,
    pub(crate) thinking: u64,
    pub(crate) at: Option<i64>,
    pub(crate) done: bool,
}

impl Charge {
    fn input(&self) -> u64 {
        self.types.into_iter().fold(0, u64::saturating_add)
    }

    /// No counter is lower than in `other`.
    fn covers(&self, other: &Self) -> bool {
        self.output >= other.output
            && self.thinking >= other.thinking
            && self.types.into_iter().zip(other.types).all(|(a, b)| a >= b)
    }
}

/// What the transcript itself says about how a call ended. Nothing is
/// inferred from output text or an exit code.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum CallStatus {
    /// No statement either way.
    #[default]
    Unknown,
    Ok,
    Failed,
}

// `Row::n`: tokens placed, tokens times the request that placed them, reads
// already credited, and whether a call was already credited.
const PLACED: usize = 0;
const WEIGHTED: usize = 1;
const READ: usize = 2;
const CALLED: usize = 3;
// `Row::held`, credited to the next request, and where each lands.
const HELD: [usize; 6] = [CALLS, FAILED, CUT, HIDDEN, UNKNOWN, IMAGES];
// `Row::split`: original lengths, in checkpoint order.
// Frozen at request start until its input is known.
const INCOMING: usize = 0;
const PREVIOUS_REPLY: usize = 1;
// Items arriving after that boundary belong to the next split.
const WAITING: usize = 2;
const REPLY: usize = 3;

/// One key of the open window. Saved as arrays under short names: it is
/// written for every open file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Row {
    k: Key,
    n: [u64; 4],
    #[serde(default, skip_serializing_if = "is_zero")]
    held: [u64; 6],
    #[serde(default, skip_serializing_if = "is_unset")]
    split: [Option<u64>; 4],
    /// Split weight minus length for incoming and waiting items, respectively.
    #[serde(default, skip_serializing_if = "no_delta")]
    w: [i32; 2],
    /// Input tokens by type walked onto this key and not yet credited to a day.
    #[serde(default, skip_serializing_if = "no_types")]
    t: InputTypes,
    /// Large results, credited to the request that carries them.
    #[serde(default, skip_serializing_if = "no_large")]
    l: LargeCells,
    /// Commands it ran in beside the main program, credited with the calls.
    #[serde(default, skip_serializing_if = "is_zero")]
    x: u64,
}

/// What a row of a command's result says about its program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ran {
    /// The main program: the call counts here.
    Call,
    /// It ran beside the main one.
    Beside,
    /// Another row of the command has the same program.
    Counted,
}

/// One row's share of a result: its length, split weight and estimated tokens,
/// and those of the whole output the share is a part of.
pub(crate) struct ResultShare {
    pub(crate) key: Key,
    pub(crate) length: u64,
    pub(crate) weight: u64,
    pub(crate) tokens: u64,
    pub(crate) whole: u64,
    pub(crate) ran: Ran,
    pub(crate) files: Option<files::ResultFiles>,
}

impl From<(Key, u64)> for ResultShare {
    fn from((key, length): (Key, u64)) -> Self {
        Self {
            key,
            length,
            weight: length,
            tokens: length,
            whole: length,
            ran: Ran::Call,
            files: None,
        }
    }
}

#[cfg(test)]
impl From<(Key, u64, u64, u64, Option<files::ResultFiles>)> for ResultShare {
    fn from(
        (key, length, weight, tokens, files): (Key, u64, u64, u64, Option<files::ResultFiles>),
    ) -> Self {
        Self {
            weight,
            tokens,
            whole: tokens,
            files,
            ..(key, length).into()
        }
    }
}

/// A key's calls that brought no text: calls, failed and unknown not yet
/// credited, and whether one was credited.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Apart {
    k: Key,
    held: [u64; 3],
    called: bool,
}

fn no_large(l: &LargeCells) -> bool {
    *l == [0; 2]
}

fn no_types(t: &InputTypes) -> bool {
    *t == [0; 4]
}

fn no_delta(w: &[i32; 2]) -> bool {
    *w == [0; 2]
}

fn delta_index(slot: usize) -> Option<usize> {
    match slot {
        INCOMING => Some(0),
        WAITING => Some(1),
        _ => None,
    }
}

impl Row {
    fn weight(&self, slot: usize) -> Option<u64> {
        let length = self.split[slot]?;
        let delta = delta_index(slot).map_or(0, |i| i64::from(self.w[i]));
        Some(length.checked_add_signed(delta).unwrap_or(length))
    }

    fn merge(&mut self, slot: usize, length: u64, weight: u64) {
        let length = self.split[slot].unwrap_or_default().saturating_add(length);
        let weight = self.weight(slot).unwrap_or(0).saturating_add(weight);
        self.split[slot] = Some(length);
        self.set_weight(slot, weight);
    }

    fn set_weight(&mut self, slot: usize, weight: u64) {
        if let (Some(i), Some(length)) = (delta_index(slot), self.split[slot]) {
            // A difference too large to save leaves this aggregate weighted by length.
            let delta = weight as i128 - length as i128;
            self.w[i] = i32::try_from(delta).unwrap_or_default();
        }
    }

    fn take_length(&mut self, slot: usize) -> Option<u64> {
        if let Some(i) = delta_index(slot) {
            self.w[i] = 0;
        }
        self.split[slot].take()
    }
}

/// The most text one window holds uncounted.
pub(crate) const HELD_BYTES: usize = 256 * 1024;
/// What one held item and one part of it take besides text, rounded up for
/// spare capacity and the allocator.
const HELD_ITEM: usize = 256;
pub(crate) const HELD_PART: usize = 64;

/// An item's text, held until its step is known to be divided: a step that
/// lands on one row gives that row everything, whatever it weighs.
#[derive(Clone, Default)]
pub(crate) struct HeldText {
    pub(crate) parts: Vec<Box<str>>,
    /// Tokens around the text, and of the item's images.
    pub(crate) frame: u64,
    pub(crate) images: u64,
}

impl HeldText {
    /// What it adds to [`HELD_BYTES`]. Entries count too: tiny or empty texts
    /// are bounded like long ones.
    fn bytes(&self) -> usize {
        let parts = self.parts.iter().map(|part| HELD_PART + part.len());
        HELD_ITEM + parts.sum::<usize>()
    }
}

/// The weight of a held item. `None` keeps the weight it entered with.
pub(crate) type Weigh = fn(&HeldText) -> Option<u64>;

#[derive(Clone)]
struct Held {
    row: usize,
    item: u64,
    /// Requests started when it entered: an earlier one than now is `INCOMING`.
    requests: u64,
    weight: u64,
    text: HeldText,
    weigh: Weigh,
}

/// Keep transcript text out of diagnostic output.
impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

fn is_zero<T: Default + PartialEq>(held: &T) -> bool {
    *held == T::default()
}

fn is_unset(split: &[Option<u64>; 4]) -> bool {
    split.iter().all(Option::is_none)
}

/// Rows stay sorted by type, one row each.
fn add_cache(rows: &mut Vec<CacheRow>, (kind, replies, tokens, missing): CacheRow) {
    let i = rows
        .binary_search_by_key(&kind, |row| row.0)
        .unwrap_or_else(|i| {
            rows.insert(i, (kind, 0, 0, 0));
            i
        });
    let row = &mut rows[i];
    let sum = |a: u64, b| a.saturating_add(b).min(i64::MAX as u64);
    row.1 = sum(row.1, replies);
    row.2 = sum(row.2, tokens);
    row.3 = sum(row.3, missing);
}

fn day_sums(out: &mut Vec<DaySums>, day: Day) -> &mut DaySums {
    let new = || DaySums {
        day,
        ..DaySums::default()
    };
    slot(out, |sums| sums.day == day, new)
}

fn bump(slot: &mut u64, by: u64) {
    *slot = slot.saturating_add(by);
}

/// Keep local definition identities out of diagnostic output.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct ToolHash(u64);

impl std::fmt::Debug for ToolHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// One context window: from the session's start or a compaction to the next
/// compaction or the last line.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Window {
    /// Unix milliseconds of the first request: the window's name.
    start: i64,
    latest: Option<i64>,
    /// Day and model of the current request.
    day: Day,
    model: Model,
    requests: u64,
    measured: bool,
    last_input: Option<u64>,
    output: Option<u64>,
    thinking: Option<u64>,
    previous_output: Option<u64>,
    previous_thinking: Option<u64>,
    rows: Vec<Row>,
    /// Calls counted apart from a result. Not rows: a row's place decides
    /// where a rounded token lands.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    calls: Vec<Apart>,
    /// Listed tools: name, definition size, already counted as loaded.
    tools: Vec<(Box<str>, u64, bool)>,
    /// One local raw-name hash per definition, in tools order. Zero marks a legacy slot.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_hashes: Vec<ToolHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) legacy_loads: Option<(Box<str>, u64)>,
    tools_changed: bool,
    /// Items in each `Row::split` slot this step, and whether the one item
    /// there is a cell whose inner outputs were all found whole.
    items: [u64; 4],
    whole: [bool; 4],
    /// The first key held in each `Row::split` slot this step.
    first: [Option<usize>; 4],
    /// The latest day a request may be credited to (the server's day plus
    /// one). Set by the reader on every read; never saved.
    #[serde(skip)]
    day_limit: Option<Day>,
    /// Text not counted yet. Never saved: a read ends with [`Self::settle`].
    #[serde(skip)]
    held: Vec<Held>,
    /// The sum of [`HeldText::bytes`] over `held`.
    #[serde(skip)]
    held_bytes: usize,
    /// Credited and not yet taken by `drain`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    out: Vec<DaySums>,
    /// What the prompt holds, in prompt order.
    #[serde(skip_serializing_if = "Order::is_empty")]
    order: Order,
    #[serde(skip_serializing_if = "files::Marks::empty")]
    marks: files::Marks,
    /// Set at the first request. A charge can build an order before the
    /// first ordinary prompt size is known. Absent in older checkpoints.
    #[serde(skip_serializing_if = "no_rules")]
    type_rules: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    charge: Option<Charge>,
    wake: WakeClock,
    /// Only a charged measurement with a matching baseline extends the order.
    #[serde(skip)]
    in_step: bool,
    /// The open request may repeat an earlier one: its size opens no start.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    may_repeat: bool,
    /// A compaction opened this window, and no reply is counted as the first
    /// after it yet. Absent in older checkpoints.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    after_compaction: bool,
}

fn no_rules(rules: &u8) -> bool {
    *rules == 0
}

fn add(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.into_iter().chain(b).reduce(u64::saturating_add)
}

impl Window {
    /// Only a new file has a known beginning. A restored window missing
    /// its clock or one reopened after skipped bytes starts unobserved.
    pub(crate) fn file_start() -> Self {
        Self {
            wake: WakeClock {
                previous: Previous::Start,
                ..WakeClock::default()
            },
            ..Self::default()
        }
    }

    /// A window a compaction opened.
    pub(crate) fn compaction_start() -> Self {
        Self {
            after_compaction: true,
            ..Self::default()
        }
    }

    pub(crate) fn arrived(&mut self, reason: WakeReason) {
        self.wake.queued.include(reason);
    }

    /// A repeated request did not consume any of the arrivals.
    pub(crate) fn repeated(&mut self) {
        if self.charge.is_none()
            && let Some(reason) = self.wake.current.take()
        {
            self.arrived(reason);
        }
    }

    pub(crate) fn lost_interval(&mut self) {
        self.wake = WakeClock::default();
    }

    pub(crate) fn cache_change(&mut self, kind: CacheChange, tokens: Option<u64>) {
        // A compaction replaces the prompt: its first reply is counted apart,
        // whatever the reported reason, and only one reply can be the first.
        // Zero requests: see below.
        let first = self.requests <= 1 && std::mem::take(&mut self.after_compaction);
        // A copied or synthetic predecessor can suppress the first owned
        // request start. Its diagnostic still belongs to this line's day.
        let day = if self.requests == 0 {
            self.request_day(self.latest.unwrap_or_default())
        } else {
            self.day
        };
        let row = (
            kind,
            1,
            tokens.unwrap_or_default(),
            u64::from(tokens.is_none()),
        );
        let sums = day_sums(&mut self.out, day);
        add_cache(&mut sums.cache, row);
        if first {
            add_cache(&mut sums.after_compaction, row);
        }
    }

    pub(crate) fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    fn index(&mut self, key: Key) -> usize {
        if let Some(index) = self.rows.iter().position(|row| row.k == key) {
            return index;
        }
        self.rows.push(Row {
            k: key,
            n: [0; 4],
            held: [0; 6],
            split: [None; 4],
            w: [0; 2],
            t: [0; 4],
            l: [0; 2],
            x: 0,
        });
        self.rows.len() - 1
    }

    fn head(&mut self, slot: usize, by: u64) {
        bump(&mut day_sums(&mut self.out, self.day).head[slot], by);
    }

    fn request_day(&self, at: i64) -> Day {
        // Time never runs backwards inside a file's count, and never runs
        // past the day limit.
        let day = at.div_euclid(DAY_MS).clamp(0, i64::from(Day::MAX));
        let day = Day::try_from(day).unwrap_or(Day::MAX);
        self.day_limit
            .map_or(day, |last| day.min(last))
            .max(self.day)
    }

    /// A request to the model starts. `model` of `None` keeps the previous
    /// request's model; a line with no time uses the latest time seen.
    pub(crate) fn reply_starts(&mut self, ts_ms: Option<i64>, model: Option<&str>) {
        self.advance(ts_ms, model);
        self.head(REQUESTS, 1);
    }

    /// The window's own step, which reads and held text are told apart by.
    fn advance(&mut self, ts_ms: Option<i64>, model: Option<&str>) {
        self.land();
        self.wake.start();
        self.may_repeat = false;
        let output = self.output.take();
        let thinking = self.thinking.take();
        self.note_time(ts_ms);
        let at = ts_ms.or(self.latest).unwrap_or(0);
        if self.requests == 0 {
            self.start = at.max(1);
            self.type_rules = TYPE_RULES;
        } else if self.measured {
            self.previous_output = output;
            self.previous_thinking = thinking;
        } else {
            // The next growth also holds the reply before this one.
            self.head(UNMEASURED, 1);
            self.previous_output = self
                .previous_output
                .zip(output)
                .map(|(a, b)| a.saturating_add(b));
            self.previous_thinking =
                Some(add(self.previous_thinking, thinking).unwrap_or_default());
        }
        let day = self.request_day(at);
        let model = model.filter(|model| self.model.as_deref() != Some(*model));
        if self.requests > 0 && (day != self.day || model.is_some()) {
            self.credit_reads();
        }
        self.day = day;
        if let Some(model) = model {
            self.model = Some(model.into());
        }
        self.requests += 1;
        self.measured = false;
        if self.requests == 1 {
            self.head(STARTED, 1);
        }
        self.credit_items(true);
        self.marks.advance(&self.rows, self.items[INCOMING]);
        for held in &mut self.held {
            if held.requests + 1 == self.requests {
                bump(&mut held.item, self.items[INCOMING]);
            }
        }
        for (to, from) in [(INCOMING, WAITING), (PREVIOUS_REPLY, REPLY)] {
            // An empty slot moves nothing: a whole cell already waiting stays whole.
            let moved = take(&mut self.items[from]);
            if moved > 0 {
                self.whole[to] = take(&mut self.whole[from]);
            }
            self.items[to] += moved;
            self.first[to] = self.first[to].or(take(&mut self.first[from]));
        }
        for row in &mut self.rows {
            let weight = row.weight(WAITING);
            if let Some(length) = row.take_length(WAITING) {
                row.merge(INCOMING, length, weight.unwrap_or(length));
            }
            row.split[PREVIOUS_REPLY] = add(row.split[PREVIOUS_REPLY], row.split[REPLY].take());
        }
    }

    pub(crate) fn note_time(&mut self, ts_ms: Option<i64>) {
        self.latest = self.latest.max(ts_ms);
    }

    /// The limit only rises: a lower one later never undoes a day credited.
    pub(crate) fn limit_day(&mut self, last: Day) {
        self.day_limit = Some(self.day_limit.map_or(last, |known| known.max(last)));
    }

    /// The age diagnostic is independent of request admission.
    pub(crate) fn suspect_request(&mut self) {
        self.head(SUSPECT, 1);
        self.may_repeat = true;
    }

    /// Before the first reply the next item also needs a request boundary.
    pub(crate) fn current_reply_measured(&self) -> bool {
        self.requests == 0 || self.measured
    }

    pub(crate) fn current_reply_settled(&self) -> bool {
        self.current_reply_measured() && self.charge.is_none()
    }

    pub(crate) fn unsettled_reply_day(&self) -> Option<Day> {
        self.charge
            .as_ref()
            .map(|c| c.at.map_or(self.day, |at| self.request_day(at)))
    }

    /// Only a new window or one started under these rules can count by type.
    fn typed(&self) -> bool {
        self.requests == 0 || self.type_rules == TYPE_RULES
    }

    pub(crate) fn start_ms(&self) -> i64 {
        self.start
    }

    pub(crate) fn past_first_request(&self) -> bool {
        self.requests > 1
    }

    pub(crate) fn opening_input(&self) -> Option<u64> {
        self.last_input
            .filter(|_| self.requests == 1 && self.measured && !self.may_repeat)
    }

    /// Such a window is not this build's to count by type: every day it
    /// credited says so, and it keeps no order or rule number that a
    /// later build could take for its own.
    fn disown_types(&mut self) {
        if !self.typed() {
            self.order = Order::default();
            self.marks = files::Marks::default();
            self.type_rules = 0;
            self.charge = None;
            self.lost_interval();
            for day in &mut self.out {
                day.type_rules = 0;
            }
        }
    }

    pub(crate) fn measured(&mut self, usage: Usage) {
        self.measured_with_charge(usage, None);
    }

    pub(crate) fn measured_with_charge(&mut self, usage: Usage, bill: Option<Charge>) {
        if self.requests == 0 {
            return;
        }
        if bill.is_some() {
            self.land();
            // Two distinct request keys can share one ordinary reply.
            if self.wake.current.is_none() {
                self.wake.start();
            }
        }
        self.output = self.output.max(usage.output);
        self.thinking = self.thinking.max(usage.thinking);
        if let Some(input) = usage.input.filter(|_| !self.measured) {
            self.measured = true;
            self.in_step = bill.is_some()
                && self.typed()
                && self.order.total() == self.last_input.unwrap_or_default();
            let cap = input.saturating_sub(self.last_input.unwrap_or_default());
            self.marks.begin(self.last_input.unwrap_or_default());
            match self.last_input.replace(input) {
                None => {
                    self.head(START_INPUT, input);
                    self.place_part("opening", input);
                }
                Some(last) if input < last => self.head(REMOVED, last - input),
                Some(last) => self.growth(input - last),
            }
            self.in_step = false;
            self.marks.measured();
            self.credit_lengths(cap, &[PREVIOUS_REPLY, INCOMING], false);
            let now = self.requests;
            let bytes = &mut self.held_bytes;
            self.held.retain(|held| {
                let waits = held.requests == now;
                if !waits {
                    *bytes -= held.text.bytes();
                }
                waits
            });
        }
        self.disown_types();
        if let Some(charge) = bill.filter(|_| self.typed()) {
            self.keep_charge(charge);
        }
    }

    /// A later usage line can refine a waiting charge. The cost reader
    /// puts a reply's lines in the order of their own times before it
    /// compares them, so a line written again at the charge's time or
    /// before it may be lower and changes nothing. A counter that falls at
    /// a later time, or two lines that disagree, cancel this charge.
    pub(crate) fn recharged(&mut self, charge: Charge) {
        self.disown_types();
        let Some(old) = self.charge.take() else {
            self.repeated();
            return;
        };
        let time = match (old.at, charge.at) {
            (Some(old), Some(new)) => new.cmp(&old),
            // Without both times only the written order is left.
            _ => Ordering::Greater,
        };
        if time != Ordering::Less && charge.covers(&old) {
            self.keep_charge(charge);
        } else if time != Ordering::Greater && old.covers(&charge) {
            self.charge = Some(old);
        } else {
            self.lost_interval();
        }
    }

    fn keep_charge(&mut self, mut charge: Charge) {
        self.wake.at = charge.at;
        // A cold checkpoint settles without another read to set day_limit.
        // Keep the original day cap across that restore.
        if let Some(limit) = self.day_limit {
            let end = (i64::from(limit) + 1) * DAY_MS - 1;
            charge.at = charge.at.map(|at| at.min(end));
        }
        self.prompt_is(charge.input(), charge.types[0]);
        self.charge = Some(charge);
    }

    fn prompt_is(&mut self, total: u64, read: u64) {
        let opening = self.order.is_empty();
        if self.order.total() > total {
            // The cached prefix proves which items survived a shrink. The
            // start counts as sent again even when none of it was cached. It
            // keeps its counted size until the next compaction, also when it
            // lost a tool or the thinking inside its kept conversation. Only a
            // request smaller than the start cuts it, for the ones after too.
            let kept = read.max(self.start_length().unwrap_or(0));
            self.marks
                .credit(&mut self.out, &self.rows, self.day, &self.model);
            self.marks.keep(kept);
            self.order.keep_front(kept);
        }
        let short = self.order.short_of(total);
        if short > 0 {
            let index = self.index(Key::part(if opening { "opening" } else { "not_placed" }));
            self.order.push(index, short);
        }
    }

    /// Tokens of the window's start, while it is at the front of the prompt.
    fn start_length(&self) -> Option<u64> {
        let (row, length) = self.order.front()?;
        (self.rows.get(row)?.k == Key::part("opening")).then_some(length)
    }

    /// Notes where this request's types cut the window's start, while the
    /// start is still at the front of the prompt.
    fn start_cuts(&mut self, day: Day, types: InputTypes) {
        let Some(length) = self.start_length() else {
            return;
        };
        let mut cuts = [length; 4];
        let mut end = 0u64;
        for (cut, tokens) in cuts[1..].iter_mut().zip(types) {
            end = end.saturating_add(tokens);
            *cut = end.min(length);
        }
        day_sums(&mut self.out, day).start_cut(self.start, &self.model, cuts, 1);
    }

    /// The next request has not changed the order yet. Walk it once, at
    /// the last usage line's numbers, leaving ordinary cells on their day.
    fn land(&mut self) {
        let Some(day) = self.unsettled_reply_day() else {
            return;
        };
        let charge = self.charge.take().unwrap();
        if !self.typed() {
            return;
        }
        self.wake
            .land(day_sums(&mut self.out, day), &self.model, charge.types);
        if day != self.day {
            self.credit_types(self.day);
        }
        let rows = &mut self.rows;
        {
            let mut pay = self.marks.walk(day, &self.model);
            self.order.walk(charge.types, |row, kind, tokens| {
                if let Some(item) = rows.get_mut(row) {
                    bump(&mut item.t[kind], tokens);
                    pay(row, kind, tokens);
                }
            });
        }
        self.start_cuts(day, charge.types);
        if day != self.day {
            self.credit_types(day);
        }
        let thinking = charge.thinking.min(charge.output);
        self.output_to(day, None, "thinking", thinking);
        let rest = charge.output - thinking;
        if rest == 0 {
            return;
        }
        let weight = |row: &Row| row.weight(REPLY).unwrap_or_default();
        let weights: Vec<u64> = self.rows.iter().map(weight).collect();
        let unweighted = weights.iter().all(|&weight| weight == 0);
        if unweighted {
            // As the next request's growth does: a reply with no item is text.
            self.output_to(day, self.first[REPLY], "reply_text", rest);
            return;
        }
        for (index, tokens) in split_tokens(rest, &weights).into_iter().enumerate() {
            self.output_to(day, Some(index), "", tokens);
        }
    }

    /// Output for the key of row `index`, or for `part` when it has no row
    /// (a row is only added where tokens are placed).
    fn output_to(&mut self, day: Day, index: Option<usize>, part: &str, tokens: u64) {
        if tokens == 0 {
            return;
        }
        let part = Key::part(part);
        let key = index.map_or(&part, |index| &self.rows[index].k);
        let today = day_sums(&mut self.out, day);
        bump(
            &mut today.type_cells(self.start, key, &self.model)[OUTPUT],
            tokens,
        );
    }

    /// Lengths land on the request that measured them, capped at `cap`; at
    /// the window's end, on its last request, uncapped.
    fn credit_lengths(&mut self, cap: u64, slots: &[usize], keep_marks: bool) {
        for &slot in slots {
            self.items[slot] = 0;
            self.whole[slot] = false;
            if !keep_marks {
                self.first[slot] = None;
            }
        }
        for row in &mut self.rows {
            let length = slots.iter().filter_map(|&slot| {
                let length = row.take_length(slot)?;
                if keep_marks {
                    row.split[slot] = Some(0);
                }
                Some(length)
            });
            let length = length.fold(0, u64::saturating_add).min(cap);
            if length > 0 {
                let today = day_sums(&mut self.out, self.day);
                bump(
                    &mut today.cells(self.start, &row.k, &self.model)[LENGTH],
                    length,
                );
            }
        }
    }

    fn place(&mut self, index: usize, tokens: u64, exact: bool, entered: Option<u64>) {
        if tokens == 0 {
            return;
        }
        if self.in_step {
            self.order.push(index, tokens);
            self.marks.place(index, tokens, entered);
        }
        let row = &mut self.rows[index];
        bump(&mut row.n[PLACED], tokens);
        bump(&mut row.n[WEIGHTED], tokens.saturating_mul(self.requests));
        let cells = day_sums(&mut self.out, self.day).cells(self.start, &row.k, &self.model);
        bump(&mut cells[TOKENS], tokens);
        if exact {
            bump(&mut cells[EXACT], tokens);
        }
    }

    fn place_part(&mut self, part: &str, tokens: u64) {
        let index = self.index(Key::part(part));
        self.place(index, tokens, true, None);
    }

    fn growth(&mut self, growth: u64) {
        let Some(output) = self.previous_output else {
            self.split(growth, &[PREVIOUS_REPLY, INCOMING], false);
            return;
        };
        let reserved = output.min(growth);
        let thinking = self.previous_thinking.unwrap_or_default().min(reserved);
        if thinking > 0 {
            self.place_part("thinking", thinking);
        }
        self.split(reserved - thinking, &[PREVIOUS_REPLY], true);
        self.split(growth - reserved, &[INCOMING], false);
    }

    /// Shares `total` over the rows by the weights in `slots`. When every
    /// weight is zero the first key takes it all, except after idle settlement.
    /// Exact when one key entered (length 0 included), or the step's one
    /// item was a cell read off whole.
    fn split(&mut self, total: u64, slots: &[usize], reply: bool) {
        if total == 0 {
            return;
        }
        let entered = |row: &Row| slots.iter().any(|&slot| row.split[slot].is_some());
        let one_row = self.rows.iter().filter(|row| entered(row)).count() == 1;
        let marked = !reply && self.in_step;
        if !one_row || (marked && self.marks.need_weights(self.items[INCOMING] > 1)) {
            self.weigh_held(slots);
        }
        let items: u64 = slots.iter().map(|&slot| self.items[slot]).sum();
        let weight = |row: &Row| {
            // Settlement already credited the lengths. If only marks
            // remain, each distinct key gets an equal share.
            if items == 0 {
                return u64::from(entered(row));
            }
            slots
                .iter()
                .filter_map(|&slot| row.weight(slot))
                .fold(0, u64::saturating_add)
        };
        let weights: Vec<u64> = self.rows.iter().map(weight).collect();
        let whole = items == 1 && slots.iter().any(|&slot| self.whole[slot]);
        let exact = one_row || whole;
        if weights.iter().all(|&weight| weight == 0) {
            match slots.iter().find_map(|&slot| self.first[slot]) {
                Some(index) => self.place(index, total, exact, marked.then_some(0)),
                None if reply => self.place_part("reply_text", total),
                None => self.head(UNPLACED, total),
            }
            return;
        }
        for (index, tokens) in split_tokens(total, &weights).into_iter().enumerate() {
            let entered = if items == 0 { 0 } else { weights[index] };
            self.place(index, tokens, exact, marked.then_some(entered));
        }
    }

    /// Text the model wrote: it enters with the next request.
    pub(crate) fn reply_item(&mut self, key: Key, length: u64) {
        self.items[REPLY] += 1;
        let index = self.index(key);
        self.hold(index, length, length, REPLY);
    }

    /// Anything else that entered since the last request.
    pub(crate) fn entered(&mut self, key: Key, length: u64) {
        self.entered_weighted(key, length, length);
    }

    pub(crate) fn entered_weighted(&mut self, key: Key, length: u64, weight: u64) {
        self.items[WAITING] += 1;
        let index = self.index(key);
        self.hold(index, length, weight, WAITING);
    }

    /// Whether what enters now can be divided. Before the first request it
    /// cannot: the opening takes that request's whole input.
    pub(crate) fn divides_next(&self) -> bool {
        self.requests > 0
    }

    /// Holds the text of an item that entered `key` with `weight`, to weigh it
    /// only if its step is divided.
    pub(crate) fn hold_text(&mut self, key: &Key, weight: u64, text: HeldText, weigh: Weigh) {
        let Some(row) = self.rows.iter().position(|row| row.k == *key) else {
            return;
        };
        self.held_bytes += text.bytes();
        self.held.push(Held {
            row,
            item: self.items[WAITING],
            requests: self.requests,
            weight,
            text,
            weigh,
        });
        if self.held_bytes > HELD_BYTES {
            self.settle();
        }
    }

    /// Weighs everything still held. A read ends with this, while it can still
    /// count: the next one may add a row to the same step.
    pub(crate) fn settle(&mut self) {
        self.weigh_held(&[INCOMING, WAITING]);
    }

    fn weigh_held(&mut self, slots: &[usize]) {
        for held in take(&mut self.held) {
            let slot = if held.requests < self.requests {
                INCOMING
            } else {
                WAITING
            };
            if !slots.contains(&slot) {
                self.held.push(held);
                continue;
            }
            self.held_bytes -= held.text.bytes();
            if let Some(weight) = (held.weigh)(&held.text) {
                self.marks
                    .reweigh(held.row, slot, held.item, held.weight, weight);
                let row = &mut self.rows[held.row];
                let others = row.weight(slot).unwrap_or(0).saturating_sub(held.weight);
                row.set_weight(slot, others.saturating_add(weight));
            }
        }
    }

    fn hold(&mut self, index: usize, length: u64, weight: u64, slot: usize) {
        self.whole[slot] = false;
        self.first[slot].get_or_insert(index);
        self.rows[index].merge(slot, length, weight);
    }

    /// Every share contributes length, but only the first carries the call.
    /// `whole`: the shares are inner outputs each found whole in the result.
    pub(crate) fn tool_result(
        &mut self,
        shares: impl IntoIterator<Item = (Key, u64)>,
        status: CallStatus,
        hidden: Option<u64>,
        whole: bool,
        images: u64,
    ) {
        self.tool_result_keyed(None, shares, status, hidden, whole, images);
    }

    /// An explicit call key receives the call without contributing a share.
    pub(crate) fn tool_result_keyed(
        &mut self,
        call: Option<Key>,
        shares: impl IntoIterator<Item = (Key, u64)>,
        status: CallStatus,
        hidden: Option<u64>,
        whole: bool,
        images: u64,
    ) {
        let shares = shares.into_iter().map(ResultShare::from);
        self.tool_result_weighted(call, shares, status, hidden, whole, images);
    }

    /// No status: the call was counted apart, the rest stays with the first share.
    pub(crate) fn tool_result_weighted(
        &mut self,
        call: Option<Key>,
        shares: impl IntoIterator<Item = ResultShare>,
        status: impl Into<Option<CallStatus>>,
        hidden: Option<u64>,
        whole: bool,
        images: u64,
    ) {
        let status = status.into();
        self.items[WAITING] += 1;
        let mut first = None;
        let mut waiting = Vec::new();
        for share in shares {
            let index = self.index(share.key);
            if let Some(files) = share.files {
                waiting.extend(self.bind_files(index, files));
            }
            self.hold(index, share.length, share.weight, WAITING);
            first.get_or_insert(index);
            let row = &mut self.rows[index];
            if share.whole > LARGE_OUTPUT {
                let [count, sum] = &mut row.l;
                bump(count, u64::from(share.ran == Ran::Call));
                bump(sum, share.tokens);
            }
            bump(&mut row.x, u64::from(share.ran == Ran::Beside));
        }
        self.marks.admit(waiting);
        if let Some(index) = call.map(|key| self.index(key)).or(first) {
            let counts = [
                u64::from(status.is_some()),
                u64::from(status == Some(CallStatus::Failed)),
                u64::from(hidden.is_some()),
                hidden.unwrap_or_default(),
                u64::from(status == Some(CallStatus::Unknown)),
                images,
            ];
            for (held, by) in self.rows[index].held.iter_mut().zip(counts) {
                bump(held, by);
            }
        }
        self.whole[WAITING] = whole;
    }

    /// One call of `key`, whatever result its text is in.
    pub(crate) fn call(&mut self, key: Key, status: CallStatus) {
        let new = || Apart {
            k: key.clone(),
            held: [0; 3],
            called: false,
        };
        let entry = slot(&mut self.calls, |entry| entry.k == key, new);
        let failed = u64::from(status == CallStatus::Failed);
        let unknown = u64::from(status == CallStatus::Unknown);
        for (held, by) in entry.held.iter_mut().zip([1, failed, unknown]) {
            bump(held, by);
        }
    }

    /// Keep each raw definition until compaction. A checkpoint without hashes
    /// can identify an existing definition only by its displayed name. A new
    /// one goes by its connector's name when it has one.
    pub(crate) fn listed(
        &mut self,
        hash: u64,
        name: Box<str>,
        connector: Option<Box<str>>,
        size: u64,
    ) {
        self.tool_hashes.resize(self.tools.len(), ToolHash(0));
        let hash = hash.max(1);
        let index = self
            .tool_hashes
            .iter()
            .zip(&self.tools)
            .position(|(id, t)| id.0 == hash || (id.0 == 0 && t.0 == name));
        if let Some(i) = index {
            self.tool_hashes[i] = ToolHash(hash);
            self.tools_changed |= self.tools[i].1 != size;
            self.tools[i].1 = size;
        } else {
            self.tools.push((connector.unwrap_or(name), size, false));
            self.tool_hashes.push(ToolHash(hash));
            self.tools_changed = true;
        }
    }

    /// Preserve row indices referenced by pending splits and definition identities.
    pub(crate) fn mask_tools(&mut self, key: impl Fn(&Key) -> Key, mask: fn(&str) -> Box<str>) {
        for row in &mut self.rows {
            row.k = key(&row.k);
        }
        for entry in take(&mut self.calls) {
            let k = key(&entry.k);
            let new = || Apart {
                k: k.clone(),
                held: [0; 3],
                called: false,
            };
            let kept = slot(&mut self.calls, |kept| kept.k == k, new);
            kept.called |= entry.called;
            for (held, by) in kept.held.iter_mut().zip(entry.held) {
                bump(held, by);
            }
        }
        for (name, ..) in &mut self.tools {
            *name = mask(name);
        }
        self.marks = files::Marks::default();
        for day in &mut self.out {
            day.mask_files();
        }
    }

    /// What entered since the last request is credited to this one (or, at
    /// the window's end, to the last one, which never carried it).
    fn credit_items(&mut self, carried: bool) {
        for entry in &mut self.calls {
            let [calls, failed, unknown] = take(&mut entry.held);
            if calls == 0 {
                continue;
            }
            let today = day_sums(&mut self.out, self.day);
            let cells = today.cells(self.start, &entry.k, &self.model);
            let called = |row: &Row| row.n[CALLED] > 0 && row.k == entry.k;
            let called = entry.called || self.rows.iter().any(called);
            entry.called = true;
            if carried && !called {
                cells[FIRST] = self.requests;
            }
            for (slot, by) in [(CALLS, calls), (FAILED, failed), (UNKNOWN, unknown)] {
                bump(&mut cells[slot], by);
            }
        }
        for row in &mut self.rows {
            // Without a request that carries it a result costs nothing.
            if carried && !no_large(&row.l) {
                let today = day_sums(&mut self.out, self.day);
                today.add_large(self.start, &row.k, &self.model, &take(&mut row.l));
            }
            if row.x > 0 {
                let today = day_sums(&mut self.out, self.day);
                today.add_extra_calls(self.start, &row.k, &self.model, take(&mut row.x));
            }
            if row.held == [0; 6] {
                continue;
            }
            let today = day_sums(&mut self.out, self.day);
            let cells = today.cells(self.start, &row.k, &self.model);
            if row.held[CALLS] > 0 && row.n[CALLED] == 0 {
                row.n[CALLED] = 1;
                let apart = |entry: &Apart| entry.called && entry.k == row.k;
                if carried && !self.calls.iter().any(apart) {
                    cells[FIRST] = self.requests;
                }
            }
            for (held, slot) in row.held.iter_mut().zip(HELD) {
                bump(&mut cells[slot], take(held));
            }
        }
        if take(&mut self.tools_changed) {
            let today = day_sums(&mut self.out, self.day);
            // Replace the day's previous sizes only for names in this window.
            for (name, ..) in &self.tools {
                today.tool(name).1 = 0;
            }
            for (name, size, counted) in &mut self.tools {
                let entry = today.tool(name);
                bump(&mut entry.1, *size);
                entry.2 += u64::from(!take(counted));
                *counted = true;
            }
            if let Some((name, loads)) = self.legacy_loads.take() {
                bump(&mut today.tool(&name).2, loads);
            }
        }
    }

    fn credit_types(&mut self, day: Day) {
        let typed = self.typed();
        if typed {
            self.marks
                .credit(&mut self.out, &self.rows, day, &self.model);
        }
        for row in &mut self.rows {
            if !typed {
                row.t = [0; 4];
            } else if row.t != [0; 4] {
                let today = day_sums(&mut self.out, day);
                let cells = today.type_cells(self.start, &row.k, &self.model);
                for (cell, tokens) in cells.iter_mut().zip(take(&mut row.t)) {
                    bump(cell, tokens);
                }
            }
        }
    }

    /// Every request after the one that placed tokens read them again.
    fn credit_reads(&mut self) {
        self.credit_types(self.day);
        for row in &mut self.rows {
            let reads = self
                .requests
                .saturating_mul(row.n[PLACED])
                .saturating_sub(row.n[WEIGHTED]);
            if reads > row.n[READ] {
                let cells =
                    day_sums(&mut self.out, self.day).cells(self.start, &row.k, &self.model);
                bump(&mut cells[READS], reads - row.n[READ]);
                row.n[READ] = reads;
            }
        }
    }

    /// Credit an idle window as at close, retaining every split key for
    /// growth on resume. Its length has already been credited.
    pub(crate) fn settle_idle(&mut self) {
        self.finish(true);
    }

    /// The window ends here without another measurement.
    pub(crate) fn close(&mut self) {
        self.finish(false);
    }

    fn finish(&mut self, keep_marks: bool) {
        if self.requests == 0 {
            return;
        }
        if !take(&mut self.measured) {
            self.head(UNMEASURED, 1);
        }
        self.measured = true;
        self.land();
        self.credit_items(false);
        if keep_marks {
            self.marks.settle(&self.rows);
        }
        self.credit_lengths(
            u64::MAX,
            &[PREVIOUS_REPLY, INCOMING, WAITING, REPLY],
            keep_marks,
        );
        self.credit_reads();
        self.disown_types();
    }

    /// The window was compacted; the next one starts empty. `input` is the
    /// size the product reports for the compacted window, when it does.
    pub(crate) fn compacted(&mut self, input: Option<u64>, ts_ms: Option<i64>) {
        if input.is_some() {
            // The size probe is not a new request.
            self.advance(ts_ms, None);
            self.repeated();
            self.measured(Usage {
                input,
                ..Usage::default()
            });
        }
        self.note_time(ts_ms);
        if self.requests > 0 {
            self.head(COMPACTIONS, 1);
            self.head(COMPACTION_INPUT, self.last_input.unwrap_or_default());
        }
        self.close();
        *self = Self {
            latest: self.latest,
            day: self.day,
            model: self.model.take(),
            day_limit: self.day_limit,
            out: take(&mut self.out),
            wake: take(&mut self.wake),
            ..Self::compaction_start()
        };
    }

    /// The smaller form kept between passes: reads due are credited, and a
    /// key with nothing waiting keeps only its key, tokens placed and whether
    /// it was called. The last measured input and replies stay, so the next
    /// growth is measured from them. Counts never change.
    pub(crate) fn idle(&mut self) {
        if self.requests > 0 {
            if self
                .charge
                .as_ref()
                .is_some_and(|c| c.done && (c.thinking >= c.output || self.first[REPLY].is_some()))
            {
                self.land();
            }
            self.credit_reads();
        }
        for row in &mut self.rows {
            row.n[WEIGHTED] = self.requests.saturating_mul(row.n[PLACED]);
            row.n[READ] = 0;
        }
    }

    /// Keep extra counts without an uploadable day until a request supplies it.
    pub(crate) fn defer_extras(&mut self, sums: &DaySums) {
        debug_assert!(sums.extras_only());
        day_sums(&mut self.out, sums.day).merge(sums);
    }

    /// Takes what was credited since the last call, reads included.
    pub(crate) fn drain(&mut self) -> Vec<DaySums> {
        if self.requests > 0 {
            self.credit_reads();
        }
        // Also a day whose request was not measured before the pass ended.
        self.disown_types();
        take(&mut self.out)
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        size_of::<Self>()
            + self.marks.bytes()
            + self.held_bytes
            + self.rows.capacity() * size_of::<Row>()
            + self
                .rows
                .iter()
                .map(|row| row.k.heap_bytes())
                .sum::<usize>()
            + self.calls.capacity() * size_of::<Apart>()
            + (self.calls.iter())
                .map(|entry| entry.k.heap_bytes())
                .sum::<usize>()
            + self.tool_hashes.capacity() * size_of::<ToolHash>()
            + self.legacy_loads.as_ref().map_or(0, |(name, _)| name.len())
            + self.tools.capacity() * size_of::<(Box<str>, u64, bool)>()
            + self
                .tools
                .iter()
                .map(|(name, ..)| name.len())
                .sum::<usize>()
            + self.model.as_deref().map_or(0, str::len)
            + self.out.capacity() * size_of::<DaySums>()
            + self.out.iter().map(DaySums::heap_bytes).sum::<usize>()
            + self.order.heap_bytes()
    }
}

/// `total` split in proportion to `weights`, summing to `total` exactly
/// (largest remainders first, earlier shares on ties). All weights zero: the
/// first share takes everything.
pub(crate) fn split_tokens(total: u64, weights: &[u64]) -> Vec<u64> {
    let sum: u128 = weights.iter().map(|weight| u128::from(*weight)).sum();
    if sum == 0 {
        let mut even = vec![0; weights.len()];
        if let Some(first) = even.first_mut() {
            *first = total;
        }
        return even;
    }
    let mut shares: Vec<u64> = Vec::with_capacity(weights.len());
    // Only a part with a remainder can take one of the leftover tokens:
    // the remainders add up to `left` times `sum`, each below `sum`.
    let mut remainders: Vec<(u128, usize)> = Vec::new();
    for (index, &weight) in weights.iter().enumerate() {
        // The same quotient and remainder as in 128 bits, in 64 when both fit.
        let (share, remainder) = match (u64::try_from(sum), total.checked_mul(weight)) {
            (Ok(sum), Some(exact)) => (exact / sum, u128::from(exact % sum)),
            _ => {
                let exact = u128::from(total) * u128::from(weight);
                ((exact / sum) as u64, exact % sum)
            }
        };
        shares.push(share);
        if remainder > 0 {
            remainders.push((remainder, index));
        }
    }
    let left = (total - shares.iter().sum::<u64>()) as usize;
    if left > 0 {
        // The `left` largest remainders, earlier parts first on a tie, each
        // take one token; their order among themselves does not matter.
        let order = |a: &(u128, usize), b: &(u128, usize)| b.0.cmp(&a.0).then(a.1.cmp(&b.1));
        remainders.select_nth_unstable_by(left - 1, order);
        for &(_, index) in &remainders[..left] {
            shares[index] += 1;
        }
    }
    shares
}

#[cfg(test)]
mod tests;
