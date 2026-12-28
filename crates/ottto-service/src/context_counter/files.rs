//! File shares of tool results and the uncut counts of one day.
use super::{
    bump, day_sums, no_types, Day, DaySums, FileRow, InputTypes, Key, Model, Row, Window, INCOMING,
    WAITING,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::mem::{size_of, take};

const SAVED_ROWS: usize = 2000;
const LIVE_BYTES: usize = 256 * 1024;

/// What a file lost its name or its table to, counted for the pass's log line.
#[derive(Clone, Copy)]
pub(crate) enum Limit {
    Result,
    SavedFold,
    SavedByType,
    Names,
    Legacy,
    Omitted,
    Gone,
}

const LIMIT_KEYS: [&str; 7] = [
    "file_result_limit",
    "file_saved_fold",
    "file_saved_by_type",
    "file_name_limit",
    "file_legacy_fallback",
    "file_table_omitted",
    "file_gone",
];

thread_local! {
    static COUNTED: Cell<[usize; 7]> = const { Cell::new([0; 7]) };
}

pub(crate) fn count(limit: Limit) {
    COUNTED.with(|counts| {
        let mut values = counts.get();
        values[limit as usize] += 1;
        counts.set(values);
    });
}

pub(crate) fn take_limits() -> impl Iterator<Item = (&'static str, usize)> {
    LIMIT_KEYS.into_iter().zip(COUNTED.with(Cell::take))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Place {
    Agent,
    /// With a path: a file of another repository or of the home folder, see
    /// `Name::elsewhere` and `Name::in_home`.
    Outside,
    Smaller,
    /// Only as sent: reads without a name or group that may go out.
    Unknown,
    Temporary,
}

/// An absent place and path keeps only the reads and size by type.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct Name(
    pub(crate) Option<Place>,
    pub(crate) Option<Box<str>>,
    pub(crate) Option<Box<str>>,
);

impl Name {
    pub(crate) fn listed(&self) -> bool {
        self.0.is_some() || self.1.is_some()
    }

    /// The id and name of another repository, and the file's path in it. They
    /// share the path's cell, with colons no path or name may hold. An earlier
    /// reader refuses that text as a path and counts the file by type.
    pub(crate) fn elsewhere(&self) -> Option<[&str; 3]> {
        let text = self.1.as_deref().filter(|_| self.0.is_some())?;
        let mut cells = text.splitn(3, ':');
        Some([cells.next()?, cells.next()?, cells.next()?])
    }

    /// The path below the home folder of a file in no repository. The colon
    /// before it does what those of `elsewhere` do.
    pub(crate) fn in_home(&self) -> Option<&str> {
        self.0.as_ref()?;
        self.1.as_deref()?.strip_prefix(':')
    }

    /// The group the file is in when its own name is not kept.
    pub(crate) fn group(&self) -> Self {
        let place = match self.in_home() {
            Some(_) => Place::Outside,
            None => Place::Smaller,
        };
        Self(Some(place), None, self.2.clone())
    }

    fn bytes(&self) -> usize {
        self.1.as_deref().map_or(0, str::len) + self.2.as_deref().map_or(0, str::len)
    }
}

// The parent file type and window are deliberately absent.
pub(crate) type Parent = Option<(Model, Box<str>, Option<Box<str>>, Option<Box<str>>)>;
fn parent(key: &Key, model: &Model) -> Parent {
    Some((model.clone(), key.0.clone(), key.1.clone(), key.2.clone()))
}

/// Reads, estimated size and the four input types.
pub(crate) type Counts = [u64; 6];
pub(crate) type Parents = Vec<(Parent, Counts)>;
type Entries = BTreeMap<Name, Parents>;

pub(crate) fn weight(rows: &[(Parent, Counts)]) -> u128 {
    rows.iter()
        .map(|(_, [_, _, read, hour, short, fresh])| {
            u128::from(*read) + 10 * (u128::from(*hour) + u128::from(*short) + u128::from(*fresh))
        })
        .sum()
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Costs {
    pub(crate) entries: Entries,
    rows: usize,
    pub(crate) by_type: bool,
}

impl std::fmt::Debug for Costs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Costs").field("rows", &self.rows).finish()
    }
}

// JSON object keys cannot hold tuples. Save the ordered map as pairs.
impl Serialize for Costs {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let rows: Vec<_> = self.entries.iter().collect();
        (self.by_type, rows).serialize(s)
    }
}

impl<'de> Deserialize<'de> for Costs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        type Saved = Vec<(Name, Parents)>;
        let (by_type, entries) = <(bool, Saved)>::deserialize(d)?;
        let mut costs = Self {
            by_type,
            ..Self::default()
        };
        for (name, rows) in entries {
            for (parent, counts) in rows {
                costs.add(name.clone(), parent, counts);
            }
        }
        Ok(costs)
    }
}

impl Costs {
    pub(super) fn heap_bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|(name, rows)| {
                let texts = rows.iter().filter_map(|(p, _)| p.as_ref()).map(
                    |(model, part, tool, command)| {
                        part.len()
                            + [model, tool, command]
                                .into_iter()
                                .map(|v| v.as_deref().map_or(0, str::len))
                                .sum::<usize>()
                    },
                );
                2 * size_of::<(Name, Parents)>()
                    + name.bytes()
                    + rows.capacity() * size_of::<(Parent, Counts)>()
                    + texts.sum::<usize>()
            })
            .sum()
    }

    fn insert(&mut self, name: Name, parent: Parent, counts: Counts) {
        // Most names have one parent. Allocate just that entry to start.
        let rows = self
            .entries
            .entry(name)
            .or_insert_with(|| Vec::with_capacity(1));
        let i = match rows.binary_search_by(|(p, _)| p.cmp(&parent)) {
            Ok(i) => i,
            Err(i) => {
                self.rows += 1;
                rows.insert(i, (parent, counts));
                return;
            }
        };
        let sum = &mut rows[i].1;
        for (sum, n) in sum.iter_mut().zip(counts) {
            bump(sum, n);
        }
    }

    pub(crate) fn add(&mut self, name: Name, parent: Parent, counts: Counts) {
        if self.by_type || !name.listed() {
            if counts[0] > 0 || counts[1] > 0 {
                self.insert(
                    Name(None, None, name.2),
                    None,
                    [counts[0], counts[1], 0, 0, 0, 0],
                );
            }
        } else {
            self.insert(name, parent, counts);
        }
        if !self.by_type && self.rows > SAVED_ROWS {
            self.reduce();
        }
    }

    fn reduce(&mut self) {
        count(Limit::SavedFold);
        let mut names: Vec<_> = self
            .entries
            .iter()
            .filter(|(name, _)| name.1.is_some())
            .map(|(name, rows)| (weight(rows), std::cmp::Reverse(name.clone())))
            .collect();
        names.sort_unstable();
        for (_, std::cmp::Reverse(name)) in names {
            let rows = self.entries.remove(&name).unwrap();
            self.rows -= rows.len();
            for (key, counts) in rows {
                self.insert(name.group(), key, counts);
            }
            if self.rows <= SAVED_ROWS / 2 {
                return;
            }
        }
        if self.rows > SAVED_ROWS {
            count(Limit::SavedByType);
            self.mask();
        }
    }

    fn mask(&mut self) {
        // An empty table has no name to drop and can still take new ones.
        self.by_type |= !self.entries.is_empty();
        self.rows = 0;
        for (name, rows) in take(&mut self.entries) {
            for (_, counts) in rows {
                self.add(name.clone(), None, counts);
            }
        }
    }

    fn read_list(&mut self, rows: &[FileRow]) {
        for (path, kind, reads, size) in rows {
            self.add(
                Name(None, path.clone(), kind.clone()),
                None,
                [*reads, *size, 0, 0, 0, 0],
            );
        }
    }

    /// The shorter form: a path there is always the session's own repository's.
    pub(crate) fn reads(&self) -> Vec<FileRow> {
        let mut totals = BTreeMap::new();
        for (name, rows) in &self.entries {
            for (_, [reads, size, ..]) in rows {
                if *reads == 0 && *size == 0 {
                    continue;
                }
                let path = name.1.as_ref().filter(|_| name.0.is_none());
                let pair = totals.entry((path, &name.2)).or_insert((0, 0));
                bump(&mut pair.0, *reads);
                bump(&mut pair.1, *size);
            }
        }
        totals
            .into_iter()
            .map(|((path, kind), (reads, size))| (path.cloned(), kind.clone(), reads, size))
            .collect()
    }
}

impl DaySums {
    fn costs(&mut self) -> Option<&mut Costs> {
        if let Some(rows) = self.files.take() {
            self.file_costs
                .get_or_insert_with(Costs::default)
                .read_list(&rows);
        }
        self.file_costs.as_mut()
    }

    pub(crate) fn has_files(&self) -> bool {
        self.files.as_ref().is_some_and(|rows| !rows.is_empty())
            || self.file_costs.as_ref().is_some_and(|c| c.rows > 0)
    }

    pub(crate) fn mask_files(&mut self) {
        if let Some(costs) = self.costs() {
            costs.mask();
        }
    }

    pub(super) fn merge_files(&mut self, more: &Self, key: &impl Fn(&Key) -> Key) {
        let Some(costs) = self.costs() else { return };
        if let Some(rows) = &more.files {
            costs.read_list(rows);
        } else if let Some(other) = &more.file_costs {
            if other.by_type && !costs.by_type {
                costs.mask();
                costs.by_type = true;
            }
            for (name, rows) in &other.entries {
                for (p, counts) in rows {
                    let mapped = p.as_ref().and_then(|(model, part, tool, command)| {
                        parent(
                            &key(&Key(part.clone(), tool.clone(), command.clone(), None)),
                            model,
                        )
                    });
                    costs.add(name.clone(), mapped, *counts);
                }
            }
        } else {
            self.file_costs = None;
        }
    }

    pub(super) fn hide_file_models(&mut self, hide: &impl Fn(&str) -> bool) {
        if let Some(costs) = self.costs() {
            // The following renamed projection joins parents whose models collapse.
            for (model, ..) in costs
                .entries
                .values_mut()
                .flatten()
                .filter_map(|(p, _)| p.as_mut())
            {
                if model.as_deref().is_some_and(hide) {
                    *model = None;
                }
            }
        }
    }
}

/// One result's contribution to one key before the reader moves any shares.
/// The last two numbers for a file are its estimated text size and read count.
pub(crate) struct ResultFiles {
    pub(crate) weight: u64,
    pub(crate) overhead: u64,
    pub(crate) files: Vec<(Name, u64, u64)>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Shares {
    row: usize,
    total: u64,
    names: Box<[(Name, u64)]>,
}

impl Shares {
    // Includes spare capacity for either list, span, sums and allocator overhead.
    fn bytes(&self) -> usize {
        512 + self
            .names
            .iter()
            .map(|(n, _)| 128 + n.bytes())
            .sum::<usize>()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Waiting {
    shares: Shares,
    slot: usize,
    item: u64,
    before: u64,
    weight: u64,
    overhead: u64,
    settled: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Live {
    shares: Shares,
    start: u64,
    end: u64,
    paid: InputTypes,
    #[serde(default, skip_serializing_if = "no_types")]
    pending: InputTypes,
}

/// Sparse spans inside the existing order. Adjacent results may share a run.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Marks {
    waiting: Vec<Waiting>,
    live: Vec<Live>,
    paying: Option<(Day, Model)>,
    #[serde(skip)]
    position: u64,
}

impl std::fmt::Debug for Marks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Marks")
            .field("live", &self.live.len())
            .finish()
    }
}

impl Marks {
    pub(super) fn empty(&self) -> bool {
        self.live.is_empty() && self.waiting.is_empty()
    }

    fn share_bytes(&self) -> usize {
        // At most 511 results fit in the limit.
        let waiting = self.waiting.iter().map(|w| &w.shares);
        let live = self.live.iter().map(|m| &m.shares);
        waiting.chain(live).map(Shares::bytes).sum()
    }

    pub(super) fn bytes(&self) -> usize {
        if self.empty() {
            return 0;
        }
        let model = self.paying.as_ref().and_then(|p| p.1.as_deref());
        512 + model.map_or(0, str::len) + self.share_bytes()
    }

    pub(super) fn admit(&mut self, waiting: Vec<Waiting>) {
        if waiting.is_empty() {
            return;
        }
        let used = self.share_bytes() + waiting.iter().map(|w| w.shares.bytes()).sum::<usize>();
        if 512 + used > LIVE_BYTES {
            count(Limit::Result);
        } else {
            self.waiting.extend(waiting);
        }
    }

    pub(super) fn advance(&mut self, rows: &[Row], prior: u64) {
        // Idle settlement cleared the row weights but preserved their places.
        let settled: BTreeMap<usize, u64> = self
            .waiting
            .iter()
            .filter(|w| w.settled != 0)
            .map(|w| (w.shares.row, w.settled))
            .collect();
        for w in self.waiting.iter_mut().filter(|w| w.slot == WAITING) {
            w.slot = INCOMING;
            if w.item > 0 {
                bump(&mut w.item, prior);
            }
            w.settled = settled.get(&w.shares.row).copied().unwrap_or(0);
            bump(&mut w.before, w.settled);
            bump(&mut w.before, weight_in(rows, w.shares.row, INCOMING));
        }
    }

    /// Whether files need the exact weights of a step that lands on one row.
    /// One result without an image does not: its files share the whole row,
    /// unless a settled result already has an exact part of it.
    pub(super) fn need_weights(&self, several: bool) -> bool {
        self.waiting
            .iter()
            .filter(|w| w.slot == INCOMING && !w.shares.names.is_empty())
            .any(|w| several || w.overhead > 0 || w.settled > 0)
    }

    pub(super) fn reweigh(&mut self, row: usize, slot: usize, item: u64, old: u64, new: u64) {
        for w in &mut self.waiting {
            if w.shares.row == row && w.slot == slot {
                if w.item == item {
                    w.weight = new;
                } else if w.item > item {
                    w.before = w.before.saturating_sub(old).saturating_add(new);
                }
            }
        }
    }

    pub(super) fn settle(&mut self, rows: &[Row]) {
        // Both slots will enter the next growth, even if only one has names.
        self.advance(rows, 0);
        for row in 0..rows.len() {
            let weight =
                weight_in(rows, row, INCOMING).saturating_add(weight_in(rows, row, WAITING));
            if weight > 0 && !self.waiting.iter().any(|w| w.shares.row == row) {
                // Without a name it still keeps its part of the row.
                self.waiting.push(Waiting {
                    shares: Shares {
                        row,
                        total: 0,
                        names: Box::default(),
                    },
                    slot: INCOMING,
                    item: 0,
                    before: 0,
                    weight: 0,
                    overhead: 0,
                    settled: 0,
                });
            }
        }
        for w in &mut self.waiting {
            w.item = 0;
            for slot in [INCOMING, WAITING] {
                bump(&mut w.settled, weight_in(rows, w.shares.row, slot));
            }
        }
    }

    pub(super) fn measured(&mut self) {
        self.waiting.retain(|w| w.slot != INCOMING);
        self.waiting.shrink_to_fit();
    }

    pub(super) fn begin(&mut self, start: u64) {
        self.position = start;
    }

    /// `weight` is what entered the row since the last request, if anything did.
    pub(super) fn place(&mut self, row: usize, tokens: u64, weight: Option<u64>) {
        let base = self.position;
        bump(&mut self.position, tokens);
        let Some(weight) = weight else { return };
        let mut i = 0;
        while i < self.waiting.len() {
            let w = &self.waiting[i];
            if w.slot != INCOMING || w.shares.row != row {
                i += 1;
                continue;
            }
            let w = self.waiting.remove(i);
            let total = weight.saturating_add(w.settled);
            let end = w.before.saturating_add(w.weight.saturating_sub(w.overhead));
            if total == 0 || end > total {
                continue;
            }
            let position = |n| base.saturating_add(floor(tokens, n, total));
            let start = position(w.before);
            let end = position(end);
            if start < end && self.live.last().is_none_or(|m| m.end <= start) {
                self.live.push(Live {
                    shares: w.shares,
                    start,
                    end,
                    paid: [0; 4],
                    pending: [0; 4],
                });
            }
        }
    }

    pub(super) fn keep(&mut self, end: u64) {
        self.live.retain_mut(|m| {
            m.end = m.end.min(end);
            m.start < m.end
        });
        self.live.shrink_to_fit();
        if self.live.is_empty() {
            self.paying = None;
        }
    }

    /// The sums paid so far belong to a day that takes no more.
    fn restart(&mut self) {
        for mark in &mut self.live {
            mark.paid = [0; 4];
        }
        self.paying = None;
    }

    /// Move a cursor with the existing walk. No names are visited here.
    pub(super) fn walk(&mut self, day: Day, model: &Model) -> impl FnMut(usize, usize, u64) + '_ {
        if !self.live.is_empty()
            && !self
                .paying
                .as_ref()
                .is_some_and(|(d, m)| *d == day && m == model)
        {
            self.restart();
            self.paying = Some((day, model.clone()));
        }
        let mut position = 0u64;
        let mut i = 0;
        move |row, kind, tokens| {
            if i == self.live.len() {
                return;
            }
            let end = position.saturating_add(tokens);
            while let Some(mark) = self.live.get_mut(i) {
                if mark.start >= end {
                    break;
                }
                if mark.shares.row == row {
                    let length = end.min(mark.end).saturating_sub(position.max(mark.start));
                    bump(&mut mark.pending[kind], length);
                }
                if mark.end > end {
                    break;
                }
                i += 1;
            }
            position = end;
        }
    }

    pub(super) fn credit(&mut self, out: &mut Vec<DaySums>, rows: &[Row], day: Day, model: &Model) {
        for mark in &mut self.live {
            if mark.pending == [0; 4] {
                continue;
            }
            let old = mark.paid;
            for (paid, delta) in mark.paid.iter_mut().zip(take(&mut mark.pending)) {
                bump(paid, delta);
            }
            let total = mark.shares.total;
            if total == 0 {
                continue;
            }
            let Some(row) = rows.get(mark.shares.row) else {
                continue;
            };
            for (name, w) in &mark.shares.names {
                let mut counts = [0; 6];
                for i in 0..4 {
                    counts[i + 2] = floor(mark.paid[i], *w, total) - floor(old[i], *w, total);
                }
                if counts == [0; 6] {
                    continue;
                }
                if let Some(costs) = day_sums(out, day).costs() {
                    costs.add(name.clone(), parent(&row.k, model), counts);
                }
            }
        }
    }
}

fn weight_in(rows: &[Row], row: usize, slot: usize) -> u64 {
    rows.get(row).and_then(|r| r.weight(slot)).unwrap_or(0)
}

fn floor(tokens: u64, weight: u64, total: u64) -> u64 {
    (u128::from(tokens) * u128::from(weight) / u128::from(total)) as u64
}

impl Window {
    /// Its current day was sent and cleared: what it pays later counts apart.
    pub(crate) fn restart_file_shares(&mut self) {
        self.marks.restart();
    }

    /// Reads belong to this day even if the result never enters the prompt.
    pub(super) fn bind_files(&mut self, row: usize, result: ResultFiles) -> Option<Waiting> {
        if self.requests == 0 {
            return None;
        }
        let mut names = BTreeMap::new();
        let mut total = 0;
        for (name, size, reads) in result.files {
            if let Some(costs) = day_sums(&mut self.out, self.day).costs() {
                costs.add(
                    name.clone(),
                    parent(&self.rows[row].k, &self.model),
                    [reads, size, 0, 0, 0, 0],
                );
            }
            bump(&mut total, size);
            if name.listed() && size != 0 {
                bump(names.entry(name).or_default(), size);
            }
        }
        if names.is_empty() || !self.typed() {
            return None;
        }
        let shares = Shares {
            row,
            total,
            names: names.into_iter().collect(),
        };
        Some(Waiting {
            shares,
            slot: WAITING,
            item: self.items[WAITING],
            before: weight_in(&self.rows, row, WAITING),
            weight: result.weight,
            overhead: result.overhead,
            settled: 0,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
