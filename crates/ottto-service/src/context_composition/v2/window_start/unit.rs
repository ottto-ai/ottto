//! Project checked opening replacements and their joined part rows for one unit.
use super::saved::{Origin, Start};
use super::{Group, Key, Kind, NameRules, Saved, Tally};
use crate::context_counter::{Cells, DaySums, Key as Item, Model, TypeCells, EXACT, READS, TOKENS};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(in super::super) struct PartRow(
    Model,
    Origin,
    Group,
    Kind,
    Option<Box<str>>,
    u64,
    Option<u64>,
    u64,
    u64,
    u64,
    u64,
    u64,
    Option<i64>,
);

#[derive(Default, Clone, Copy)]
struct Total {
    starts: u64,
    latest: Option<(i64, u64)>,
    tokens: TypeCells,
}

/// The second of the day a session starts, how many descriptions its skill
/// list cuts short, and the names that may go.
pub(in super::super) type SkillsCut = (i64, usize, Vec<Box<str>>);

type Parts = BTreeMap<(Model, Origin, Group, Kind, Option<Box<str>>), Total>;

fn group_item(origin: Origin, group: Group) -> Option<&'static str> {
    use Origin::{AfterCompaction, SessionStart};
    Some(match (origin, group) {
        (SessionStart, Group::FixedFront) => "start_fixed_front",
        (SessionStart, Group::YourSetup) => "start_your_setup",
        (SessionStart, _) => return None,
        (AfterCompaction, Group::FixedFront) => "restart_fixed_front",
        (AfterCompaction, Group::YourSetup) => "restart_your_setup",
        (AfterCompaction, Group::Summary) => "restart_summary",
        (AfterCompaction, Group::ConversationKept) => "restart_conversation_kept",
    })
}

#[derive(Default)]
struct Opening {
    cells: Cells,
    types: TypeCells,
    tally: Vec<Tally>,
}

fn add<const N: usize>(cells: &mut [u64; N], more: [u64; N]) -> Option<()> {
    for (a, b) in cells.iter_mut().zip(more) {
        *a = a.checked_add(b)?;
    }
    Some(())
}

impl Saved {
    /// Call on the result of Receipt::project, before selecting wire rows.
    pub(in super::super) fn divide_openings(
        &self,
        mut sums: DaySums,
        names: NameRules,
    ) -> (DaySums, Vec<PartRow>, Option<SkillsCut>) {
        let mut parts = Parts::new();
        let mut skills_cut = None;
        if sums.counted_by_type() {
            let opening = Item::part("opening");
            for (ms, start) in &self.windows {
                let Some((_, rows)) = sums.windows.iter_mut().find(|(id, _)| id == ms) else {
                    continue;
                };
                let mut models = BTreeMap::<Model, Opening>::new();
                for (key, model, cells) in rows.iter() {
                    if key == &opening {
                        models.entry(model.clone()).or_default().cells = *cells;
                    }
                }
                let types = sums.types.iter_mut().find(|(id, _)| id == ms);
                if let Some((_, types)) = &types {
                    for (key, model, tokens) in types.iter() {
                        if key == &opening {
                            models.entry(model.clone()).or_default().types = *tokens;
                        }
                    }
                }
                for (id, model, [length, read_end, write_1h_end, write_5m_end], requests) in
                    &sums.starts
                {
                    if id == ms {
                        models.entry(model.clone()).or_default().tally.push(Tally {
                            length: *length,
                            read_end: *read_end,
                            write_1h_end: *write_1h_end,
                            write_5m_end: *write_5m_end,
                            requests: *requests,
                        });
                    }
                }
                // Commit only after every model of the window has balanced.
                let Some((changes, joined)) = start.divide(*ms, sums.day, models, &parts, names)
                else {
                    continue;
                };
                rows.retain(|(key, ..)| key != &opening);
                if let Some((_, types)) = types {
                    types.retain(|(key, ..)| key != &opening);
                }
                sums.merge(&changes);
                parts.extend(joined);
                if start.day == Some(sums.day) {
                    skills_cut = skills_cut.or_else(|| start.skills_cut(*ms, names));
                }
            }
        }
        let rows = parts
            .into_iter()
            .map(|((model, origin, group, kind, name), total)| {
                let [read, hour, short, input, output] = total.tokens;
                PartRow(
                    model,
                    origin,
                    group,
                    kind,
                    name,
                    total.starts,
                    total.latest.map(|(_, size)| size),
                    read,
                    hour,
                    short,
                    input,
                    output,
                    total.latest.map(|(ms, _)| second_of_day(ms)),
                )
            })
            .collect();
        (sums, rows, skills_cut)
    }
}

fn second_of_day(ms: i64) -> i64 {
    ms.rem_euclid(86_400_000) / 1000
}

impl Start {
    fn skills_cut(&self, ms: i64, names: NameRules) -> Option<SkillsCut> {
        let mut cut = self.skills_cut.clone()?;
        cut.hide_names(names);
        let count = cut.0.len();
        let names = cut.0.into_iter().filter_map(|(key, _)| match key {
            Key::Start(_, _, name) => name,
            Key::Item(_) => None,
        });
        Some((second_of_day(ms), count, names.collect()))
    }

    fn divide(
        &self,
        ms: i64,
        day: i32,
        models: BTreeMap<Model, Opening>,
        prior: &Parts,
        names: NameRules,
    ) -> Option<(DaySums, Parts)> {
        if self.day? == day && !models.contains_key(&self.model) {
            return None;
        }
        let mut places = self.places.clone();
        places.hide_names(names);
        let length = places.length()?;
        let mut changes = DaySums::default();
        let mut joined = Parts::new();
        for (model, opening) in models {
            let started = self.day? == day && self.model == model;
            if started
                && !opening
                    .tally
                    .iter()
                    .any(|t| t.length == length && t.requests > 0)
            {
                return None;
            }
            // Legacy reads credit the original placement on every later
            // request, even after a shrink. Only type charges use the cuts.
            let reads = opening.cells[READS].checked_div(length)?;
            let mut cells = Cells::default();
            let mut types = TypeCells::default();
            for row in places.rows(&opening.tally, started)? {
                let item = match row.key {
                    Key::Item(part) => part.as_str(),
                    Key::Start(group, kind, name) => {
                        let key = (model.clone(), self.origin, group, kind, name);
                        let mut total = prior.get(&key).copied().unwrap_or_default();
                        total.starts = total.starts.checked_add(row.starts)?;
                        if let Some(size) = row.size_tokens {
                            total.latest = Some((ms, size));
                        }
                        add(&mut total.tokens, row.tokens)?;
                        joined.insert(key, total);
                        group_item(self.origin, group)?
                    }
                };
                let key = Item::part(item);
                let mut share = Cells::default();
                share[TOKENS] = row.size_tokens.unwrap_or_default();
                share[EXACT] = share[TOKENS];
                share[READS] = row.length.checked_mul(reads)?;
                add(&mut cells, share)?;
                add(&mut types, row.tokens)?;
                add(changes.cells(ms, &key, &model), share)?;
                add(changes.type_cells(ms, &key, &model), row.tokens)?;
            }
            if cells != opening.cells || types != opening.types {
                return None;
            }
        }
        Some((changes, joined))
    }
}
