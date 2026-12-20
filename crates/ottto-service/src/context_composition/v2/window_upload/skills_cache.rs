//! Per-file diagnostic state and the Claude-only skill row projection.
use super::{Gate, Record};
use crate::context_counter::{CacheChange, DaySums, Key};
use crate::upload_policy::withheld_window_tool;

impl Gate {
    pub(in crate::context_composition::v2) fn erase_parse(
        &self,
        parse: &mut super::super::checkpoint::StoredParse,
    ) -> bool {
        let before = parse.counts.len();
        self.erase(&mut parse.counts);
        if before == parse.counts.len() {
            return false;
        }
        parse.clear_skills();
        parse.cache_counted.clear();
        parse.cache_missing.clear();
        true
    }
}

impl Record {
    pub(in crate::context_composition::v2) fn cache_change(
        &mut self,
        kind: CacheChange,
        tokens: Option<u64>,
    ) -> (u64, i32) {
        let day = self.window.as_mut().unwrap().cache_change(kind, tokens);
        (self.generation, day.max(self.floor))
    }

    pub(in crate::context_composition::v2) fn supply_size(
        &mut self,
        (generation, day, kind): (u64, i32, CacheChange),
        tokens: u64,
        revision: u64,
    ) {
        if self.generation == generation
            && !self.window.as_mut().unwrap().supply_size(day, kind, tokens)
            && let Some((rev, sums)) = self.units.get_mut(&day)
            && sums.supply_size(kind, tokens)
        {
            *rev = revision;
        }
    }
}

pub(super) fn project_key(key: &Key, claude: bool, withheld: bool, rich: bool) -> Key {
    let mut key = key.clone();
    if let Some(tool) = key.1.as_deref() {
        if claude && &*key.0 == "skill_file" && key.2.is_none() && tool.starts_with("Skill/") {
            key.1 = Some(
                if rich {
                    crate::composition_kinds::names::skill_tool(tool, !withheld)
                } else {
                    "Skill"
                }
                .into(),
            );
        } else if withheld {
            key.1 = Some(withheld_window_tool(tool).into());
        }
    }
    key
}

pub(super) fn projected_sums(sums: &DaySums, claude: bool, withheld: bool, rich: bool) -> DaySums {
    sums.renamed(
        |key| project_key(key, claude, withheld, rich),
        |name| {
            if withheld {
                withheld_window_tool(name)
            } else {
                name
            }
            .into()
        },
    )
}
