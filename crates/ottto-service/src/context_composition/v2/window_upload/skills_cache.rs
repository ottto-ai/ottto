//! Per-file diagnostic state and the Claude-only skill row projection.
use super::Gate;
use crate::context_counter::{DaySums, Key};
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
        parse.cache_numberless.clear();
        true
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
