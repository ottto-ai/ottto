//! Per-file diagnostic state and the Claude-only skill row projection.
use super::Gate;
use crate::composition_kinds::names::{masked, tool_holds_key};
use crate::context_counter::{DaySums, Key};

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
        let withheld = withheld || tool_holds_key(tool);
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
            key.1 = Some(masked(tool));
        }
    }
    key
}

pub(super) fn projected_sums(sums: &DaySums, claude: bool, withheld: bool, rich: bool) -> DaySums {
    let mut sums = sums.renamed(
        |key| project_key(key, claude, withheld, rich),
        |name| {
            if withheld || tool_holds_key(name) {
                masked(name)
            } else {
                name.into()
            }
        },
    );
    if withheld {
        sums.fold_files(0, 0);
    } else {
        // Without its path a file counts under its type when the rows are folded.
        for (path, ..) in sums.files.iter_mut().flatten() {
            *path = path
                .take()
                .filter(|path| !crate::key_shapes::holds_key(path));
        }
    }
    sums
}
