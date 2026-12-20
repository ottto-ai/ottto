//! The files loaded before the first request, separate from later reads.
use super::{normalize_path, str_at, OpeningFileState, SnapshotSessionStart};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Project,
    Local,
    User,
    Managed,
    Nested,
    Unknown,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Entry {
    role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo_path: Option<String>,
}

fn product_name(name: &str) -> bool {
    matches!(
        name,
        "CLAUDE.md" | "CLAUDE.local.md" | "AGENTS.md" | "AGENTS.override.md"
    )
}

impl Entry {
    pub(super) fn from_file(file: &Value, cwd: Option<&Path>) -> Self {
        let role = match str_at(file, "type") {
            Some("Project") => Role::Project,
            Some("Local") => Role::Local,
            Some("User") => Role::User,
            Some("Managed") => Role::Managed,
            Some("Nested") => Role::Nested,
            _ => Role::Unknown,
        };
        let path = str_at(file, "path").unwrap_or_default();
        let repo_path = normalize_path(path, cwd, true)
            .and_then(|(_, plain)| plain)
            .filter(|plain| path.ends_with(plain) && !plain.contains(':'));
        let name = path
            .rsplit('/')
            .next()
            .filter(|name| product_name(name) || (repo_path.is_some() && !name.is_empty()))
            .map(str::to_owned);
        Self {
            role,
            name,
            repo_path,
        }
    }

    /// The positional fact has no room for trailing bytes. Its file map
    /// does have an unused key: normalize_path never admits an empty path.
    /// Older readers restore this entry but skip it (zero reads on both
    /// requests), before ordering, counting or applying the file limit.
    pub(super) fn fact(entries: &[Self]) -> OpeningFileState {
        OpeningFileState {
            tool: "instructions".into(),
            repo_path: serde_json::to_string(entries).ok(),
            ..OpeningFileState::default()
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct InstructionFiles {
    state: &'static str,
    entries: Vec<Entry>,
    withheld_count: u64,
}

impl std::fmt::Debug for InstructionFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstructionFiles")
            .field("entries", &self.entries.len())
            .finish()
    }
}

crate::heap_layout_bound::no_heap!(true; Role: Project | Local | User | Managed | Nested | Unknown);
crate::heap_layout_bound::fields!(Entry; role, name, repo_path);
crate::heap_layout_bound::fields!(InstructionFiles; state, entries, withheld_count);

impl InstructionFiles {
    pub(super) fn pending(fact: Option<OpeningFileState>) -> Box<Self> {
        let entries = fact
            .and_then(|row| row.repo_path)
            .and_then(|json| serde_json::from_str::<Vec<Entry>>(&json).ok());
        Box::new(Self {
            state: if entries.is_some() {
                "pending"
            } else {
                "absent"
            },
            entries: entries.unwrap_or_default(),
            withheld_count: 0,
        })
    }

    pub(super) fn skip(files: &Option<Box<Self>>) -> bool {
        files
            .as_ref()
            .is_none_or(|f| matches!(f.state, "pending" | "absent"))
    }
}

impl SnapshotSessionStart {
    pub(crate) fn apply_instruction_policy(&mut self, names: bool, missing: &'static str) {
        let Some(files) = &mut self.instruction_files else {
            return;
        };
        if files.entries.is_empty() {
            files.state = match files.state {
                "absent" => missing,
                "pending" => "recorded_empty",
                state => state,
            };
            return;
        }
        if !names {
            for entry in &mut files.entries {
                entry.repo_path = None;
                entry.name = entry.name.take().filter(|n| product_name(n));
            }
        }
        files.withheld_count = files
            .entries
            .iter()
            .filter(|entry| entry.name.is_none() && entry.repo_path.is_none())
            .count() as u64;
        files.state = if files.withheld_count == 0 {
            "recorded"
        } else {
            "partial"
        };
    }
}
