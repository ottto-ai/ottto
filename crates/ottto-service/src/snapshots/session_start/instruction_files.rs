//! The files loaded before the first request, separate from later reads.
use super::{
    push_capped, str_at, units, OpeningFileState, SessionStartState, SnapshotSessionStart,
    MAX_HELD_INSTRUCTION_BYTES, MEMORY_CUT_MARKER,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
}

fn product_name(name: &str) -> bool {
    matches!(
        name,
        "CLAUDE.md" | "CLAUDE.local.md" | "AGENTS.md" | "AGENTS.override.md"
    )
}

impl Entry {
    pub(super) fn from_file(file: &Value) -> Self {
        let role = match str_at(file, "type") {
            Some("Project") => Role::Project,
            Some("Local") => Role::Local,
            Some("User") => Role::User,
            Some("Managed") => Role::Managed,
            Some("Nested") => Role::Nested,
            _ => Role::Unknown,
        };
        let path = str_at(file, "path").unwrap_or_default();
        // A working directory alone proves neither checkout ownership nor
        // containment. There is no bound file identity on this attachment.
        let name = path
            .rsplit('/')
            .next()
            .filter(|n| product_name(n))
            .map(str::to_owned);
        Self { role, name }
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

// Only the list closes at request one: the text, memory and cut flag still
// accept the first attachment until response one. A missing array on an
// early attachment means not_recorded.
pub(super) fn opening_fact(list: Option<&Vec<Value>>) -> OpeningFileState {
    list.map(|files| Entry::fact(&files.iter().map(Entry::from_file).collect::<Vec<_>>()))
        .unwrap_or_default()
}

/// Beside a start that is sent: the saved list (its own heap charge, outside
/// the read budget), or a marker for a source that reports the list combined.
pub(super) fn instruction_list(
    fact: Option<OpeningFileState>,
    codex: bool,
) -> Option<Box<InstructionFiles>> {
    (fact.is_some() || codex).then(|| InstructionFiles::pending(fact))
}

impl SessionStartState {
    /// The first `instructions` attachment before response one: held text for
    /// path matching, auto memory units, the cut flag and the start list.
    pub(super) fn claude_instructions(&mut self, attachment: &Value) {
        let list = attachment.get("files").and_then(Value::as_array);
        let files = list.map_or(&[][..], Vec::as_slice);
        let total = files
            .iter()
            .map(|file| str_at(file, "content").map_or(0, str::len) + 1)
            .sum::<usize>();
        let mut held = String::with_capacity(total.min(MAX_HELD_INSTRUCTION_BYTES));
        let mut memory = 0;
        let mut cut = false;
        for file in files {
            let content = str_at(file, "content").unwrap_or("");
            if str_at(file, "type") == Some("AutoMem") {
                memory += units(content);
                cut |= content.contains(MEMORY_CUT_MARKER);
            }
            self.instructions_capped |= !push_capped(&mut held, content);
        }
        if !self.parts_closed {
            self.files.insert(String::new(), opening_fact(list));
        }
        self.instructions = Some(held);
        self.memory_units = Some(memory);
        self.instruction_load_cut = Some(cut);
    }
}

impl std::fmt::Debug for OpeningFileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpeningFileState")
            .field("reads", &self.reads)
            .finish_non_exhaustive()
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
crate::heap_layout_bound::fields!(Entry; role, name);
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
    pub(crate) fn apply_instruction_policy(&mut self, missing: &'static str) {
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
        // Recheck restored names, including on retries with labels enabled.
        for entry in &mut files.entries {
            entry.name = entry.name.take().filter(|n| product_name(n));
        }
        files.withheld_count = files
            .entries
            .iter()
            .filter(|entry| entry.name.is_none())
            .count() as u64;
        files.state = if files.withheld_count == 0 {
            "recorded"
        } else {
            "partial"
        };
    }
}
