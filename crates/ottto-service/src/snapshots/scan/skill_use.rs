//! Session skill evidence. Only names, call identities and read decisions survive a line.

use crate::durable_tail_codec::{durable_enum, durable_struct};
use crate::snapshots::{SnapshotAccumulator, MAX_ACTIVITY_SKILLS};
use serde_json::Value;
use std::collections::BTreeSet;

macro_rules! pattern {
    ($re:literal) => {{
        static RE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($re).expect("skill pattern"));
        &*RE
    }};
}

mod command;
mod result;
#[cfg(test)]
mod tests;

/// Calls that wait for a result. The command a person typed waits beside them.
const MAX_OPEN: usize = 32;
const MAX_ID: usize = 512;
/// The longest call and the longest result that are looked at. What is longer
/// can have shown a skill.
const MAX_TEXT: usize = 1024 * 1024;
/// More than all names and all waiting calls can take.
pub(in crate::snapshots) const MAX_PAGE: usize = 64 * 1024;

#[derive(Clone, Default)]
pub(in crate::snapshots) struct SkillUse {
    unsure: BTreeSet<String>,
    open: Vec<SkillOpenCall>,
}

#[derive(Clone)]
struct SkillOpenCall {
    waits_for: Wait,
    id: String,
    name: Option<String>,
    reads: Read,
    first: bool,
    last: bool,
    shown: Shown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wait {
    Call,
    Cell,
    NextUser,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Read {
    Mention,
    Script,
    File,
    Skill,
}

/// What the results so far show of one read. A Codex cell can have several.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Shown {
    #[default]
    Nothing,
    /// Only the block with the name and the description, or a failure.
    NotUsed,
    Text,
    Unclear,
    Body,
}

impl Shown {
    /// What two results of one read show together.
    fn with(self, other: Self) -> Self {
        match (self, other) {
            (Self::Nothing, one) | (one, Self::Nothing) => one,
            (one, same) if one == same => one,
            (Self::Body, _) | (_, Self::Body) => Self::Body,
            _ => Self::Unclear,
        }
    }
}

durable_enum!(Wait { 0 => Call, 1 => Cell, 2 => NextUser });
durable_enum!(Read { 0 => File, 1 => Script, 2 => Skill, 3 => Mention });
durable_enum!(Shown { 0 => Nothing, 1 => NotUsed, 2 => Text, 3 => Unclear, 4 => Body });
durable_struct!(SkillOpenCall {
    D waits_for: Wait,
    L id: String,
    N name: Option<String>,
    D reads: Read,
    N first: bool,
    N last: bool,
    D shown: Shown,
});
durable_struct!(SkillUse {
    N unsure: BTreeSet<String>,
    D open: Vec<SkillOpenCall>,
});
crate::heap_layout_bound::no_heap!(true; Wait: Call | Cell | NextUser, Read: Mention | Script | File | Skill, Shown: Nothing | NotUsed | Text | Unclear | Body);
crate::heap_layout_bound::fields!(SkillOpenCall; waits_for, id, name, reads, first, last, shown);
crate::heap_layout_bound::fields!(SkillUse; unsure, open);

impl SkillUse {
    pub(in crate::snapshots) fn is_empty(&self) -> bool {
        self.unsure.is_empty() && self.open.is_empty()
    }

    pub(in crate::snapshots) fn valid(&self) -> bool {
        let calls = self.open.iter();
        let typed = |call: &&SkillOpenCall| call.waits_for == Wait::NextUser;
        let typed = calls.clone().filter(typed).count();
        typed <= 1
            && self.open.len() - typed <= MAX_OPEN
            && self.unsure.len() <= MAX_ACTIVITY_SKILLS + 1
            && calls.clone().all(|call| call.id.len() <= MAX_ID)
            && calls
                .filter_map(|call| call.name.as_ref())
                .chain(&self.unsure)
                .all(|name| provider_name(name))
    }

    /// What can have shown a skill already, or still can.
    fn pending_reads(&self) -> impl Iterator<Item = Option<&String>> {
        self.open
            .iter()
            .filter(|call| match call.reads {
                Read::Skill => false,
                Read::Mention => call.shown == Shown::Unclear,
                Read::File | Read::Script => true,
            })
            .map(|call| call.name.as_ref())
    }

    pub(super) fn unnamed(&self) -> bool {
        self.pending_reads().any(|name| name.is_none())
    }

    pub(super) fn inferred(&self) -> BTreeSet<String> {
        let mut names = self.unsure.clone();
        for name in self.pending_reads().flatten() {
            insert(&mut names, name);
        }
        names
    }

    pub(super) fn confirmed(&mut self, name: &str) {
        self.unsure.retain(|old| !old.eq_ignore_ascii_case(name));
    }

    fn take_waiting(&mut self, wait: Wait, id: &str) -> Vec<SkillOpenCall> {
        self.open
            .extract_if(.., |c| c.waits_for == wait && c.id == id)
            .collect()
    }
}

fn contains(names: &BTreeSet<String>, name: &str) -> bool {
    names.iter().any(|old| old.eq_ignore_ascii_case(name))
}

fn insert(names: &mut BTreeSet<String>, name: &str) {
    if names.len() <= MAX_ACTIVITY_SKILLS && !contains(names, name) {
        names.insert(name.to_owned());
    }
}

pub(super) fn provider_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "_.:-".contains(c))
}

/// An id too long to keep matches no result: its calls stay uncertain.
fn kept_id(id: &str) -> String {
    let id = if id.len() <= MAX_ID { id } else { "" };
    id.to_owned()
}

fn texts(content: &Value) -> impl Iterator<Item = &str> {
    content.as_str().into_iter().chain(
        content
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|block| block.get("text")?.as_str()),
    )
}

impl SnapshotAccumulator {
    pub(super) fn merge_skill_use(&mut self, other: &mut Self) {
        for name in std::mem::take(&mut other.provider_skills) {
            insert(&mut self.provider_skills, &name);
        }
        for name in std::mem::take(&mut other.activity_skills) {
            insert(&mut self.activity_skills, &name);
        }
        // Each member owns its call ids. Only its pending evidence joins the upload.
        self.skill_detector_incomplete |=
            other.skill_detector_incomplete || other.skill_use.unnamed();
        let mut names = std::mem::take(&mut self.skill_use.unsure);
        names.extend(other.skill_use.inferred());
        for name in names {
            self.unsure(&name);
        }
    }

    fn unsure(&mut self, name: &str) {
        if !contains(&self.provider_skills, name) && !contains(&self.activity_skills, name) {
            insert(&mut self.skill_use.unsure, name);
        }
    }

    fn opened(&mut self, name: &str) {
        let label = crate::snapshots::bounded_activity_label(name);
        let Some(name) = label.filter(|name| !crate::key_shapes::holds_key(name)) else {
            self.skill_detector_incomplete = true;
            return;
        };
        insert(&mut self.activity_skills, &name);
        if contains(&self.activity_skills, &name) {
            self.skill_use.confirmed(&name);
        }
    }

    fn wait_for_skill(&mut self, call: SkillOpenCall) {
        // Only a name that the saved page takes back may wait.
        let kept = |name: &String| provider_name(name) && !crate::key_shapes::holds_key(name);
        let typed = |call: &SkillOpenCall| call.waits_for == Wait::NextUser;
        if !typed(&call) && call.id.is_empty() || !call.name.as_ref().is_none_or(kept) {
            self.skill_detector_incomplete = true;
            return;
        }
        let open = &mut self.skill_use.open;
        if !typed(&call) && open.iter().filter(|call| !typed(call)).count() == MAX_OPEN {
            let oldest = open.iter().position(|call| !typed(call));
            let oldest = open.remove(oldest.expect("the places are taken"));
            self.uncertain(oldest.name.as_deref());
        }
        self.skill_use.open.push(call);
    }

    /// Nothing more is looked at that could tell whether this skill was used.
    fn uncertain(&mut self, name: Option<&str>) {
        match name {
            Some(name) => self.unsure(name),
            None => self.skill_detector_incomplete = true,
        }
    }

    /// A skill was started. One without a name that can be kept was used too.
    fn started(&mut self, name: Option<String>) {
        self.skill_detector_incomplete |= name.is_none();
        self.note_provider_skill(name);
    }

    fn invocation(&mut self, waits_for: Wait, id: &str, name: &str) {
        let name = name.trim().trim_start_matches('/');
        self.wait_for_skill(SkillOpenCall {
            waits_for,
            id: kept_id(id),
            name: provider_name(name).then(|| name.into()),
            reads: Read::Skill,
            first: false,
            last: false,
            shown: Shown::Nothing,
        });
    }

    pub(in crate::snapshots) fn claude_skill_call(&mut self, block: &Value, name: &str) {
        let input = &block["input"];
        let id = block["id"].as_str().unwrap_or_default();
        match name {
            "Skill" => {
                if let Some(skill) = input["skill"].as_str() {
                    self.invocation(Wait::Call, id, skill);
                }
            }
            "Read" | "Grep" => {
                if let Some(path) = input["file_path"]
                    .as_str()
                    .or_else(|| input["path"].as_str())
                {
                    command::file(self, id, path, name == "Grep");
                }
            }
            "Bash" => {
                if let Some(cmd) = input["command"].as_str() {
                    command::shell(self, id, cmd, false);
                }
            }
            _ => {}
        }
    }

    pub(in crate::snapshots) fn claude_skill_line(&mut self, line: &Value) {
        match line["type"].as_str() {
            Some("system")
                if line["subtype"]
                    .as_str()
                    .is_some_and(|s| s.contains("local_command")) =>
            {
                self.skill_use.take_waiting(Wait::NextUser, "");
            }
            Some("attachment") if line["attachment"]["type"] == "file" => {
                if let Some(path) = line["attachment"]["filename"].as_str() {
                    command::attachment(self, path);
                }
            }
            Some("user") => {
                let content = &line["message"]["content"];
                for block in content.as_array().into_iter().flatten() {
                    if block["type"] == "tool_result" {
                        self.skill_result(
                            &block["tool_use_id"],
                            &block["content"],
                            block["is_error"] == true,
                            false,
                        );
                    }
                }
                let text = texts(content).next().unwrap_or_default();
                let pending = self.skill_use.take_waiting(Wait::NextUser, "").pop();
                if text.starts_with("<command-")
                    && let Some((_, rest)) = text.split_once("<command-name>")
                    && let Some((name, _)) = rest.split_once("</command-name>")
                {
                    self.invocation(Wait::NextUser, "", name);
                } else if line["isMeta"] == true
                    && line["sourceToolUseID"].is_null()
                    && !text.is_empty()
                    && !text.starts_with("<local-command")
                {
                    if let Some(call) = pending {
                        self.started(call.name);
                    } else {
                        let name = texts(content).find_map(|t| {
                            let path = t
                                .strip_prefix("Base directory for this skill:")?
                                .lines()
                                .next()?;
                            Some(
                                path.trim()
                                    .trim_end_matches('/')
                                    .rsplit('/')
                                    .next()?
                                    .to_owned(),
                            )
                        });
                        self.note_provider_skill(name);
                    }
                }
            }
            _ => {}
        }
    }

    pub(in crate::snapshots) fn codex_skill_item(&mut self, item: &Value) {
        match item["type"].as_str() {
            Some("message") if item["role"] == "user" => {
                for text in texts(&item["content"]) {
                    if let Some((name, _)) = text
                        .trim_start()
                        .strip_prefix("<skill>\n<name>")
                        .and_then(|s| s.split_once("</name>\n<path>"))
                    {
                        self.note_provider_skill(Some(name.into()));
                    }
                }
            }
            Some("function_call" | "custom_tool_call") if item["name"] != "apply_patch" => {
                let id = item["call_id"].as_str().unwrap_or_default();
                let input =
                    ["arguments", "input"].map(|key| item[key].as_str().unwrap_or_default());
                let input = input[usize::from(input[0].is_empty())];
                if item["name"] != "wait" {
                    command::shell(self, id, input, true);
                } else if input.len() > MAX_TEXT {
                    self.skill_detector_incomplete = true;
                } else if let Ok(input) = serde_json::from_str::<Value>(input) {
                    let cell = &input["cell_id"];
                    let cell = cell
                        .as_str()
                        .map_or_else(|| cell.to_string(), str::to_owned);
                    for mut call in self.skill_use.take_waiting(Wait::Cell, &cell) {
                        call.waits_for = Wait::Call;
                        call.id = kept_id(id);
                        self.wait_for_skill(call);
                    }
                }
            }
            Some("function_call_output" | "custom_tool_call_output") => {
                self.skill_result(&item["call_id"], &item["output"], false, true);
            }
            _ => {}
        }
    }

    pub(in crate::snapshots) fn pi_skill_message(&mut self, message: &Value) {
        let content = &message["content"];
        match message["role"].as_str() {
            Some("user") => {
                for text in texts(content) {
                    if let Some((name, _)) = text
                        .strip_prefix("<skill name=\"")
                        .and_then(|s| s.split_once("\" location=\""))
                    {
                        self.note_provider_skill(Some(name.into()));
                    }
                }
            }
            Some("assistant") => {
                for block in content.as_array().into_iter().flatten() {
                    if block["type"] == "toolCall" {
                        let id = block["id"].as_str().unwrap_or_default();
                        let args = &block["arguments"];
                        match block["name"].as_str() {
                            Some("bash") => command::shell(
                                self,
                                id,
                                args["command"].as_str().unwrap_or_default(),
                                false,
                            ),
                            Some("read") => command::file(
                                self,
                                id,
                                args["path"].as_str().unwrap_or_default(),
                                false,
                            ),
                            _ => {}
                        }
                    }
                }
            }
            Some("toolResult") => self.skill_result(
                &message["toolCallId"],
                content,
                message["isError"] == true,
                false,
            ),
            _ => {}
        }
    }
}
