//! The names Claude Code writes beside the ids of claude.ai connectors. A tool
//! logged under such an id is read as the same tool of a terminal session,
//! which logs the connector by name: `mcp__claude_ai_<Name>__<tool>`.

use crate::composition_kinds::{names, provider, split_mcp_name};
use crate::homebrew_step_aside::version_at_least;
use serde_json::Value;
use std::collections::BTreeMap;

/// By id, the name of each connector. Two names for one id are none, and so
/// is one that cannot be sent.
pub(super) type Connectors = BTreeMap<Box<str>, Option<Box<str>>>;

/// Whether this Claude Code version writes the sentence naming a claude.ai
/// connector. In an older block the same words are the connector's own.
pub(super) fn written_by(version: Option<&str>) -> bool {
    version.is_some_and(|version| version_at_least(version, "2.1.341"))
}

/// Keep the names an instruction update writes beside connector ids.
pub(super) fn learn(known: &mut Connectors, update: &Value) {
    let strs = |field: &str| {
        let values = update[field].as_array().into_iter().flatten();
        values.filter_map(Value::as_str)
    };
    for (id, block) in strs("addedNames").zip(strs("addedBlocks")) {
        if !crate::hex::is_uuid(id) {
            continue;
        }
        let name = names::connector_server(id, block);
        let known = known.entry(id.into()).or_insert_with(|| name.clone());
        if *known != name {
            *known = None;
        }
    }
}

/// The name of an id by the first table that has the id.
pub(super) fn server<'a>(tables: &[&'a Connectors], id: &str) -> Option<&'a str> {
    tables.iter().find_map(|table| table.get(id))?.as_deref()
}

/// A tool logged under a connector's id as a terminal session logs it. `None`
/// without a name for the id, when the whole name cannot be sent, and when it
/// reads as a public product's: a person's own name is never shown as one.
pub(super) fn tool(tables: &[&Connectors], raw: &str) -> Option<String> {
    let (id, tool) = split_mcp_name(raw)?;
    let named = format!("mcp__{}__{tool}", server(tables, id)?);
    names::tool_name(&named)?;
    provider(&named).is_none().then_some(named)
}
