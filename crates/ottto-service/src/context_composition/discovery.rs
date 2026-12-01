//! Transcript-copy identity shared by the composition reader.

use std::path::Path;

/// The key naming one transcript across its copies: its file name, and for a
/// Claude subagent transcript (any `subagents` tree, workflow agents
/// included) the session that owns it first, since subagent ids are unique
/// only within their session.
pub(super) fn transcript_copy_key(path: &Path) -> String {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    match crate::snapshots::claude_subagent_identity(path) {
        Some(identity) => format!("{}/{name}", identity.root_session_id),
        None => name,
    }
}
