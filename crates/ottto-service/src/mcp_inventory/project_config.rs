//! Bounded reads of the MCP config a project folder supplies: its `.mcp.json`,
//! its `.claude/settings*.json`, and a plugin's `.mcp.json` (a local plugin
//! can live in a project folder). Only a regular file up to the settings cap
//! is read. A file refused because it is oversized, not a regular file or
//! unreadable is counted, and each harvest cycle logs one line per reason
//! with the count: never a path or any content.

use crate::snapshots::{
    read_bounded_settings_file, read_claude_settings_document, ClaudeSettingsDocument,
    MAX_CLAUDE_SETTINGS_FILE_BYTES,
};
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Refusals since the last log line, per reason.
static REFUSED: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
const REASONS: [&str; 3] = ["oversized", "not_regular", "io"];

/// Parse a project config file. A refused file is counted; absent, refused
/// and malformed files all read as `None`.
pub(super) fn load(path: &Path) -> Option<Value> {
    match read(path) {
        ClaudeSettingsDocument::Parsed(document) => Some(document),
        _ => None,
    }
}

/// Read a project config file, counting a refusal. A path under a parent that
/// is not a folder (a `.claude` file) reads as `Missing`.
pub(super) fn read(path: &Path) -> ClaudeSettingsDocument {
    match read_claude_settings_document(path) {
        ClaudeSettingsDocument::Failed if refused(path).is_none() => {
            ClaudeSettingsDocument::Missing
        }
        outcome => outcome,
    }
}

/// The text of a plugin's MCP file; empty when absent, refused or not UTF-8,
/// which declares nothing.
pub(super) fn text(path: &Path) -> String {
    let bytes = read_bounded_settings_file(path).unwrap_or_else(|outcome| {
        if matches!(outcome, ClaudeSettingsDocument::Failed) {
            refused(path);
        }
        Vec::new()
    });
    String::from_utf8(bytes).unwrap_or_default()
}

/// Why the bounded reader refused `path`, counted; `None` when the path does
/// not exist or a parent is not a folder. One `stat`, on refusal only.
pub(super) fn refused(path: &Path) -> Option<&'static str> {
    let index = match std::fs::metadata(path) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return None;
        }
        Err(_) => 2,
        Ok(metadata) if !metadata.is_file() => 1,
        Ok(metadata) if metadata.len() > MAX_CLAUDE_SETTINGS_FILE_BYTES => 0,
        // Changed or failed between the reader's checks and its read.
        Ok(_) => 2,
    };
    REFUSED[index].fetch_add(1, Ordering::Relaxed);
    Some(REASONS[index])
}

/// Log one line per reason refused since the last call, then reset.
pub(super) fn log_refused() {
    for (count, reason) in REFUSED.iter().zip(REASONS) {
        let refusals = count.swap(0, Ordering::Relaxed);
        if refusals > 0 {
            eprintln!("mcp_inventory project_config_refused reason={reason} refusals={refusals}");
        }
    }
}
