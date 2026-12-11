//! Bounded reads of the MCP config a project folder supplies: its `.mcp.json`,
//! its `.claude/settings*.json`, and a plugin's `.mcp.json` (a local plugin
//! can live in a project folder). Only a regular file up to the settings cap
//! is read. A file refused because it is oversized, not a regular file or
//! unreadable is counted, and each harvest cycle logs one line per reason
//! with the count: never a path or any content.

use crate::snapshots::{
    parse_claude_settings_bytes, read_bounded_settings_file, ClaudeSettingsDocument,
    SettingsFileRefusal,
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

/// Read a project config file. A refusal is counted from the read's own
/// outcome and reads as `Failed`; a path under a parent that is not a folder
/// (a `.claude` file) reads as `Missing`.
pub(super) fn read(path: &Path) -> ClaudeSettingsDocument {
    match bytes(path) {
        Ok(bytes) => parse_claude_settings_bytes(&bytes),
        Err(true) => ClaudeSettingsDocument::Failed,
        Err(false) => ClaudeSettingsDocument::Missing,
    }
}

/// The text of a plugin's MCP file; empty when absent, refused or not UTF-8,
/// which declares nothing.
pub(super) fn text(path: &Path) -> String {
    String::from_utf8(bytes(path).unwrap_or_default()).unwrap_or_default()
}

/// The bounded bytes of `path`; `Err(true)` when refused (counted),
/// `Err(false)` when absent or under a parent that is not a folder.
fn bytes(path: &Path) -> Result<Vec<u8>, bool> {
    read_bounded_settings_file(path).map_err(|refusal| match refusal {
        None | Some(SettingsFileRefusal::ParentNotFolder) => false,
        Some(refusal) => {
            count(refusal);
            true
        }
    })
}

/// Count one refusal under its logged reason.
fn count(refusal: SettingsFileRefusal) {
    let index = match refusal {
        SettingsFileRefusal::Oversized => 0,
        SettingsFileRefusal::NotRegular => 1,
        SettingsFileRefusal::Io | SettingsFileRefusal::ParentNotFolder => 2,
    };
    REFUSED[index].fetch_add(1, Ordering::Relaxed);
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
