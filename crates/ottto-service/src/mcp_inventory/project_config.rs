//! Bounded reads of the MCP config a project folder supplies: its `.mcp.json`,
//! its `.claude/settings*.json`, and a plugin's `.mcp.json` (a local plugin
//! can live in a project folder). Only a regular file up to the settings cap
//! is read. A workspace-selected Claude account file has its own byte cap.
//! Each harvest cycle logs the refused reads by reason without path or content.

use super::{claude_project_settings, get_disabled_servers};
use crate::snapshots::{
    parse_claude_settings_bytes, read_bounded_settings_file, ClaudeSettingsDocument,
    SettingsFileRefusal,
};
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Refusals since the last log line, per reason.
const REASONS: [&str; 5] = ["oversized", "not_regular", "io", "busy", "timeout"];
static REFUSED: [AtomicUsize; REASONS.len()] = [const { AtomicUsize::new(0) }; REASONS.len()];

/// Name the Claude MCP probe's account without waiting indefinitely for a
/// file in the config directory its server selected.
pub(super) fn claude_account_hash(slot: &ottto_core::ClaudeConfigDirSlot) -> Option<String> {
    if slot.config_dir().is_none() {
        return crate::provider_calls::claude_slot_account_hash(slot);
    }
    crate::provider_calls::claude_slot_account_hash_with(slot, |path| {
        match ottto_core::claude_account::claude_cli_account_identifier_hash_bounded_at(path) {
            Ok(hash) => hash,
            Err(refusal) => {
                count(refusal);
                String::new()
            }
        }
    })
}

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

/// A known disable applies across projects. A refused settings file may
/// contain another veto, so discovery defers probes when any file is refused.
pub(super) fn cross_project_disables(claude_json: Option<&Value>) -> (Vec<String>, bool) {
    let mut names = Vec::new();
    let mut unknown = false;
    let projects = claude_json
        .and_then(|root| root.get("projects"))
        .and_then(Value::as_object);
    for (dir, config) in projects.into_iter().flatten() {
        names.extend(get_disabled_servers(config));
        for settings in claude_project_settings(Path::new(dir)) {
            match read(&settings) {
                ClaudeSettingsDocument::Parsed(value) => names.extend(get_disabled_servers(&value)),
                ClaudeSettingsDocument::Missing | ClaudeSettingsDocument::Malformed => {}
                ClaudeSettingsDocument::Failed => unknown = true,
            }
        }
    }
    (names, unknown)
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
        SettingsFileRefusal::Io => 2,
        SettingsFileRefusal::Busy => 3,
        SettingsFileRefusal::TimedOut => 4,
        SettingsFileRefusal::Missing | SettingsFileRefusal::ParentNotFolder => return,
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

#[cfg(test)]
mod tests;
