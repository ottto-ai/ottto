//! Bounded reads of the MCP config a project folder supplies: its `.mcp.json`,
//! its `.claude/settings*.json`, and a plugin's `.mcp.json` (a local plugin
//! can live in a project folder). Only a regular file up to the settings cap
//! is read, on the workers reserved for workspace-supplied paths. A
//! workspace-selected Claude account file has its own byte cap.
//! Each harvest cycle logs the refused reads by reason without path or content.

use super::{claude_settings_paths, get_disabled_servers};
use crate::snapshots::{
    parse_claude_settings_bytes, read_bounded_settings_file, ClaudeSettingsDocument,
    SettingsFileOwner, SettingsFileRefusal,
};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Refusals since the last log line, per reason.
const REASONS: [&str; 5] = ["oversized", "not_regular", "io", "busy", "timeout"];
static REFUSED: [AtomicUsize; REASONS.len()] = [const { AtomicUsize::new(0) }; REASONS.len()];

type Outcome = Result<Rc<[u8]>, SettingsFileRefusal>;

/// One harvest's reads of project-supplied MCP config. Each path is read once
/// and every pass gets the same outcome. A refused policy settings file or
/// a transient declaration failure leaves the harvest's config unknown.
/// The harvest starts no server and keeps its last published inventory.
#[derive(Default)]
pub(super) struct ProjectReads {
    files: RefCell<BTreeMap<PathBuf, Outcome>>,
    unknown: Cell<bool>,
}

impl ProjectReads {
    /// Unlike a project's .claude path, a non-directory parent of the
    /// managed policy file is a refusal, not an absent setting.
    pub(super) fn managed_policy_refused(&self, refusal: SettingsFileRefusal) {
        self.unknown.set(true);
        count(match refusal {
            SettingsFileRefusal::ParentNotFolder => SettingsFileRefusal::NotRegular,
            other => other,
        });
    }

    /// A loading-only override can make the mode unknown without vetoing probes.
    pub(super) fn loading_settings(&self, path: &Path) -> ClaudeSettingsDocument {
        document(self.outcome(path))
    }

    /// A project settings file. Any refusal reads as `Failed`, which may
    /// hide a veto or an opt-out, so it also makes the config unknown.
    pub(super) fn settings(&self, path: &Path) -> ClaudeSettingsDocument {
        let document = self.loading_settings(path);
        if matches!(document, ClaudeSettingsDocument::Failed) {
            self.unknown.set(true);
        }
        document
    }

    /// A project's parsed settings files, or `None` when one was refused.
    pub(super) fn project_settings(&self, dir: &Path) -> Option<Vec<Value>> {
        let mut parsed = Vec::new();
        for path in claude_settings_paths(dir) {
            match self.settings(&path) {
                ClaudeSettingsDocument::Parsed(value) => parsed.push(value),
                ClaudeSettingsDocument::Failed => return None,
                ClaudeSettingsDocument::Missing | ClaudeSettingsDocument::Malformed => {}
            }
        }
        Some(parsed)
    }

    /// Resolve a Codex declaration or its root for the containment check.
    /// Only a missing path or a non-directory ancestor proves absence.
    pub(super) fn resolve(&self, path: &Path) -> Option<PathBuf> {
        use std::io::ErrorKind::{NotADirectory, NotFound};
        match path.canonicalize() {
            Ok(path) => Some(path),
            Err(error) if matches!(error.kind(), NotFound | NotADirectory) => None,
            Err(_) => {
                count(SettingsFileRefusal::Io);
                self.unknown.set(true);
                None
            }
        }
    }

    /// The bytes of an MCP declaration file; `None` when it declares
    /// nothing. A file that is not regular or is over the cap declares
    /// nothing on every read. A read that timed out, found no free worker or
    /// failed with an I/O error may declare servers, so the config is unknown.
    pub(super) fn declaration(&self, path: &Path) -> Option<Rc<[u8]>> {
        match self.outcome(path) {
            Ok(bytes) => Some(bytes),
            Err(
                SettingsFileRefusal::Busy | SettingsFileRefusal::TimedOut | SettingsFileRefusal::Io,
            ) => {
                self.unknown.set(true);
                None
            }
            Err(_) => None,
        }
    }

    /// Whether a refused read left this harvest's config unknown.
    pub(super) fn unknown(&self) -> bool {
        self.unknown.get()
    }

    fn outcome(&self, path: &Path) -> Outcome {
        if let Some(outcome) = self.files.borrow().get(path) {
            return outcome.clone();
        }
        let outcome = bytes(path);
        self.files
            .borrow_mut()
            .insert(path.to_path_buf(), outcome.clone());
        outcome
    }

    /// This harvest's read of `path` is refused for `refusal`.
    #[cfg(test)]
    pub(super) fn refusing(self, path: &Path, refusal: SettingsFileRefusal) -> Self {
        self.files
            .borrow_mut()
            .insert(path.to_path_buf(), Err(refusal));
        self
    }
}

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

/// Known disables apply across projects. A refused settings file may hold
/// another veto, which leaves `reads` unknown.
pub(super) fn cross_project_disables(
    claude_json: Option<&Value>,
    reads: &ProjectReads,
) -> Vec<String> {
    let mut names = Vec::new();
    let projects = claude_json
        .and_then(|root| root.get("projects"))
        .and_then(Value::as_object);
    for (dir, config) in projects.into_iter().flatten() {
        names.extend(get_disabled_servers(config));
        for settings in claude_settings_paths(Path::new(dir)) {
            if let ClaudeSettingsDocument::Parsed(value) = reads.settings(&settings) {
                names.extend(get_disabled_servers(&value));
            }
        }
    }
    names
}

/// A settings document from one read: absent (including under a parent that
/// is not a folder), refused, or parsed as JSON or not.
fn document(outcome: Outcome) -> ClaudeSettingsDocument {
    match outcome {
        Ok(bytes) => parse_claude_settings_bytes(&bytes),
        Err(SettingsFileRefusal::Missing | SettingsFileRefusal::ParentNotFolder) => {
            ClaudeSettingsDocument::Missing
        }
        Err(_) => ClaudeSettingsDocument::Failed,
    }
}

/// The bounded bytes of `path`, read on the workspace workers. A refusal is
/// counted.
fn bytes(path: &Path) -> Outcome {
    read_bounded_settings_file(path, SettingsFileOwner::Workspace)
        .map(Rc::from)
        .map_err(|refusal| {
            let refusal = refusal.unwrap_or(SettingsFileRefusal::Missing);
            count(refusal);
            refusal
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
