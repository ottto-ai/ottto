//! Optional display fields for a Codex prelude capture.
use crate::agent_status::CodexHomeBinding;
use crate::context_footprint::{checked_home_label, sha256_hex_shape};
use crate::snapshot_roots::folders::{valid_id, Folder, Kind};
use crate::snapshots::SnapshotSource;
use crate::upload_policy::owner_names::in_path;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use toml_edit::DocumentMut;

pub(crate) struct Capture<'a> {
    pub(super) folders: &'a [Folder],
    pub(super) labels: bool,
    pub(super) shared_root: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct LoginFacts {
    config_root_id: String,
    fallback_reads_claude_md: bool,
    root_claude_md_bytes: BTreeMap<&'static str, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_agents_md_bytes: Option<BTreeMap<&'static str, u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    home_label: Option<String>,
    #[serde(flatten)]
    pair: Option<Pair>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(super) struct Pair {
    account_identifier_hash: String,
    organization_identifier_hash: String,
}

impl Capture<'_> {
    pub(super) fn measure(
        self,
        config: Option<&DocumentMut>,
        root: &Path,
        home: &Path,
        codex_home: &Path,
        pair: impl FnOnce(&Path) -> Option<Pair>,
    ) -> Option<LoginFacts> {
        let mut matches = self.folders.iter().filter(|f| f.dir == codex_home);
        let folder = matches.next()?;
        if matches.next().is_some() || !valid_id(SnapshotSource::Codex, &folder.id) {
            return None;
        }
        let mut fallback = false;
        if let Some(names) = config?.get("project_doc_fallback_filenames") {
            for name in names.as_array()? {
                fallback |= name.as_str()? == "CLAUDE.md";
            }
        }
        // A missing file contributes no bytes. A link, special file or
        // failed measurement makes the entire group unavailable.
        if !fs::symlink_metadata(root).ok()?.is_dir() {
            return None;
        }
        let nested = match fs::symlink_metadata(root.join(".claude")) {
            Ok(dir) if dir.is_dir() => size(&root.join(".claude/CLAUDE.md"))?,
            Err(e) if e.kind() == ErrorKind::NotFound => 0,
            _ => return None,
        };
        let sizes = BTreeMap::from([
            ("CLAUDE.md", size(&root.join("CLAUDE.md"))?),
            ("CLAUDE.local.md", size(&root.join("CLAUDE.local.md"))?),
            (".claude/CLAUDE.md", nested),
        ]);
        let labels = self.labels && matches!(folder.kind, Kind::Default | Kind::OtttoSlot);
        Some(LoginFacts {
            config_root_id: folder.id.clone(),
            fallback_reads_claude_md: fallback,
            root_claude_md_bytes: sizes,
            // Unknown sizes suppress only this pair, leaving the login facts intact.
            root_agents_md_bytes: super::AGENTS_FILENAMES
                .into_iter()
                .map(|name| size(&root.join(name)).map(|bytes| (name, bytes)))
                .collect(),
            home_label: (labels || (self.labels && folder.kind == Kind::Confirmed))
                .then(|| {
                    checked_home_label(codex_home, home, |word| word == folder.id)
                        .ok()?
                        .filter(|s| s.chars().count() <= 255 && !in_path(s))
                })
                .flatten(),
            pair: labels.then(|| pair(codex_home)).flatten(),
        })
    }
}

fn size(path: &Path) -> Option<u64> {
    match fs::symlink_metadata(path) {
        Ok(file) if file.is_file() && file.len() < 1 << 53 => Some(file.len()),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(0),
        _ => None,
    }
}

pub(super) fn cached_pair(home: &Path) -> Option<Pair> {
    let cached = crate::agent_status_refresh::cached_codex_collection()?;
    verified_pair(&cached.codex_home_bindings, home)
}

/// Same modification witness as session binding, for just this home.
pub(super) fn verified_pair(bindings: &[CodexHomeBinding], home: &Path) -> Option<Pair> {
    let mut matches = bindings.iter().filter(|b| b.home == home);
    let binding = matches.next()?;
    let file = fs::symlink_metadata(home.join("auth.json")).ok()?;
    if matches.next().is_some()
        || !file.is_file()
        || file.modified().ok()? != binding.auth_modified_at
        || !sha256_hex_shape(&binding.account_identifier_hash)
        || !sha256_hex_shape(&binding.workspace_identifier_hash)
    {
        return None;
    }
    Some(Pair {
        account_identifier_hash: binding.account_identifier_hash.clone(),
        organization_identifier_hash: binding.workspace_identifier_hash.clone(),
    })
}
