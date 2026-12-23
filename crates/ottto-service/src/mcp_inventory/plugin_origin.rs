//! Local provenance of an already advertised Claude plugin. No manifests
//! are opened, no servers are started and no account labels are retained.

use crate::snapshots::{read_bounded_settings_file, SettingsFileOwner};
use serde_json::Value;
use std::cell::OnceCell;
use std::path::{Path, PathBuf};

/// The same plugin component in a qualified skill or a plugin server label.
pub(crate) fn plugin_name(qualified: &str) -> Option<String> {
    let (name, item) = qualified.split_once(':')?;
    if item.is_empty() || matches!(name, "." | "..") {
        return None;
    }
    super::plugin_label(name)
}

/// One batch, lazy so a batch without readable plugin labels does no I/O.
#[derive(Default)]
pub(crate) struct Origins {
    root: Option<PathBuf>,
    installed: OnceCell<Option<Value>>,
    last: Option<(String, Option<&'static str>)>,
}

impl Origins {
    pub(crate) fn new(home: &Path) -> Self {
        Self {
            root: Some(home.join(".claude").join("plugins")),
            ..Self::default()
        }
    }

    pub(crate) fn lookup(&mut self, name: &str) -> Option<&'static str> {
        if let Some((last, origin)) = &self.last
            && name == last
        {
            return *origin;
        }
        let root = self.root.as_ref()?;
        let synced = std::fs::read_dir(root.join("synced"))
            .into_iter()
            .flatten()
            .flatten()
            .any(|account| {
                account.file_type().is_ok_and(|kind| kind.is_dir())
                    && account.path().join(name).is_dir()
            });
        let origin = if synced {
            Some("claude_ai_synced")
        } else {
            let installed = self.installed.get_or_init(|| {
                let bytes = read_bounded_settings_file(
                    &root.join("installed_plugins.json"),
                    SettingsFileOwner::User,
                )
                .ok()?;
                super::parse_json(&bytes)
            });
            installed
                .as_ref()
                .and_then(|v| v.get("plugins"))
                .and_then(Value::as_object)
                .is_some_and(|plugins| plugins.keys().any(|id| id.split('@').next() == Some(name)))
                .then_some("installed")
        };
        self.last = Some((name.to_owned(), origin));
        origin
    }
}
