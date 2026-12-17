pub(crate) mod claude_managed_settings;
pub mod codex_toml;
pub mod detection;
pub mod fence;
pub(crate) mod t3_settings;

/// Production T3 Code data only. A service environment override cannot redirect it.
pub(crate) fn t3_userdata_dir(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".t3/userdata")
}
