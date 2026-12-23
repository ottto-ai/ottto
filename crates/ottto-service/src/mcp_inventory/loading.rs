//! How each configured server's tool schemas reach the model, from settings files and client version.

use super::discovery::load_json;
use super::project_config::ProjectReads;
use super::{is_truthy, ConfiguredServer, McpServerInput};
use crate::snapshots::{ClaudeSettingsDocument, SnapshotSource};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Loading mode
// ---------------------------------------------------------------------------

/// Earliest Claude Code version proven to defer every MCP server by default
/// (tool search): a 2.1.170 session log lists user MCP servers among its
/// deferred tool names. Older builds may send schemas up front.
const CLAUDE_DEFERRAL_MIN_VERSION: (u64, u64, u64) = (2, 1, 170);

/// Earliest Codex version seen finding MCP tools through code mode's runtime
/// `ALL_TOOLS` list (0.149). Code-mode builds send no user MCP server names,
/// schemas or instructions in the first request. Older builds are not assumed.
const CODEX_CODE_MODE_MIN_VERSION: (u64, u64, u64) = (0, 149, 0);

/// Claude Code's default `ENABLE_TOOL_SEARCH=auto` threshold, in percent of
/// the model's context window.
const CLAUDE_TOOL_SEARCH_AUTO_DEFAULT_PCT: u8 = 10;

/// How one configured server's tool schemas reach the model.
///
/// `mode` is `always_on` (every schema is sent every session), `on_demand`
/// (deferred: Claude Code sends only tool names and server instructions,
/// Codex code mode sends only each server's deferred namespace row, its name
/// with a description when it has one, until the model looks a tool up) or
/// `unknown`. `basis` is a closed reason the backend explains to the user:
///
/// * `client_default` — the client's default for its version.
/// * `tool_search_enabled` / `tool_search_disabled` — `ENABLE_TOOL_SEARCH`.
/// * `tool_search_auto` — `ENABLE_TOOL_SEARCH=auto[:N]`; up front until the
///   deferrable schemas pass N% of the window, resolved by the backend.
/// * `always_load` — the server's `alwaysLoad: true`.
/// * `proxy_base_url` — a non-Anthropic `ANTHROPIC_BASE_URL` without
///   `ENABLE_TOOL_SEARCH` turns deferral off.
/// * `experimental_betas_disabled` — `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS`.
/// * `legacy_client` — a client version older than the proven default.
/// * `unsupported_client` — an agent without MCP loading rules.
///
/// Only config files are read. A shell environment variable can still
/// override any of these, which the daemon cannot see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LoadingDecision {
    pub(super) mode: &'static str,
    basis: &'static str,
    /// False for a decision established by a setting read from config.
    inferred: bool,
}

impl LoadingDecision {
    pub(super) const fn configured(mode: &'static str, basis: &'static str) -> Self {
        Self {
            mode,
            basis,
            inferred: false,
        }
    }

    pub(super) const fn client_default(mode: &'static str, basis: &'static str) -> Self {
        Self {
            mode,
            basis,
            inferred: true,
        }
    }
}

/// The Claude Code settings `env` values that decide MCP deferral.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ClaudeLoadingEnv {
    pub(super) enable_tool_search: Option<String>,
    pub(super) third_party_base_url: bool,
    pub(super) experimental_betas_disabled: bool,
}

/// One agent's MCP loading rules, read once per harvest cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LoadingPolicy {
    Claude {
        home: PathBuf,
        version: Option<String>,
        /// The user-scope settings `env`.
        env: ClaudeLoadingEnv,
    },
    Codex {
        version: Option<String>,
    },
    Unsupported,
}

impl LoadingPolicy {
    pub(super) fn read(home: &Path, source: SnapshotSource, codex_version: Option<&str>) -> Self {
        match source {
            SnapshotSource::ClaudeCode => LoadingPolicy::Claude {
                home: home.to_path_buf(),
                version: claude_client_version(home),
                env: claude_loading_env(home, None).unwrap_or_default(),
            },
            SnapshotSource::Codex => LoadingPolicy::Codex {
                version: codex_version.map(str::to_string),
            },
            SnapshotSource::Pi => LoadingPolicy::Unsupported,
        }
    }

    pub(super) fn client_version(&self) -> Option<String> {
        match self {
            LoadingPolicy::Claude { version, .. } | LoadingPolicy::Codex { version } => {
                version.clone()
            }
            LoadingPolicy::Unsupported => None,
        }
    }

    pub(super) fn tool_search_auto_pct(&self) -> Option<u8> {
        match self {
            LoadingPolicy::Claude { env, .. } => tool_search_auto_pct(env),
            _ => None,
        }
    }

    pub(super) fn decide(
        &self,
        server: &ConfiguredServer,
        reads: &ProjectReads,
    ) -> LoadingDecision {
        match self {
            LoadingPolicy::Claude { home, version, env } => {
                // A server declared in a project loads under that project's
                // settings, which override the user's. A user-scope server
                // keeps the user settings: the inventory cannot tell which
                // project a session runs in.
                let project_env = server
                    .config_dir
                    .as_deref()
                    .filter(|dir| *dir != home.as_path())
                    .map(|dir| claude_loading_env(home, Some((dir, reads))));
                let Some(effective) = project_env.as_ref().map_or(Some(env), Option::as_ref) else {
                    return LoadingDecision::client_default("unknown", "");
                };
                let decision =
                    claude_loading_decision(effective, server.always_load, version.as_deref());
                // The inventory carries one auto threshold (the user's). A
                // project threshold that differs cannot be resolved with it.
                if decision.basis == "tool_search_auto"
                    && tool_search_auto_pct(effective) != tool_search_auto_pct(env)
                {
                    return LoadingDecision::configured("unknown", "tool_search_auto_project");
                }
                decision
            }
            LoadingPolicy::Codex { version } => codex_loading_decision(version.as_deref()),
            LoadingPolicy::Unsupported => {
                LoadingDecision::client_default("unknown", "unsupported_client")
            }
        }
    }
}

/// Claude Code's deferral rules, in the order the client applies them: the
/// forced up-front cases first, then `alwaysLoad`, then `ENABLE_TOOL_SEARCH`,
/// then the version default.
pub(super) fn claude_loading_decision(
    env: &ClaudeLoadingEnv,
    server_always_load: bool,
    version: Option<&str>,
) -> LoadingDecision {
    let tool_search = env
        .enable_tool_search
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    if env.third_party_base_url && tool_search.is_none() {
        return LoadingDecision::configured("always_on", "proxy_base_url");
    }
    if env.experimental_betas_disabled {
        return LoadingDecision::configured("always_on", "experimental_betas_disabled");
    }
    if server_always_load {
        return LoadingDecision::configured("always_on", "always_load");
    }
    match tool_search.as_deref() {
        Some("false" | "0") => {
            return LoadingDecision::configured("always_on", "tool_search_disabled")
        }
        Some("true" | "1") => {
            return LoadingDecision::configured("on_demand", "tool_search_enabled")
        }
        Some(value) if value == "auto" || value.starts_with("auto:") => {
            return LoadingDecision::configured("unknown", "tool_search_auto")
        }
        _ => {}
    }
    match version.and_then(parse_version) {
        Some(parsed) if parsed < CLAUDE_DEFERRAL_MIN_VERSION => {
            LoadingDecision::client_default("unknown", "legacy_client")
        }
        _ => LoadingDecision::client_default("on_demand", "client_default"),
    }
}

/// Codex code-mode builds keep `[mcp_servers]` tools out of the first request.
/// Older builds are reported as `unknown`, like older Claude Code builds.
pub(super) fn codex_loading_decision(version: Option<&str>) -> LoadingDecision {
    match version.and_then(parse_version) {
        Some(parsed) if parsed < CODEX_CODE_MODE_MIN_VERSION => {
            LoadingDecision::client_default("unknown", "legacy_client")
        }
        _ => LoadingDecision::client_default("on_demand", "client_default"),
    }
}

/// The `ENABLE_TOOL_SEARCH=auto[:N]` threshold, when that mode is set.
fn tool_search_auto_pct(env: &ClaudeLoadingEnv) -> Option<u8> {
    let value = env
        .enable_tool_search
        .as_deref()?
        .trim()
        .to_ascii_lowercase();
    if value == "auto" {
        return Some(CLAUDE_TOOL_SEARCH_AUTO_DEFAULT_PCT);
    }
    let pct = value.strip_prefix("auto:")?.trim().parse::<u8>().ok();
    Some(
        pct.filter(|pct| *pct <= 100)
            .unwrap_or(CLAUDE_TOOL_SEARCH_AUTO_DEFAULT_PCT),
    )
}

/// `major.minor.patch` from a version string such as `2.1.300 (Claude Code)`
/// or `0.155.0-alpha.16.4`.
pub(crate) fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let core = value
        .trim()
        .split(|c: char| c.is_whitespace() || c == '-' || c == '+')
        .next()?;
    let mut parts = core.split('.').map(|part| part.parse::<u64>().ok());
    Some((
        parts.next()??,
        parts.next()??,
        parts.next().flatten().unwrap_or(0),
    ))
}

/// Claude Code settings under a home or project, lowest precedence first.
pub(super) fn claude_settings_paths(root: &Path) -> Vec<PathBuf> {
    let dir = root.join(".claude");
    vec![dir.join("settings.json"), dir.join("settings.local.json")]
}

/// Read the deferral settings from the `env` blocks of the user's, then the
/// project's, Claude Code settings; a later file overrides an earlier one.
pub(super) fn claude_loading_env(
    home: &Path,
    project: Option<(&Path, &ProjectReads)>,
) -> Option<ClaudeLoadingEnv> {
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    let user = claude_settings_paths(home)
        .into_iter()
        .filter_map(|path| load_json(&path))
        .map(ClaudeSettingsDocument::Parsed);
    let project = project.into_iter().flat_map(|(dir, reads)| {
        claude_settings_paths(dir)
            .into_iter()
            .map(move |path| reads.loading_settings(&path))
    });
    for document in user.chain(project) {
        let value = match document {
            ClaudeSettingsDocument::Parsed(value) => value,
            ClaudeSettingsDocument::Missing | ClaudeSettingsDocument::Malformed => continue,
            ClaudeSettingsDocument::Failed => return None,
        };
        let Some(env) = value.get("env").and_then(Value::as_object) else {
            continue;
        };
        for key in [
            "ENABLE_TOOL_SEARCH",
            "ANTHROPIC_BASE_URL",
            "CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS",
        ] {
            let text = match env.get(key) {
                Some(Value::String(text)) => Some(text.clone()),
                Some(Value::Bool(flag)) => Some(flag.to_string()),
                Some(Value::Number(number)) => Some(number.to_string()),
                _ => None,
            };
            if let Some(text) = text {
                merged.insert(key.to_string(), text);
            }
        }
    }
    Some(ClaudeLoadingEnv {
        enable_tool_search: merged.get("ENABLE_TOOL_SEARCH").cloned(),
        third_party_base_url: merged
            .get("ANTHROPIC_BASE_URL")
            .is_some_and(|url| !is_first_party_anthropic_url(url)),
        experimental_betas_disabled: merged
            .get("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS")
            .is_some_and(|value| is_truthy(value)),
    })
}

/// An empty base URL or an `anthropic.com` host is Anthropic's own API.
fn is_first_party_anthropic_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return true;
    }
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    host == "anthropic.com" || host.ends_with(".anthropic.com")
}

/// The Claude Code version that last ran interactively (`lastReleaseNotesSeen`
/// in `~/.claude.json`), without spawning the CLI.
fn claude_client_version(home: &Path) -> Option<String> {
    load_json(&home.join(".claude.json"))?
        .get("lastReleaseNotesSeen")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|version| parse_version(version).is_some())
        .map(|version| version.chars().take(64).collect())
}

/// Stamp each harvested server with its loading decision.
pub(super) fn apply_loading_policy(
    servers: &mut [McpServerInput],
    configured: &[ConfiguredServer],
    policy: &LoadingPolicy,
    reads: &ProjectReads,
) {
    for server in servers {
        let Some(config) = configured.iter().find(|c| c.name == server.server) else {
            continue;
        };
        let decision = policy.decide(config, reads);
        server.loading_mode = decision.mode.to_string();
        server.loading_mode_basis = decision.basis.to_string();
        server.loading_mode_inferred = decision.inferred;
    }
}
