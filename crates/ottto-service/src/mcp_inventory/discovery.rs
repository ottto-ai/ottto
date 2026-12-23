//! Which MCP servers and capabilities each agent's config files declare.

use super::loading::claude_settings_paths;
use super::managed_policy;
use super::project_config::{self, ProjectReads};
use super::{ConfiguredServer, McpCapabilityInput, ServerSource, Transport};
use crate::snapshots::SnapshotSource;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Config discovery
// ---------------------------------------------------------------------------

pub(super) fn load_json(path: &Path) -> Option<Value> {
    parse_json(&std::fs::read(path).ok()?)
}

/// The JSON value of a config file's bytes, as every reader here parses it.
pub(crate) fn parse_json(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice(bytes).ok()
}

/// Normalize one Claude Code MCP server config block into a [`Transport`].
///
/// Mirrors `_normalize_claude_server` in harvest.py: an explicit `type: "sse"`
/// or `type: "http"` (or a bare `url`) is a network transport; everything else
/// is treated as stdio with `command` + `args`.
pub(super) fn normalize_claude_server(
    name: &str,
    cfg: &Value,
    config_dir: Option<&Path>,
) -> Option<ConfiguredServer> {
    let declared = cfg.get("type").and_then(Value::as_str);
    let url = cfg.get("url").and_then(Value::as_str);
    // A server explicitly declared `sse`/`http` is a network transport even if
    // its `url` is missing/malformed: keep it (it harvests as unreachable, cost
    // zero) rather than silently dropping a server the user sees in their config.
    let transport = if declared == Some("sse") {
        Transport::Sse {
            url: url.unwrap_or_default().to_string(),
        }
    } else if url.is_some() || declared == Some("http") {
        Transport::Http {
            url: url.unwrap_or_default().to_string(),
        }
    } else {
        let command = cfg.get("command").and_then(Value::as_str)?.to_string();
        let args = string_args(cfg.get("args"));
        Transport::Stdio {
            command,
            args,
            cwd: cfg.get("cwd").and_then(Value::as_str).map(str::to_string),
            env: string_env(cfg.get("env")),
        }
    };
    Some(ConfiguredServer {
        config_dir: config_dir.map(Path::to_path_buf),
        name: name.to_string(),
        transport,
        disabled: false,
        always_load: cfg.get("alwaysLoad").and_then(Value::as_bool) == Some(true),
        source: ServerSource::UserSettings,
    })
}

/// Normalize one Codex `[mcp_servers.*]` block into a [`Transport`].
///
/// Mirrors `discover_codex` in harvest.py: a `url` is an HTTP transport, else
/// stdio with `command` + `args`. An explicit `enabled = false` marks the
/// server disabled (Codex does not load it); `true` or an absent key is enabled.
fn normalize_codex_server(
    name: &str,
    cfg: &Value,
    config_dir: Option<&Path>,
) -> Option<ConfiguredServer> {
    let transport = if let Some(url) = cfg.get("url").and_then(Value::as_str) {
        Transport::Http {
            url: url.to_string(),
        }
    } else {
        let command = cfg.get("command").and_then(Value::as_str)?.to_string();
        let args = string_args(cfg.get("args"));
        Transport::Stdio {
            command,
            args,
            cwd: cfg.get("cwd").and_then(Value::as_str).map(str::to_string),
            env: string_env(cfg.get("env")),
        }
    };
    Some(ConfiguredServer {
        config_dir: config_dir.map(Path::to_path_buf),
        name: name.to_string(),
        transport,
        disabled: cfg.get("enabled").and_then(Value::as_bool) == Some(false),
        always_load: false,
        source: ServerSource::UserSettings,
    })
}

/// Coerce a JSON `args` value into a list of strings, dropping non-strings.
fn string_args(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Coerce a JSON `env` object into a BTreeMap of strings.
fn string_env(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Extract disabled server names from settings or a `~/.claude.json` project
/// entry, where `/mcp` records its toggle (legacy key until Claude Code migrates
/// it). Each list is an array of names or a single name.
pub(super) fn get_disabled_servers(value: &Value) -> Vec<String> {
    ["disabledMcpjsonServers", "disabledMcpServers"]
        .into_iter()
        .flat_map(|key| server_names(value, key))
        .collect()
}

/// The server names under `key`: an array of names or a single name.
fn server_names(value: &Value, key: &str) -> Vec<String> {
    match value.get(key) {
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(name)) => vec![name.clone()],
        _ => Vec::new(),
    }
}

/// Whether Claude Code loads the server `name` from a project's `.mcp.json`.
///
/// It loads one only after the user trusts the project folder
/// (`hasTrustDialogAccepted` on the project's `~/.claude.json` entry) and
/// approves the server, by name in an `enabledMcpjsonServers` array or for
/// every project server with `enableAllProjectMcpServers`. `approvals` holds
/// only state kept in the user's home: the user settings files and the
/// project's `~/.claude.json` entry. The project's own settings files
/// (`project_settings`) never approve, but their explicit
/// `enableAllProjectMcpServers: false`, like one in any scope, keeps
/// enable-all off. A server that is not approved stays pending in the client
/// and is never started.
fn project_server_approved(
    name: &str,
    project_cfg: &Value,
    approvals: &[&Value],
    project_settings: &[Value],
) -> bool {
    let enable_all = |scope: &&Value| {
        scope
            .get("enableAllProjectMcpServers")
            .and_then(Value::as_bool)
    };
    let by_name = approvals.iter().any(|scope| {
        scope
            .get("enabledMcpjsonServers")
            .and_then(Value::as_array)
            .is_some_and(|list| list.iter().any(|approved| approved.as_str() == Some(name)))
    });
    let all = approvals
        .iter()
        .any(|scope| enable_all(scope) == Some(true))
        && !approvals
            .iter()
            .copied()
            .chain(project_settings)
            .any(|scope| enable_all(&scope) == Some(false));
    project_trusted(project_cfg) && (by_name || all)
}

/// Whether the user accepted Claude Code's folder-trust prompt for this
/// `.claude.json` `projects` entry.
pub(crate) fn project_trusted(project_cfg: &Value) -> bool {
    project_cfg
        .get("hasTrustDialogAccepted")
        .and_then(Value::as_bool)
        == Some(true)
}

/// Extract `mcpServers` from a JSON object as a name->config map.
fn mcp_servers_block(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value
        .get("mcpServers")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|map| map.iter())
}

/// Servers declared by an installed, enabled plugin in its MCP file `file`.
/// They are ordinary configured servers: the agent's own normalizer parses
/// them, a relative `cwd` resolves against the plugin `root`, and the harvest
/// probes them. Claude Code substitutes `${CLAUDE_PLUGIN_ROOT}` with the root.
fn plugin_servers(
    file: &Path,
    root: &Path,
    prefix: &str,
    normalize: fn(&str, &Value, Option<&Path>) -> Option<ConfiguredServer>,
    reads: &ProjectReads,
) -> Vec<ConfiguredServer> {
    let text = reads
        .declaration(file)
        .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
        .unwrap_or_default();
    // Claude Code substitutes the plugin root for this token; a root that is
    // not valid inside a JSON string fails to parse and declares nothing.
    let text = text.replace("${CLAUDE_PLUGIN_ROOT}", &root.to_string_lossy());
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    mcp_servers_block(&value)
        .filter_map(|(name, cfg)| normalize(&format!("{prefix}{name}"), cfg, Some(root)))
        .collect()
}

/// The MCP file a cached Codex plugin declares, with that plugin version's root:
/// the newest cached version's `.codex-plugin/plugin.json` names the file in
/// `mcpServers`. A file outside the version's root is not a declaration.
fn codex_plugin_declaration(dir: &Path, reads: &ProjectReads) -> Option<(PathBuf, PathBuf)> {
    let root = std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|dir| dir.join(".codex-plugin").join("plugin.json").is_file())
        .max_by_key(|dir| dir.metadata().and_then(|meta| meta.modified()).ok())?;
    let manifest = load_json(&root.join(".codex-plugin").join("plugin.json"))?;
    let file = reads.resolve(&root.join(manifest.get("mcpServers")?.as_str()?))?;
    let root = reads.resolve(&root)?;
    file.starts_with(&root).then_some((file, root))
}

/// Discover Claude Code MCP servers across the global config and every known
/// project.
///
/// Reads, in precedence order (later wins, matching harvest.py):
///   * `~/.claude.json` top-level `mcpServers`
///   * `~/.claude.json` `projects[<dir>].mcpServers` for every project dir
///   * `<project dir>/.mcp.json` `mcpServers` for every project dir; a server
///     the client has not approved for that project (see
///     [`project_server_approved`]) is reported disabled and never started
///   * `~/.claude/settings.json` `mcpServers`
///   * `~/.claude/settings.local.json` `mcpServers`
///   * then servers of plugins installed in `~/.claude/plugins/installed_plugins.json`
///     and enabled in those settings' `enabledPlugins`, named
///     `plugin_<plugin>_<server>`; an explicit server of the same name wins
///
/// The reference harvester is invoked with a single `--cwd`; the daemon has no
/// single project cwd, so it unions across all `projects` keys to capture every
/// configured server on the machine. A project settings file or MCP file
/// whose read was refused leaves `reads` unknown.
pub(super) fn discover_claude_code(home: &Path, reads: &ProjectReads) -> Vec<ConfiguredServer> {
    let mut servers: BTreeMap<String, ConfiguredServer> = BTreeMap::new();
    // Project servers awaiting approval; any loaded server of the name replaces one.
    let mut pending = std::collections::BTreeSet::new();
    let user_settings: Vec<Value> = claude_settings_paths(home)
        .iter()
        .filter_map(|path| load_json(path))
        .collect();

    let claude_json = load_json(&home.join(".claude.json"));
    if let Some(root) = claude_json.as_ref() {
        // Top-level mcpServers.
        for (name, cfg) in mcp_servers_block(root) {
            if let Some(server) = normalize_claude_server(name, cfg, Some(home)) {
                servers.insert(name.clone(), server.with_source(ServerSource::User));
            }
        }
        // Per-project mcpServers and each project's <dir>/.mcp.json.
        if let Some(projects) = root.get("projects").and_then(Value::as_object) {
            for (project_dir, project_cfg) in projects {
                for (name, cfg) in mcp_servers_block(project_cfg) {
                    if let Some(server) =
                        normalize_claude_server(name, cfg, Some(Path::new(project_dir))).map(
                            |server| server.with_source(ServerSource::Local(project_dir.into())),
                        )
                    {
                        pending.remove(name);
                        servers.insert(name.clone(), server);
                    }
                }
                let dot_mcp = reads
                    .declaration(&Path::new(project_dir).join(".mcp.json"))
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
                if let Some(dot_mcp) = dot_mcp {
                    let approvals: Vec<&Value> =
                        user_settings.iter().chain([project_cfg]).collect();
                    // A refused settings file may hold an opt-out: nothing
                    // from this `.mcp.json` is approved.
                    let project_settings = reads.project_settings(Path::new(project_dir));
                    for (name, cfg) in mcp_servers_block(&dot_mcp) {
                        let Some(mut server) =
                            normalize_claude_server(name, cfg, Some(Path::new(project_dir)))
                        else {
                            continue;
                        };
                        // A user or local-scope server of the same name wins.
                        if servers.contains_key(name) && !pending.contains(name) {
                            continue;
                        }
                        if project_settings.as_ref().is_some_and(|settings| {
                            project_server_approved(name, project_cfg, &approvals, settings)
                        }) {
                            pending.remove(name);
                            servers.insert(name.clone(), server);
                        } else if !servers.contains_key(name) {
                            // Pending approval in the client: reported, not started.
                            server.disabled = true;
                            pending.insert(name.clone());
                            servers.insert(name.clone(), server);
                        }
                    }
                }
                // Rows this project's `.mcp.json` just added are project scope.
                let dir = Path::new(project_dir);
                for server in servers.values_mut() {
                    if server.source == ServerSource::UserSettings
                        && server.config_dir.as_deref() == Some(dir)
                    {
                        server.source = ServerSource::Project(dir.to_path_buf());
                    }
                }
            }
        }
    }

    // Settings files contribute both `mcpServers` and the enable/disable lists.
    // Collect the disable list across every settings scope Claude Code reads,
    // including per-project settings, so a server the agent never loads is not
    // counted as context cost the user is paying.
    let mut disabled_names: Vec<String> = Vec::new();
    let mut enabled_plugins: BTreeMap<String, bool> = BTreeMap::new();
    for value in &user_settings {
        for (name, cfg) in mcp_servers_block(value) {
            if let Some(server) = normalize_claude_server(name, cfg, Some(home)) {
                servers.insert(name.clone(), server);
            }
        }
        disabled_names.extend(get_disabled_servers(value));
        if let Some(plugins) = value.get("enabledPlugins").and_then(Value::as_object) {
            enabled_plugins.extend(
                plugins
                    .iter()
                    .filter_map(|(id, on)| Some((id.clone(), on.as_bool()?))),
            );
        }
    }
    // Plugin servers count only when the plugin is installed AND enabled; a
    // cached copy alone is never configured.
    let installed = load_json(
        &home
            .join(".claude")
            .join("plugins")
            .join("installed_plugins.json"),
    );
    let plugins = installed
        .as_ref()
        .and_then(|value| value.get("plugins"))
        .and_then(Value::as_object);
    for (id, installs) in plugins.into_iter().flatten() {
        if enabled_plugins.get(id) != Some(&true) {
            continue;
        }
        let plugin = id.split('@').next().unwrap_or(id);
        let prefix = format!("plugin_{plugin}_");
        let roots = installs
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|install| install.get("installPath")?.as_str());
        for root in roots {
            let root = Path::new(root);
            for server in plugin_servers(
                &root.join(".mcp.json"),
                root,
                &prefix,
                normalize_claude_server,
                reads,
            ) {
                let source = ServerSource::Plugin {
                    plugin: plugin.to_string(),
                    server: server.name[prefix.len()..].to_string(),
                };
                servers
                    .entry(server.name.clone())
                    .or_insert(server.with_source(source));
            }
        }
    }
    let project_disabled = project_config::cross_project_disables(claude_json.as_ref(), reads);

    // Carry the disabled state rather than dropping the server: a server the
    // user can re-enable is information worth reporting. The backend excludes
    // disabled servers from server_count / tool_count / grand_total_tokens.
    for name in disabled_names.into_iter().chain(project_disabled) {
        // `/mcp` names a plugin server `plugin:<plugin>:<server>`; its row here is
        // `plugin_<plugin>_<server>`.
        let name = match name.strip_prefix("plugin:") {
            Some(rest) => format!("plugin_{}", rest.replacen(':', "_", 1)),
            None => name,
        };
        if let Some(server) = servers.get_mut(&name) {
            server.disabled = true;
        }
    }

    servers.into_values().collect()
}

/// Discover Codex MCP servers from `~/.codex/config.toml` `[mcp_servers.*]`,
/// then the servers of each plugin enabled in `[plugins]` whose cached
/// manifest declares them; an explicit server of the same name wins.
pub(super) fn discover_codex(home: &Path, reads: &ProjectReads) -> Vec<ConfiguredServer> {
    let codex_dir = home.join(".codex");
    let path = codex_dir.join("config.toml");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(document) = text.parse::<toml_edit::DocumentMut>() else {
        return Vec::new();
    };
    let mut servers: BTreeMap<String, ConfiguredServer> = BTreeMap::new();
    let table = document.get("mcp_servers").and_then(|item| item.as_table());
    for (name, item) in table.into_iter().flat_map(|table| table.iter()) {
        // Re-serialize the per-server sub-table to JSON via toml->json so the
        // normalizer can share Claude Code's value-shape logic.
        let Some(value) = toml_item_to_json(item) else {
            continue;
        };
        if let Some(server) = normalize_codex_server(name, &value, Some(&codex_dir)) {
            servers.insert(name.to_string(), server);
        }
    }
    let plugins = document.get("plugins").and_then(|item| item.as_table());
    for (id, plugin) in plugins.into_iter().flat_map(|table| table.iter()) {
        let enabled = plugin
            .get("enabled")
            .and_then(toml_edit::Item::as_value)
            .and_then(toml_edit::Value::as_bool);
        let Some((name, marketplace)) = id.split_once('@').filter(|_| enabled == Some(true)) else {
            continue;
        };
        let cached = codex_dir.join("plugins").join("cache").join(marketplace);
        let Some((file, root)) = codex_plugin_declaration(&cached.join(name), reads) else {
            continue;
        };
        for server in plugin_servers(&file, &root, "", normalize_codex_server, reads) {
            let source = ServerSource::Plugin {
                plugin: name.to_string(),
                server: server.name.clone(),
            };
            servers
                .entry(server.name.clone())
                .or_insert(server.with_source(source));
        }
    }
    servers.into_values().collect()
}

pub(super) fn discover_codex_capabilities(home: &Path) -> Vec<McpCapabilityInput> {
    let path = home.join(".codex").join("config.toml");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(document) = text.parse::<toml_edit::DocumentMut>() else {
        return Vec::new();
    };
    let Some(plugins) = document.get("plugins").and_then(|item| item.as_table()) else {
        return Vec::new();
    };
    let known = [
        (
            "chrome@openai-bundled",
            "browser.chrome",
            "chrome@openai-bundled",
        ),
        (
            "browser@openai-bundled",
            "browser.in_app",
            "browser@openai-bundled",
        ),
        (
            "computer-use@openai-bundled",
            "computer.use",
            "computer-use@openai-bundled",
        ),
    ];
    let mut capabilities = Vec::new();
    for (plugin_key, capability_id, raw_origin) in known {
        let Some(plugin) = plugins.get(plugin_key) else {
            continue;
        };
        let enabled = plugin
            .get("enabled")
            .and_then(toml_edit::Item::as_value)
            .and_then(toml_edit::Value::as_bool);
        let availability_state = match enabled {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        };
        capabilities.push(McpCapabilityInput {
            capability_id: capability_id.to_string(),
            raw_origin: raw_origin.to_string(),
            availability_state: availability_state.to_string(),
            evidence_source: "agent_config".to_string(),
        });
    }
    capabilities
}

pub(super) fn discover_capabilities(
    home: &Path,
    source: SnapshotSource,
) -> Vec<McpCapabilityInput> {
    match source {
        SnapshotSource::Codex => discover_codex_capabilities(home),
        SnapshotSource::ClaudeCode | SnapshotSource::Pi => Vec::new(),
    }
}

/// Convert a `toml_edit` item into a `serde_json::Value` for the shared
/// normalizer. Only the scalar/array shapes the MCP config uses are needed.
fn toml_item_to_json(item: &toml_edit::Item) -> Option<Value> {
    let table = item.as_table_like()?;
    let mut map = Map::new();
    for (key, value) in table.iter() {
        if let Some(converted) = toml_value_to_json(value) {
            map.insert(key.to_string(), converted);
        }
    }
    Some(Value::Object(map))
}

fn toml_value_to_json(item: &toml_edit::Item) -> Option<Value> {
    if let Some(value) = item.as_value() {
        return toml_edit_value_to_json(value);
    }
    None
}

fn toml_edit_value_to_json(value: &toml_edit::Value) -> Option<Value> {
    match value {
        toml_edit::Value::String(s) => Some(Value::String(s.value().clone())),
        toml_edit::Value::Integer(i) => Some(json!(i.value())),
        toml_edit::Value::Boolean(b) => Some(Value::Bool(*b.value())),
        toml_edit::Value::Float(f) => Some(json!(f.value())),
        toml_edit::Value::Array(array) => Some(Value::Array(
            array.iter().filter_map(toml_edit_value_to_json).collect(),
        )),
        toml_edit::Value::InlineTable(table) => {
            let mut map = Map::new();
            for (key, value) in table.iter() {
                if let Some(converted) = toml_edit_value_to_json(value) {
                    map.insert(key.to_string(), converted);
                }
            }
            Some(Value::Object(map))
        }
        // Inline datetimes are not part of MCP server config; skip.
        toml_edit::Value::Datetime(_) => None,
    }
}

/// Discover `source`'s servers, then veto the Claude Code servers its
/// managed and deny policy blocks (read from `managed_dir`), so they
/// are reported disabled and never started. Project config is read through
/// `reads`, once per path.
pub(super) fn discover_servers_in(
    home: &Path,
    source: SnapshotSource,
    managed_dir: Option<&Path>,
    reads: &ProjectReads,
) -> Vec<ConfiguredServer> {
    match source {
        SnapshotSource::ClaudeCode => {
            let mut servers = discover_claude_code(home, reads);
            let user_settings: Vec<Value> = claude_settings_paths(home)
                .iter()
                .filter_map(|path| load_json(path))
                .collect();
            managed_policy::apply_claude_policy(&mut servers, &user_settings, managed_dir, reads);
            servers
        }
        SnapshotSource::Codex => discover_codex(home, reads),
        SnapshotSource::Pi => Vec::new(),
    }
}
