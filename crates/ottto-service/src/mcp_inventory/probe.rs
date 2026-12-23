//! Start one stdio MCP server and read its tool list through the JSON-RPC handshake.

#[cfg(unix)]
use super::project_config;
use super::{McpToolInput, HANDSHAKE_TIMEOUT, MCP_PROTOCOL_VERSION};
use crate::command_env::SpawnEnv;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
#[cfg(any(not(unix), test))]
use std::process::Child;
use std::process::Command;
#[cfg(not(unix))]
use std::process::Stdio;
#[cfg(not(unix))]
use std::sync::mpsc;
#[cfg(unix)]
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// stdio MCP handshake
// ---------------------------------------------------------------------------

impl SpawnEnv {
    /// Resolve `command` to an absolute path against the launchd-safe search dirs
    /// (so `npx`/`uvx`/`node` are found) and apply `PATH` + provider env to the
    /// child (so the launched server and its own subprocesses resolve too).
    /// The working directory to spawn a server in, or `None` to inherit.
    ///
    /// An absolute `cwd` is used as-is. A relative one resolves against the
    /// directory of the config that declared the server, matching how the agent
    /// itself reads it. A path that does not exist after resolution is ignored
    /// rather than failing the spawn — the server may still start fine from the
    /// default directory, and a broken `cwd` should not turn into a phantom
    /// "unreachable" row.
    pub(super) fn resolve_cwd(cwd: Option<&str>, config_dir: Option<&Path>) -> Option<PathBuf> {
        let raw = cwd?.trim();
        if raw.is_empty() {
            return None;
        }
        let candidate = Path::new(raw);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            config_dir?.join(candidate)
        };
        resolved.is_dir().then_some(resolved)
    }

    /// Spawn a server with the working directory and environment block its own
    /// config declares.
    ///
    /// A server whose config sets `cwd` (and often a matching `env`) resolves
    /// its entrypoint relative to that directory. Spawning it from the daemon's
    /// cwd instead makes it fail to start, and the harvest then reports it
    /// `reachable = false` with zero tools — indistinguishable on the wire from
    /// a server that genuinely exposes nothing, and the UI turns it into a
    /// "fix or remove unreachable servers" recommendation for a server that is
    /// perfectly healthy under Claude Code.
    ///
    /// Per-server env is applied AFTER the provider block so a server can set
    /// its own value for a key the daemon also sets; PATH stays daemon-owned so
    /// a config cannot redirect which executable is resolved.
    pub(super) fn command_in(
        &self,
        command: &str,
        args: &[String],
        cwd: Option<&str>,
        config_dir: Option<&Path>,
        server_env: &BTreeMap<String, String>,
    ) -> Command {
        let program = crate::command_env::executable_path(command)
            .map(PathBuf::into_os_string)
            .unwrap_or_else(|| OsString::from(command));
        let mut cmd = Command::new(program);
        cmd.args(args);
        if let Some(path) = self.path.as_ref() {
            cmd.env("PATH", path);
        }
        for (key, value) in &self.provider {
            cmd.env(key, value);
        }
        for (key, value) in server_env {
            if key != "PATH" {
                cmd.env(key, value);
            }
        }
        // Resolve a RELATIVE cwd against the directory that declared the
        // server, never against the daemon's own. `cwd: "."` is the common
        // shape and it passes `is_dir()` unconditionally, so the previous code
        // silently set the daemon's working directory (`/` under launchd); the
        // server then could not find its project and the harvest reported it
        // unreachable with zero tools — indistinguishable on the wire from a
        // server that genuinely exposes nothing.
        if let Some(dir) = Self::resolve_cwd(cwd, config_dir) {
            cmd.current_dir(dir);
        }
        cmd
    }
}

/// What one stdio probe returns: the tool definitions and the length of the
/// server's `initialize` instructions.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ProbeOutput {
    pub(super) tools: Vec<McpToolInput>,
    pub(super) instructions_chars: Option<u32>,
}

/// Run `initialize` + `tools/list` against a stdio MCP server and return its
/// tool definitions. The non-Unix fallback retains the threaded handshake.
/// Unix uses the existing server worker and explicit child/pipe ownership below.
#[cfg(not(unix))]
pub(super) fn harvest_stdio(
    command: &str,
    args: &[String],
    env: &SpawnEnv,
    cwd: Option<&str>,
    config_dir: Option<&Path>,
    server_env: &BTreeMap<String, String>,
    claude_login: Option<&ottto_core::ClaudeConfigDirSlot>,
) -> Result<ProbeOutput> {
    let mut command = env.command_in(command, args, cwd, config_dir, server_env);
    if let Some(login) = claude_login {
        crate::claude_spawn_gate::pin_claude_login(&mut command, login);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| anyhow!("spawn mcp server failed: {error}"))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("mcp server stdin unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("mcp server stdout unavailable"))?;

    let (tx, rx) = mpsc::channel::<Result<ProbeOutput>>();
    // The handshake runs on its own thread so the read loop can be abandoned on
    // timeout without blocking the sync thread. The thread owns stdin/stdout and
    // drops them when it returns, closing the pipes.
    std::thread::Builder::new()
        .name("ottto-mcp-handshake".to_string())
        .spawn(move || {
            let mut stdin = stdin;
            let mut reader = BufReader::new(stdout);
            let _ = tx.send(run_stdio_handshake(&mut stdin, &mut reader));
        })
        .map_err(|error| anyhow!("spawn mcp handshake thread failed: {error}"))?;

    match rx.recv_timeout(HANDSHAKE_TIMEOUT) {
        Ok(result) => {
            reap_unless_refreshing(child, claude_login);
            result
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // Kill the child; the detached handshake thread unblocks on the
            // closed pipe and exits, then its send fails silently.
            reap_unless_refreshing(child, claude_login);
            Err(anyhow!("mcp handshake timed out"))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            reap_unless_refreshing(child, claude_login);
            Err(anyhow!("mcp handshake thread ended unexpectedly"))
        }
    }
}

#[cfg(unix)]
#[derive(Debug)]
pub(super) struct McpProbeDeferred(crate::claude_spawn_gate::ClaudeSpawnRefusal);

#[cfg(unix)]
impl std::fmt::Display for McpProbeDeferred {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "mcp probe deferred: {}", self.0.code())
    }
}

#[cfg(unix)]
impl std::error::Error for McpProbeDeferred {}

#[cfg(unix)]
pub(super) fn harvest_stdio(
    command: &str,
    args: &[String],
    env: &SpawnEnv,
    cwd: Option<&str>,
    config_dir: Option<&Path>,
    server_env: &BTreeMap<String, String>,
    claude_login: Option<&ottto_core::ClaudeConfigDirSlot>,
) -> Result<ProbeOutput> {
    harvest_stdio_bounded(
        command,
        args,
        env,
        cwd,
        config_dir,
        server_env,
        claude_login,
        HANDSHAKE_TIMEOUT,
    )
}

#[cfg(unix)]
#[expect(clippy::too_many_arguments, reason = "8 args; no options struct yet")]
pub(super) fn harvest_stdio_bounded(
    command: &str,
    args: &[String],
    env: &SpawnEnv,
    cwd: Option<&str>,
    config_dir: Option<&Path>,
    server_env: &BTreeMap<String, String>,
    claude_login: Option<&ottto_core::ClaudeConfigDirSlot>,
    timeout: Duration,
) -> Result<ProbeOutput> {
    use crate::claude_spawn_gate::probe::{ChildProbe, Origin, Reader, StartError, Writer};
    let started = Instant::now();
    let deadline = started + timeout.min(HANDSHAKE_TIMEOUT);
    let command = env.command_in(command, args, cwd, config_dir, server_env);
    let mut child = ChildProbe::spawn(command, claude_login, Origin::McpInventory, deadline)
        .map_err(|error| match error {
            StartError::Refused(refusal) => anyhow::Error::new(McpProbeDeferred(refusal)),
            StartError::Io(error) => anyhow!("spawn mcp server failed: {error}"),
        })?;
    // Borrow both endpoints from the guard. On every failure the same child
    // and pipes remain available to the prestarted refresh-safe cleanup owner.
    let (stdin, stdout) = child.stdin_stdout();
    let result = run_stdio_handshake(
        &mut Writer(stdin, deadline),
        &mut BufReader::new(Reader(stdout, deadline)),
    );
    let timed_out = Instant::now() >= deadline;
    child.finish(deadline);
    // A Claude Code server may contact Anthropic while starting (at least
    // zero requests); other servers are not provider calls.
    if let Some(login) = claude_login {
        use crate::provider_calls::{CallKind, CallResult, Provider, ProviderCall, Trigger};
        crate::provider_calls::record(ProviderCall::subprocess(
            Provider::Anthropic,
            CallKind::ClaudeMcpInventoryProbe,
            crate::provider_calls::trigger_or(Trigger::Schedule),
            project_config::claude_account_hash(login).as_deref(),
            match (&result, timed_out) {
                (_, true) => CallResult::Timeout,
                (Ok(_), false) => CallResult::Ok,
                (Err(_), false) => CallResult::Error("handshake_error"),
            },
            started.elapsed(),
            0,
        ));
    }
    if timed_out {
        Err(anyhow!("mcp handshake timed out"))
    } else {
        result
    }
}

#[cfg(any(not(unix), test))]
fn reap_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Stop a probed server. A Claude Code server is stopped through the shared
/// `claude_spawn_gate::stop_claude_child`, which never kills it while that
/// could cut its login's token refresh short.
#[cfg(any(not(unix), test))]
pub(super) fn reap_unless_refreshing(
    mut child: Child,
    claude_login: Option<&ottto_core::ClaudeConfigDirSlot>,
) {
    match claude_login {
        Some(login) => {
            crate::claude_spawn_gate::stop_claude_child(child, login, "mcp_inventory");
        }
        None => reap_child(&mut child),
    }
}

/// The Claude login a stdio MCP server uses when the server is Claude Code
/// itself (`claude mcp serve`, or the `@anthropic-ai/claude-code` package
/// through a launcher such as `npx`). Claude Code may refresh that login as
/// it starts. `CLAUDE_CONFIG_DIR` resolves as the child sees it: the server's
/// own env, then the provider env, then the daemon's. `Err` when it is not an
/// absolute, valid config dir (fail closed: not probed).
pub(super) fn claude_login_of_server(
    command: &str,
    args: &[String],
    server_env: &BTreeMap<String, String>,
    provider_env: &BTreeMap<String, OsString>,
) -> Option<std::result::Result<ottto_core::ClaudeConfigDirSlot, ()>> {
    let is_claude = Path::new(command)
        .file_name()
        .is_some_and(|name| name == "claude")
        || args
            .iter()
            .any(|arg| arg.contains("@anthropic-ai/claude-code"));
    if !is_claude {
        return None;
    }
    let config_dir = server_env
        .get("CLAUDE_CONFIG_DIR")
        .cloned()
        .or_else(|| {
            provider_env
                .get("CLAUDE_CONFIG_DIR")
                .map(|value| value.to_string_lossy().into_owned())
        })
        .or_else(|| std::env::var("CLAUDE_CONFIG_DIR").ok());
    Some(match config_dir.filter(|dir| !dir.is_empty()) {
        None => Ok(ottto_core::ClaudeConfigDirSlot::Default),
        // A relative dir resolves against the server's working directory,
        // not the daemon's: its login cannot be checked here.
        Some(dir) if !Path::new(&dir).is_absolute() => Err(()),
        Some(dir) => ottto_core::ClaudeConfigDirSlot::registered(dir).map_err(|_| ()),
    })
}

/// Drive the JSON-RPC handshake over the child's stdio pipes.
///
/// Sends `initialize`, then the `notifications/initialized` notification, then
/// `tools/list`, reading newline-delimited JSON-RPC responses and matching them
/// by request id. Tolerates interleaved server-initiated messages.
fn run_stdio_handshake(stdin: &mut impl Write, reader: &mut impl BufRead) -> Result<ProbeOutput> {
    write_message(stdin, &initialize_request())?;
    let initialized = read_response(reader, 1)?;

    write_message(stdin, &initialized_notification())?;
    write_message(stdin, &tools_list_request())?;
    let response = read_response(reader, 2)?;

    Ok(ProbeOutput {
        tools: parse_tools(&response),
        instructions_chars: instructions_chars(&initialized),
    })
}

/// Character length of an `initialize` result's `instructions`, if any.
pub(super) fn instructions_chars(response: &Value) -> Option<u32> {
    let instructions = response
        .get("result")
        .and_then(|result| result.get("instructions"))
        .and_then(Value::as_str)?;
    Some(u32::try_from(instructions.chars().count()).unwrap_or(u32::MAX))
}

pub(super) fn initialize_request() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "ottto-service", "version": env!("CARGO_PKG_VERSION") }
        }
    })
}

pub(super) fn initialized_notification() -> Value {
    json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
}

pub(super) fn tools_list_request() -> Value {
    json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })
}

fn write_message(stdin: &mut impl Write, message: &Value) -> Result<()> {
    let mut line =
        serde_json::to_vec(message).map_err(|error| anyhow!("encode failed: {error}"))?;
    line.push(b'\n');
    stdin
        .write_all(&line)
        .map_err(|error| anyhow!("write to mcp server failed: {error}"))?;
    stdin
        .flush()
        .map_err(|error| anyhow!("flush to mcp server failed: {error}"))?;
    Ok(())
}

/// Read newline-delimited JSON-RPC messages until one carries the expected
/// `id`. Notifications and unrelated ids are skipped; an error response for the
/// matched id surfaces as an error.
//
// TODO(mcp-line-cap): `read_line` is unbounded, so a pathological server could
// buffer one giant line into the heap. Unix pipe reads/writes obey the handshake
// deadline, but active response allocation and parsing cost remain unbounded.
// A raw-byte policy is a separate decision; do not silently truncate a response.
fn read_response(reader: &mut impl BufRead, expected_id: i64) -> Result<Value> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .map_err(|error| anyhow!("read from mcp server failed: {error}"))?;
        if read == 0 {
            return Err(anyhow!("mcp server closed before responding"));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(trimmed) else {
            // Non-JSON banner lines from a misbehaving server are skipped.
            continue;
        };
        if message.get("id").and_then(Value::as_i64) != Some(expected_id) {
            continue;
        }
        if let Some(error) = message.get("error") {
            let code = error
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            return Err(anyhow!("mcp server returned error (code {code})"));
        }
        return Ok(message);
    }
}

/// Extract `{name, description, input_schema}` from a `tools/list` response,
/// matching the backend's `McpToolInput` shape.
pub(super) fn parse_tools(response: &Value) -> Vec<McpToolInput> {
    response
        .get("result")
        .and_then(|result| result.get("tools"))
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .map(|tool| McpToolInput {
                    name: tool
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    description: tool
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    input_schema: tool
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    always_load: tool
                        .get("_meta")
                        .and_then(|meta| meta.get("anthropic/alwaysLoad"))
                        .and_then(Value::as_bool)
                        == Some(true),
                })
                .collect()
        })
        .unwrap_or_default()
}
