//! Claude Code `/context` footprint harvest.
//!
//! This is a low-cadence, per-workspace collector for the static context
//! footprint Claude Code reports from `/context`: category totals plus memory
//! files, skills, custom agents, and MCP tool token costs. Every MCP tool row
//! the parser admits is kept, with no row limit; MCP servers load only in the
//! one sampled workspace per cycle, the most recent one the user trusted. A
//! workspace the user trusted in Claude Code is read inside it, as before, its
//! own settings and hooks included; in the sampled run its `.mcp.json`
//! servers start without the per-server prompt an interactive session shows.
//! Any other workspace is read from one fixed, empty folder with the
//! workspace added (`--add-dir`), hooks off and no MCP servers, so its own
//! settings, hooks and helper commands do not run; hooks the organization
//! manages (managed settings, or plugins it force-enables) can still run
//! there, as in any Claude Code session.
//! It is intentionally separate from
//! `AgentContextStatus`/`context_live`, which reflects active session load from
//! statusLine `context_window`.

mod folder_trust;
mod memory_inventory;
mod pass_account;
#[cfg(unix)]
pub(crate) use folder_trust::read_regular;
use folder_trust::{ClaudeFolderTrust, TrustedFolder, WorkspaceFolder};
pub(crate) use memory_inventory::task_worker;
pub(crate) use memory_inventory::{
    checked_home_label, end_passes as end_memory_inventory_passes,
    erase_record as erase_memory_inventory_record,
    fence_for_uninstall as fence_memory_inventory_for_uninstall,
    forget_root as forget_memory_inventory_root, open_regular, plain_text, sha256_hex_shape,
    volume_is_local,
};
pub(crate) use pass_account::{utc_day_of_unix, PassAccount, UtcDay};

use crate::command_env::SpawnEnv;
use crate::composition_kinds::names::{without_ids, OTHER_CONNECTOR};
use crate::context_file_counts::{load_or_create_salt, measure_file, FileCounts};
use crate::instruction_inventory::{
    build_instruction_inventory, default_login_claude_mode, InstructionInventory, InventoryPaths,
};
use crate::local_resource_diagnostics::StageWindow;
use crate::locked_state_dir::{write_json_atomic, JsonCacheKind};
use crate::snapshot_client::{
    load_snapshot_device_credentials, ActivityHintResponse, RelayTokenAuthorizationRejected,
    SnapshotApiClient,
};
use crate::snapshots::line_delivery::{
    DeliveryEnd, DeliveryMode, FileView, LineObserver, PhysicalLine, Want,
};
use crate::snapshots::{SnapshotSource, SnapshotUploadPolicy};
use crate::transcript_acquisition::FileObject;
use crate::upload_policy::owner_names::{self, in_path};
use crate::upload_policy::{
    filter_footprint, harvest_allowed, leave_out_ids, FootprintRules, NamesWithheld,
};
use anyhow::{anyhow, Result};
use ottto_core::{compiled_release_version, default_support_dir, LocalDeviceBinding};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const CONTEXT_FOOTPRINT_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const CONTEXT_COMMAND_TIMEOUT_SECS: u64 = 25;
const CONTEXT_MCP_COMMAND_TIMEOUT_SECS: u64 = 120;
const CONTEXT_COMMAND_TIMEOUT: Duration = Duration::from_secs(CONTEXT_COMMAND_TIMEOUT_SECS);
const CONTEXT_MCP_COMMAND_TIMEOUT: Duration = Duration::from_secs(CONTEXT_MCP_COMMAND_TIMEOUT_SECS);
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
const GIT_STDOUT_MAX_BYTES: usize = 1024 * 1024;
const CONTEXT_MAX_STALENESS_SECS: i64 = 7 * 24 * 60 * 60;
const RECENT_WORKSPACE_WINDOW: Duration = Duration::from_secs(14 * 24 * 60 * 60);
const MAX_WORKSPACES_PER_CYCLE: usize = 12;
/// How one workspace's `/context` read runs. Print mode never asks whether
/// to trust a folder, so the daemon follows the answer the user gave in
/// Claude Code itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContextRoute {
    /// The user trusted the folder in Claude Code: the read runs inside it,
    /// exactly as before, its hooks included, as in the user's own sessions
    /// there.
    Workspace,
    /// Never trusted (or not decidable): the read runs in the fixed empty
    /// folder with the workspace added and the project's hooks off.
    EmptyFolder,
}

impl ContextRoute {
    fn of(trusted: Option<&TrustedFolder>) -> Self {
        if trusted.is_some() {
            Self::Workspace
        } else {
            Self::EmptyFolder
        }
    }

    /// Marks each capture with how it was read, so the server can tell
    /// empty-folder captures from in-workspace ones.
    fn counter_source(self) -> &'static str {
        match self {
            Self::Workspace => "claude_code_context_v1",
            Self::EmptyFolder => "claude_code_context_add_dir_v1",
        }
    }
}

// One MCP-enabled capture may use its full cold-start allowance while every
// other workspace uses the existing strict allowance. Thirty seconds covers
// bounded git identity checks and uploads without pretending all 12 commands
// still fit inside the old five-minute budget.
const CONTEXT_CYCLE_BUDGET: Duration = Duration::from_secs(
    CONTEXT_MCP_COMMAND_TIMEOUT_SECS
        + ((MAX_WORKSPACES_PER_CYCLE as u64 - 1) * CONTEXT_COMMAND_TIMEOUT_SECS)
        + 30,
);

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct ContextFootprintCategoryInput {
    pub(crate) name: String,
    pub(crate) tokens: u64,
    pub(crate) pct: f64,
    pub(crate) loading_mode: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct ContextFootprintItemInput {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) o200k_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) origin: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) relative_path: Option<String>,
    pub(crate) loading_mode: String,
    #[serde(flatten)]
    pub(crate) file_counts: FileCounts,
    // Preserve the original /context path only until measurement. Never upload it.
    #[serde(skip)]
    pub(crate) local_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct ContextFootprintMcpToolInput {
    pub(crate) name: String,
    pub(crate) server: String,
    pub(crate) tokens: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CodexSkillBudgetSource {
    ContextWindow,
    Config,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub(crate) struct CodexSkillListInput {
    /// Approximate Codex cost of skill rows and any omission marker.
    pub(crate) approx_tokens: u64,
    pub(crate) budget_tokens: u64,
    pub(crate) budget_source: CodexSkillBudgetSource,
    /// Lower bound from explicit omission markers.
    pub(crate) omitted_skills: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) o200k_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(crate) struct ContextFootprintIngestRequest {
    pub(crate) agent_source: String,
    pub(crate) machine_id: String,
    pub(crate) workspace_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) workspace_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) workspace_label_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) repository_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) repository_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) repository_label_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) repository_identity_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) workspace_kind: Option<String>,
    pub(crate) config_hash: String,
    pub(crate) captured_at: String,
    pub(crate) collector_version: String,
    pub(crate) counter_source: String,
    pub(crate) model: String,
    pub(crate) used_tokens: u64,
    pub(crate) context_window_tokens: u64,
    pub(crate) pct_context: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) free_space_tokens: Option<u64>,
    pub(crate) categories: Vec<ContextFootprintCategoryInput>,
    pub(crate) memory_files: Vec<ContextFootprintItemInput>,
    pub(crate) skills: Vec<ContextFootprintItemInput>,
    pub(crate) custom_agents: Vec<ContextFootprintItemInput>,
    pub(crate) mcp_tools: Vec<ContextFootprintMcpToolInput>,
    /// Claude Code only; see `instruction_inventory`. Absent means unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) instruction_inventory: Option<InstructionInventory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) codex_skill_list: Option<CodexSkillListInput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) names_withheld: Option<NamesWithheld>,
    #[serde(flatten)]
    pub(crate) codex_login: Option<crate::codex_prelude_footprint::LoginFacts>,
}

#[derive(Debug, Clone, PartialEq)]
struct ParsedContextFootprint {
    model: String,
    used_tokens: u64,
    context_window_tokens: u64,
    pct_context: f64,
    free_space_tokens: Option<u64>,
    categories: Vec<ContextFootprintCategoryInput>,
    memory_files: Vec<ContextFootprintItemInput>,
    skills: Vec<ContextFootprintItemInput>,
    custom_agents: Vec<ContextFootprintItemInput>,
    mcp_tools: Vec<ContextFootprintMcpToolInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspaceCandidate {
    path: PathBuf,
    last_seen: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepositoryIdentity {
    pub(crate) repository_hash: Option<String>,
    pub(crate) repository_label: Option<String>,
    pub(crate) repository_label_source: Option<String>,
    pub(crate) repository_identity_source: Option<String>,
    pub(crate) workspace_kind: Option<String>,
}

impl RepositoryIdentity {
    pub(crate) fn is_repository(&self) -> bool {
        self.repository_hash.is_some()
    }

    /// Whether a repository can be kept with the name it has here. Without the
    /// source of a name nobody could look for one.
    pub(crate) fn has_its_name(&self) -> bool {
        self.is_repository() && self.repository_label_source.is_some()
    }

    /// A saved identity as it goes out.
    pub(crate) fn with_home_label(mut self) -> Self {
        let hash = self.repository_hash.as_deref();
        self.repository_label = owner_names::saved_name(self.repository_label.take(), hash);
        self
    }
}

impl SpawnEnv {
    fn claude_command(&self) -> Result<Command> {
        let Some(program) = crate::command_env::executable_path("claude") else {
            return Err(anyhow!("Claude Code CLI was not found"));
        };
        let mut command = Command::new(program);
        if let Some(path) = self.path.as_ref() {
            command.env("PATH", path);
        }
        for (key, value) in &self.provider {
            command.env(key, value);
        }
        Ok(command)
    }
}

/// The quiet window refused a `/context` run: the default login is within 15
/// minutes of its access token's expiry (or expired) and not yet refreshed.
#[derive(Debug)]
struct ClaudeContextRefused(crate::claude_spawn_gate::ClaudeSpawnRefusal);

impl std::fmt::Display for ClaudeContextRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Claude Code /context was not started: {}",
            self.0.code()
        )
    }
}

impl std::error::Error for ClaudeContextRefused {}

/// The trusted read's only additions: the OpenTelemetry exporters off, as for
/// Verify's run. Nothing here changes what `/context` counts.
const CONTEXT_TRUSTED_SETTINGS: &str = r#"{"env":{"OTEL_LOGS_EXPORTER":"none","OTEL_TRACES_EXPORTER":"none","OTEL_METRICS_EXPORTER":"none"}}"#;

/// Hooks off, and the OpenTelemetry exporters off as for Verify's run.
const CONTEXT_PROBE_SETTINGS: &str = r#"{"disableAllHooks":true,"env":{"OTEL_LOGS_EXPORTER":"none","OTEL_TRACES_EXPORTER":"none","OTEL_METRICS_EXPORTER":"none"}}"#;

/// The fixed folder the `/context` read starts in was not safe to use: the
/// rest of the cycle's empty-folder reads are skipped, nothing is started.
#[derive(Debug)]
struct ClaudeContextFolderRefused(crate::claude_spawn_gate::FixedEmptyDirRefusal);

impl std::fmt::Display for ClaudeContextFolderRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Claude Code /context was not started: working folder {}",
            self.0.code()
        )
    }
}

impl std::error::Error for ClaudeContextFolderRefused {}

/// The folder refusal is logged once per daemon run, not every cycle.
static CONTEXT_FOLDER_REFUSAL_LOGGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A `/context` run whose process never started: not a provider call.
#[cfg(unix)]
#[derive(Debug)]
struct ClaudeContextNotStarted(&'static str);

#[cfg(unix)]
impl std::fmt::Display for ClaudeContextNotStarted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

#[cfg(unix)]
impl std::error::Error for ClaudeContextNotStarted {}

/// After a refusal the next cycle starts sooner, once the login is refreshed.
const CONTEXT_REFUSED_RETRY_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// One harvest cycle's outcome: how many workspaces the quiet window skipped.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ContextHarvestOutcome {
    refused: usize,
}

fn next_context_cycle_delay(refused: bool) -> Duration {
    if refused {
        CONTEXT_REFUSED_RETRY_INTERVAL
    } else {
        CONTEXT_FOOTPRINT_INTERVAL
    }
}

/// Workspaces come from `daemon`'s projection of snapshot sync's Claude reads.
pub fn spawn_context_footprint_sync(daemon: &crate::LocalDaemon) -> Result<()> {
    let home = crate::snapshot_sync::home_dir()?;
    let support_dir = default_support_dir();
    let projection = Arc::clone(&daemon.footprint_cwds);
    let codex_preludes = Arc::clone(&daemon.codex_preludes);
    let inputs = daemon.footprint_cwds.inputs();
    let task_daemon = daemon.clone();
    let task_home = home.clone();
    let mut harvest = move |[claude, codex]: [bool; 2]| {
        let _stage = StageWindow::begin("unknown", "offpass_context_footprint");
        let claude = claude.then(|| harvest_all_once(&home, &support_dir, &projection));
        // Codex session starts share this thread: no extra background job.
        if let Some(Err(error)) = codex.then(|| {
            crate::codex_prelude_footprint::harvest_once(&home, &support_dir, &codex_preludes)
        }) {
            eprintln!(
                "codex session start harvest skipped: {}",
                crate::snapshot_sync::safe_error(&error)
            );
        }
        claude.unwrap_or(Ok(ContextHarvestOutcome::default()))
    };
    std::thread::Builder::new()
        .name("ottto-context-footprint-sync".to_string())
        .spawn(move || {
            let mut schedule = ContextSchedule::default();
            loop {
                if context_cycle(&inputs, &mut schedule, &mut harvest) {
                    task_worker::drain(&task_daemon, &task_home, &default_support_dir());
                }
            }
        })
        .map_err(|error| anyhow!("spawn context footprint sync: {error}"))?;
    Ok(())
}

/// Sources harvested so far, and when their next cadence harvest is due.
#[derive(Debug, Default)]
struct ContextSchedule {
    harvested: [bool; 2],
    due: Option<Instant>,
}

/// Sleeps until the cadence harvests every source seen so far, or a new source's
/// first inputs arrive: that one is harvested alone. Either way the next
/// cadence is due one delay after this harvest.
fn context_cycle(
    inputs: &FootprintInputs,
    schedule: &mut ContextSchedule,
    harvest: &mut impl FnMut([bool; 2]) -> Result<ContextHarvestOutcome>,
) -> bool {
    let new = |arrived: &[bool; 2]| -> [bool; 2] {
        std::array::from_fn(|i| arrived[i] && !schedule.harvested[i])
    };
    let wait = schedule.due.map_or(Duration::MAX, |due| {
        due.saturating_duration_since(Instant::now())
    });
    let arrived = inputs.0.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut ready, _) = inputs
        .1
        .wait_timeout_while(arrived, wait, |(arrived, tasks)| {
            !*tasks && new(arrived) == [false; 2]
        })
        .unwrap_or_else(PoisonError::into_inner);
    if std::mem::take(&mut ready.1) {
        return true;
    }
    let first = new(&ready.0);
    drop(ready);
    let first = (first != [false; 2]).then_some(first);
    let sources = first.unwrap_or(schedule.harvested);
    let refused = match harvest(sources) {
        Ok(outcome) => outcome.refused > 0,
        Err(error) => {
            eprintln!(
                "context footprint harvest skipped: {}",
                crate::snapshot_sync::safe_error(&error)
            );
            error
                .downcast_ref::<ContextHarvestFailed>()
                .is_some_and(|failed| failed.refused > 0)
        }
    };
    schedule.due = Some(Instant::now() + next_context_cycle_delay(refused));
    schedule.harvested = std::array::from_fn(|i| schedule.harvested[i] || sources[i]);
    false
}

/// Set per source (Claude, Codex) by its first snapshot-sync delivery a harvest
/// can use. A separate task signal never starts a workspace harvest.
#[derive(Debug, Default)]
pub(crate) struct FootprintInputs(Mutex<([bool; 2], bool)>, std::sync::Condvar);

impl FootprintInputs {
    pub(crate) const CLAUDE: usize = 0;
    pub(crate) const CODEX: usize = 1;
    pub(crate) fn deliver(&self, source: usize) {
        let mut arrived = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !std::mem::replace(&mut arrived.0[source], true) {
            self.1.notify_all();
        }
    }
}

fn harvest_all_once(
    home: &Path,
    support_dir: &Path,
    projection: &CwdProjection,
) -> Result<ContextHarvestOutcome> {
    if local_harvest_disabled(support_dir) {
        return Ok(ContextHarvestOutcome::default());
    }
    let (device, device_secret) = load_snapshot_device_credentials()?;
    if !crate::snapshot_sync::enabled_snapshot_sources(&device)
        .into_iter()
        .any(|source| matches!(source, SnapshotSource::ClaudeCode))
    {
        return Ok(ContextHarvestOutcome::default());
    }
    let Some(machine_id) = crate::snapshot_sync::snapshot_machine_id(&device)? else {
        return Err(anyhow!("machine identity is missing"));
    };
    let api_base_url = crate::snapshot_sync::snapshot_api_base_url()?;
    let client = SnapshotApiClient::new(api_base_url.clone());
    harvest_source(
        &client,
        &device,
        &device_secret,
        &machine_id,
        &api_base_url,
        home,
        support_dir,
        projection,
    )
}

#[expect(clippy::too_many_arguments, reason = "8 args; no options struct yet")]
fn harvest_source(
    client: &SnapshotApiClient,
    device: &LocalDeviceBinding,
    device_secret: &str,
    machine_id: &str,
    api_base_url: &str,
    home: &Path,
    support_dir: &Path,
    projection: &CwdProjection,
) -> Result<ContextHarvestOutcome> {
    let relay_token =
        client.issue_relay_token(device, device_secret, SnapshotSource::ClaudeCode)?;
    // Each upload mints its own token just before it posts, as the Codex path
    // does: the probes take tens of seconds, and another minter on this device
    // can rebind its machine id in that gap.
    let mint = || client.issue_relay_token(device, device_secret, SnapshotSource::ClaudeCode);
    let identity = destination_identity(device, machine_id, api_base_url);
    // Read once: the folders this account takes, and who must still be signed
    // in when each upload goes out.
    let account = PassAccount::begin(device, support_dir);
    let marker = org_disabled_marker_path(support_dir);
    let issued_at = std::time::SystemTime::now();
    let hint = crate::snapshot_sync::small_source_upload(SnapshotSource::ClaudeCode, || {
        client.get_activity_hint(&relay_token)
    });
    let Ok(hint) = hint else {
        eprintln!("context footprint waits for the settings: request failed");
        return Ok(ContextHarvestOutcome::default());
    };
    let account = account.not_before(hint.history_start_at);
    // The MCP tool-name catalog sees every Claude hint: an Off it
    // shows ends catalog consent.
    crate::mcp_inventory::tool_catalog::observe_hint(
        support_dir,
        SnapshotSource::ClaudeCode,
        device,
        &hint,
        issued_at,
    );
    if !harvest_allowed(
        &marker,
        &identity,
        Some(hint.context_footprint_harvest_enabled),
    ) {
        return Ok(ContextHarvestOutcome::default());
    }
    let rules = FootprintRules::for_pass(support_dir, &identity, Some(&hint));
    let harvested = harvest_recent_workspaces(
        client,
        &mint,
        support_dir,
        &identity,
        home,
        machine_id,
        rules,
        inventory_paths(Some(&hint)),
        projection,
        &account,
    );
    // The auto memory inventory needs a fresh hint (its contract gate).
    let eligible = || memory_inventory_may_run(&account, device, support_dir);
    let memory = memory_inventory::harvest(
        &memory_inventory::Pass {
            client,
            mint_relay_token: &mint,
            eligible: &eligible,
            support_dir,
            identity: &identity,
            home,
            machine_id,
            hint: &hint,
            policy: rules.policy,
            whole_history: account.takes_whole_history(),
        },
        projection,
        &account,
    );
    eprintln!("memory_inventory_metrics {memory}");
    harvested
}

/// Instruction paths leave the machine only when the hint explicitly sent
/// `workspace_labels_enabled: true` and names are allowed. Without a hint, or
/// without that field, the policy is unknown, so no inventory block is built.
fn inventory_paths(hint: Option<&ActivityHintResponse>) -> Option<InventoryPaths> {
    let hint = hint?;
    let explicit = hint.workspace_labels_explicit?;
    Some(
        if explicit && SnapshotUploadPolicy::from_hint(hint).names() {
            InventoryPaths::Collect
        } else {
            InventoryPaths::Withhold
        },
    )
}

#[expect(clippy::too_many_arguments, reason = "10 args; no options struct yet")]
fn harvest_recent_workspaces(
    client: &SnapshotApiClient,
    mint_relay_token: &dyn Fn() -> Result<String>,
    support_dir: &Path,
    identity: &str,
    home: &Path,
    machine_id: &str,
    rules: FootprintRules,
    inventory_paths: Option<InventoryPaths>,
    projection: &CwdProjection,
    account: &PassAccount,
) -> Result<ContextHarvestOutcome> {
    let mut path_scopes = 0;
    let (workspaces, left) =
        pass_workspaces(projection, SystemTime::now(), account, &mut path_scopes);
    if workspaces.is_empty() {
        eprintln!(
            "context_footprint_harvest_metrics discovered=0 uploaded=0 skipped=0 failed=0 rows_left_out=0 discovery_path_scopes={path_scopes} {} {}",
            account.log_fields("footprint", 0, left),
            projection.metrics()
        );
        return Ok(ContextHarvestOutcome::default());
    }

    let env = SpawnEnv::resolve();
    let salt = load_or_create_salt(support_dir);
    // One read of each Claude Code account file per cycle decides every
    // workspace. Without the slot registry only the default login's counts.
    let slot_config_dirs = ottto_core::FileClaudeConfigSlotSettingsStore::new(
        support_dir.join(ottto_core::CLAUDE_CONFIG_SLOT_SETTINGS_FILE_NAME),
    )
    .registered_config_dirs()
    .unwrap_or_else(|_| {
        eprintln!("context footprint trust: Claude slot registry unreadable, default login only");
        Vec::new()
    });
    let trust = ClaudeFolderTrust::load(home, &slot_config_dirs);
    if trust.files_skipped > 0 {
        eprintln!(
            "context footprint trust: skipped {} Claude Code account file(s)",
            trust.files_skipped
        );
    }
    let mut trusted_workspaces = 0usize;
    let mut empty_folder_workspaces = 0usize;
    let deadline = Instant::now() + CONTEXT_CYCLE_BUDGET;
    let mut uploaded = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut refused = 0usize;
    let mut managed_mcp_blocked = 0usize;
    let mut rows_left_out = 0usize;
    // Why the fixed working folder stopped this cycle, if it did.
    let mut probe_folder = "ok";
    // Whether this cycle's one run with MCP servers was already given out.
    let mut mcp_sampled = false;
    let managed_mcp = crate::mcp_inventory::claude_has_managed_mcp_config();
    // Once the account check has failed nothing more goes: no further folder
    // is read.
    for workspace in account.until_stopped(deadline, workspaces) {
        // Held open from before its trust was checked: the read starts in
        // exactly that directory.
        let trusted = trust.trusted_folder(&workspace.path);
        let route = ContextRoute::of(trusted.as_ref());
        // Discovery is sorted newest-first, so the sole MCP run goes to the
        // most recently active trusted workspace. An empty-folder read never
        // starts MCP servers: an added workspace could switch on an installed
        // plugin whose server would then start unattended.
        let include_mcp_servers = should_include_mcp_servers(route, mcp_sampled);
        mcp_sampled |= include_mcp_servers;
        if route == ContextRoute::EmptyFolder && probe_folder != "ok" {
            // The empty folder was refused earlier this cycle.
            continue;
        }
        match route {
            ContextRoute::Workspace => trusted_workspaces += 1,
            ContextRoute::EmptyFolder => empty_folder_workspaces += 1,
        }
        match build_request_for_workspace(
            &workspace.path,
            trusted.as_ref(),
            machine_id,
            &env,
            rules.policy,
            inventory_paths,
            ContextMcp {
                sample: include_mcp_servers,
                managed: managed_mcp,
            },
            home,
            support_dir,
            salt.as_ref(),
        ) {
            Ok(mut request) => {
                rows_left_out += leave_out_ids(&mut request, rules.policy);
                match upload_if_changed(
                    client,
                    mint_relay_token,
                    &|| account.may_send(support_dir, SnapshotSource::ClaudeCode),
                    support_dir,
                    identity,
                    &mut request,
                    rules,
                ) {
                    Ok(true) => uploaded += 1,
                    Ok(false) => skipped += 1,
                    Err(error) => {
                        failed += 1;
                        if let Some(rejected) =
                            error.downcast_ref::<RelayTokenAuthorizationRejected>()
                        {
                            eprintln!(
                                "context footprint upload unauthorized: HTTP {}",
                                rejected.status
                            );
                            continue;
                        }
                        eprintln!(
                            "context footprint upload skipped for workspace_hash={}: {}",
                            request.workspace_hash,
                            crate::snapshot_sync::safe_error(&error)
                        );
                    }
                }
            }
            Err(error) if error.downcast_ref::<ClaudeContextRefused>().is_some() => {
                refused += 1;
            }
            Err(error) if error.downcast_ref::<ContextManagedMcpBlocked>().is_some() => {
                failed += 1;
                managed_mcp_blocked += 1;
            }
            Err(error) if error.downcast_ref::<ClaudeContextFolderRefused>().is_some() => {
                if let Some(folder) = error.downcast_ref::<ClaudeContextFolderRefused>() {
                    probe_folder = folder.0.code();
                }
                if !CONTEXT_FOLDER_REFUSAL_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    eprintln!("context footprint empty-folder reads skipped this cycle: {error}");
                }
            }
            Err(error) => {
                failed += 1;
                eprintln!(
                    "context footprint harvest skipped for a workspace: {}",
                    crate::snapshot_sync::safe_error(&error)
                );
            }
        }
    }
    eprintln!(
        "context_footprint_harvest_metrics discovered={} uploaded={} skipped={} failed={} managed_mcp_blocked={} discovery_path_scopes={} probe_folder={} trust_files_read={} trust_files_missing={} trust_files_skipped={} trusted_workspaces={} empty_folder_workspaces={} rows_left_out={} {} {}",
        uploaded + skipped + failed,
        uploaded,
        skipped,
        failed,
        managed_mcp_blocked,
        path_scopes,
        probe_folder,
        trust.files_read,
        trust.files_missing,
        trust.files_skipped,
        trusted_workspaces,
        empty_folder_workspaces,
        rows_left_out,
        account.log_fields("footprint", uploaded, left),
        projection.metrics()
    );
    if failed > 0 && uploaded == 0 && skipped == 0 {
        return Err(anyhow::Error::new(ContextHarvestFailed { refused }));
    }
    Ok(ContextHarvestOutcome { refused })
}

/// The folders one pass reads: the most recently used ones, and only those
/// `account` takes. With them, how many folders in the list it does not take.
fn pass_workspaces(
    projection: &CwdProjection,
    now: SystemTime,
    account: &PassAccount,
    path_scopes: &mut usize,
) -> (Vec<WorkspaceCandidate>, usize) {
    let (cwds, left) = projection.recent_cwds_and_left(now, |day| account.takes(day));
    let mut workspaces = discover_workspaces(cwds, path_scopes, repository_scope);
    workspaces.truncate(MAX_WORKSPACES_PER_CYCLE);
    (workspaces, left)
}

/// Every workspace that ran failed. The pass's refusals still schedule the
/// sooner retry.
#[derive(Debug)]
struct ContextHarvestFailed {
    refused: usize,
}

impl std::fmt::Display for ContextHarvestFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("context footprint harvest failed for all workspaces")
    }
}

impl std::error::Error for ContextHarvestFailed {}

/// Only a read inside a trusted workspace may start MCP servers, and only the
/// first one of the cycle.
fn should_include_mcp_servers(route: ContextRoute, already_sampled: bool) -> bool {
    route == ContextRoute::Workspace && !already_sampled
}

#[derive(Clone, Copy, Default)]
struct ContextMcp {
    sample: bool,
    managed: bool,
}

#[derive(Debug)]
struct ContextManagedMcpBlocked;

impl std::fmt::Display for ContextManagedMcpBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .write_str("Claude Code /context requires strict MCP, which managed MCP policy blocks")
    }
}

impl std::error::Error for ContextManagedMcpBlocked {}

/// `trusted` is the workspace's folder when the user trusted it in Claude
/// Code; without it the read runs from the fixed empty folder.
#[expect(clippy::too_many_arguments, reason = "10 args; no options struct yet")]
fn build_request_for_workspace(
    workspace: &Path,
    trusted: Option<&TrustedFolder>,
    machine_id: &str,
    env: &SpawnEnv,
    policy: SnapshotUploadPolicy,
    inventory_paths: Option<InventoryPaths>,
    mcp: ContextMcp,
    home: &Path,
    support_dir: &Path,
    salt: Option<&[u8; 32]>,
) -> Result<ContextFootprintIngestRequest> {
    let workspace_labels_enabled = policy.workspace();
    let route = ContextRoute::of(trusted);
    let added_workspace = if trusted.is_none() {
        WorkspaceFolder::open(workspace)
    } else {
        None
    };
    let capture = run_claude_context(workspace, trusted, env, mcp, support_dir)?;
    let value: Value = serde_json::from_str(&capture.stdout)
        .map_err(|_| anyhow!("Claude Code /context JSON was invalid"))?;
    if value
        .get("is_error")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(anyhow!("Claude Code /context returned an error"));
    }
    let result = value
        .get("result")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Claude Code /context result was missing"))?;
    let fallback_model = value.get("model").and_then(Value::as_str);
    let mut parsed = parse_context_markdown(result)?;
    if parsed.model.is_empty() {
        parsed.model = fallback_model.unwrap_or("unknown").to_string();
    }
    let workspace_text = workspace.to_string_lossy();
    let workspace_hash = sha256_hex(&[workspace_text.as_ref()]);
    // Keep the capture's original workspace key. Filesystem metadata uses
    // the opened directory's verified name, never a re-resolved trusted alias.
    let metadata_workspace = || match trusted {
        Some(folder) => folder.workspace().path_if_current(),
        None => added_workspace
            .as_ref()
            .filter(|folder| folder.still_names(workspace))
            .and_then(WorkspaceFolder::path_if_current),
    };
    let capture_cwd = || {
        trusted
            .map(TrustedFolder::workspace)
            .or(capture.probe_folder.as_ref())
            .and_then(WorkspaceFolder::path_if_current)
    };
    let mut repository_identity = unresolved_repository_identity("unknown");
    let mut instruction_inventory = None;
    if let Some(path) = metadata_workspace() {
        repository_identity = resolve_repository_identity(path, workspace_labels_enabled);
        if let Some(cwd) = capture_cwd() {
            let observed = measure_memory_files(&mut parsed, cwd, home, salt);
            instruction_inventory = inventory_paths.and_then(|paths| {
                build_instruction_inventory(
                    path,
                    &observed,
                    default_login_claude_mode(home),
                    paths,
                    route == ContextRoute::Workspace,
                )
            });
        }
    }
    let workspace_still_matches = metadata_workspace().is_some();
    if !workspace_still_matches {
        repository_identity = unresolved_repository_identity("unknown");
    }
    if !workspace_still_matches || capture_cwd().is_none() {
        instruction_inventory = None;
        for item in &mut parsed.memory_files {
            item.file_counts = FileCounts::default();
        }
    }
    if policy.names() {
        annotate_skill_origins(&mut parsed.skills, home);
        name_connectors(&mut parsed.mcp_tools);
    }
    let config_hash = request_content_hash(&parsed)?;
    Ok(ContextFootprintIngestRequest {
        agent_source: "claude-code".to_string(),
        machine_id: machine_id.to_string(),
        workspace_hash,
        workspace_label: workspace_labels_enabled
            .then(|| workspace_label(workspace))
            .flatten(),
        workspace_label_source: workspace_labels_enabled.then(|| "directory_name".to_string()),
        repository_hash: repository_identity.repository_hash,
        repository_label: repository_identity.repository_label,
        repository_label_source: repository_identity.repository_label_source,
        repository_identity_source: repository_identity.repository_identity_source,
        workspace_kind: repository_identity.workspace_kind,
        config_hash,
        captured_at: OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
        collector_version: compiled_release_version(),
        counter_source: route.counter_source().to_string(),
        model: parsed.model,
        used_tokens: parsed.used_tokens,
        context_window_tokens: parsed.context_window_tokens,
        pct_context: parsed.pct_context,
        free_space_tokens: parsed.free_space_tokens,
        categories: parsed.categories,
        memory_files: parsed.memory_files,
        skills: parsed.skills,
        custom_agents: parsed.custom_agents,
        mcp_tools: parsed.mcp_tools,
        instruction_inventory,
        codex_login: None,
        codex_skill_list: None,
        names_withheld: None,
    })
}

#[derive(Debug)]
struct ContextCapture {
    stdout: String,
    probe_folder: Option<WorkspaceFolder>,
}

/// Inside `trusted` when given, else from the fixed empty folder, where
/// every read runs in strict MCP mode.
fn run_claude_context(
    workspace: &Path,
    trusted: Option<&TrustedFolder>,
    env: &SpawnEnv,
    mcp: ContextMcp,
    support_dir: &Path,
) -> Result<ContextCapture> {
    // Claude Code resolves `--add-dir` against its own working folder, which
    // is not the workspace: only an absolute workspace names the same folder.
    if trusted.is_none() && !workspace.is_absolute() {
        return Err(anyhow!(
            "Claude Code /context workspace path is not absolute"
        ));
    }
    // Quiet window: never start Claude Code from 15 minutes before the
    // default login's access expiry until the refresher confirmed a new one.
    let login = ottto_core::ClaudeConfigDirSlot::Default;
    crate::claude_spawn_gate::check_short_claude_run(&login)
        .map_err(|refusal| anyhow::Error::new(ClaudeContextRefused(refusal)))?;
    let include_mcp_servers = trusted.is_some() && mcp.sample;
    if mcp.managed && !include_mcp_servers {
        return Err(ContextManagedMcpBlocked.into());
    }
    if let Some(folder) = trusted {
        let mut command = env.claude_command()?;
        crate::claude_spawn_gate::pin_claude_login(&mut command, &login);
        command.stdout(Stdio::piped()).stderr(Stdio::null());
        let command_timeout = configure_trusted_context_command(&mut command, include_mcp_servers);
        // The directory whose trust was checked, whatever the path names now.
        folder
            .start_in(&mut command)
            .map_err(|_| anyhow!("Claude Code /context working folder was unavailable"))?;
        let stdout = run_context_command(command, &login, command_timeout, Box::new(()))?;
        return Ok(ContextCapture {
            stdout,
            probe_folder: None,
        });
    }
    // Held until the run's child settles.
    let probe_dir = match crate::claude_spawn_gate::fixed_empty_working_dir(support_dir) {
        Ok(probe_dir) => probe_dir,
        // An earlier run's child is still being settled: retry like a refusal.
        #[cfg(unix)]
        Err(crate::claude_spawn_gate::FixedEmptyDirRefusal::InUse) => {
            return Err(anyhow::Error::new(ClaudeContextRefused(
                crate::claude_spawn_gate::ClaudeSpawnRefusal::CleanupPending,
            )));
        }
        Err(refusal) => return Err(anyhow::Error::new(ClaudeContextFolderRefused(refusal))),
    };
    let mut command = env.claude_command()?;
    crate::claude_spawn_gate::pin_claude_login(&mut command, &login);
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let command_timeout = configure_claude_context_command(&mut command, workspace);
    // The directory that was checked empty, whatever the path names now.
    probe_dir
        .start_in(&mut command)
        .map_err(|_| anyhow!("Claude Code /context working folder was unavailable"))?;
    let path = crate::claude_spawn_gate::fixed_empty_dir_path(support_dir);
    #[cfg(unix)]
    let probe_folder = probe_dir
        .clone_directory()
        .ok()
        .and_then(|dir| WorkspaceFolder::from_open_dir(&path, dir));
    #[cfg(not(unix))]
    let probe_folder = WorkspaceFolder::open(&path);
    let stdout = run_context_command(command, &login, command_timeout, Box::new(probe_dir))?;
    Ok(ContextCapture {
        stdout,
        probe_folder,
    })
}

/// Run one configured `/context` command; `hold` is dropped once its child
/// has settled.
fn run_context_command(
    command: Command,
    login: &ottto_core::ClaudeConfigDirSlot,
    command_timeout: Duration,
    hold: Box<dyn std::any::Any + Send>,
) -> Result<String> {
    #[cfg(unix)]
    {
        let started = Instant::now();
        let result = capture_claude_context(command, login, command_timeout, hold);
        record_claude_context_run(&result, login, started);
        result
    }
    #[cfg(not(unix))]
    {
        let _hold = hold;
        let mut command = command;
        let mut child = command
            .spawn()
            .map_err(|_| anyhow!("Claude Code /context could not be started"))?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    let output = child
                        .wait_with_output()
                        .map_err(|_| anyhow!("Claude Code /context output could not be read"))?;
                    if !output.status.success() {
                        return Err(anyhow!("Claude Code /context exited unsuccessfully"));
                    }
                    return String::from_utf8(output.stdout)
                        .map_err(|_| anyhow!("Claude Code /context stdout was not UTF-8"));
                }
                Ok(None) if started.elapsed() >= command_timeout => {
                    crate::claude_spawn_gate::stop_claude_child(child, login, "context");
                    return Err(anyhow!("Claude Code /context timed out"));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(_) => return Err(anyhow!("Claude Code /context status could not be read")),
            }
        }
    }
}

/// One provider-call log line per `/context` run that started. `/context`
/// itself is local, but Claude Code may contact Anthropic while starting:
/// counted as at least zero requests.
#[cfg(unix)]
fn record_claude_context_run(
    result: &Result<String>,
    login: &ottto_core::ClaudeConfigDirSlot,
    started: Instant,
) {
    use crate::provider_calls::{CallKind, CallResult, Provider, ProviderCall, Trigger};
    let result = match result {
        Ok(_) => CallResult::Ok,
        Err(error)
            if error.downcast_ref::<ClaudeContextRefused>().is_some()
                || error.downcast_ref::<ClaudeContextNotStarted>().is_some() =>
        {
            return
        }
        Err(error) if error.to_string().ends_with("timed out") => CallResult::Timeout,
        Err(error) if error.to_string().ends_with("exited unsuccessfully") => {
            CallResult::Error("exited")
        }
        Err(_) => CallResult::Error("error"),
    };
    crate::provider_calls::record(ProviderCall::subprocess(
        Provider::Anthropic,
        CallKind::ClaudeContextProbe,
        crate::provider_calls::trigger_or(Trigger::Schedule),
        crate::provider_calls::claude_slot_account_hash(login).as_deref(),
        result,
        started.elapsed(),
        0,
    ));
}

#[cfg(unix)]
fn capture_claude_context(
    command: Command,
    login: &ottto_core::ClaudeConfigDirSlot,
    timeout: Duration,
    hold: Box<dyn std::any::Any + Send>,
) -> Result<String> {
    use crate::claude_spawn_gate::probe::{check_deadline, ChildProbe, Origin, Reader, StartError};
    use std::io::Read;
    let deadline = Instant::now() + timeout;
    let mut child =
        ChildProbe::spawn(command, Some(login), Origin::Context, deadline).map_err(|error| {
            match error {
                StartError::Refused(refusal) => anyhow::Error::new(ClaudeContextRefused(refusal)),
                StartError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                    anyhow::Error::new(ClaudeContextNotStarted("Claude Code /context timed out"))
                }
                StartError::Io(_) => anyhow::Error::new(ClaudeContextNotStarted(
                    "Claude Code /context could not be started",
                )),
            }
        })?;
    // A child left running past the deadline keeps the folder reservation
    // until it settles.
    child.hold_until_settled(hold);
    // Accepted output remains complete and uncapped. Drain concurrently with
    // execution; only the cleanup owner's discard scratch has a fixed size.
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8192];
    let mut eof = false;
    loop {
        check_deadline(deadline).map_err(|_| anyhow!("Claude Code /context timed out"))?;
        let status = child
            .try_wait()
            .map_err(|_| anyhow!("Claude Code /context status could not be read"))?;
        if !eof {
            match Reader(child.stdout(), deadline).read(&mut buffer) {
                Ok(0) => eof = true,
                Ok(read) => bytes.extend_from_slice(&buffer[..read]),
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(anyhow!("Claude Code /context timed out"))
                }
                Err(_) => return Err(anyhow!("Claude Code /context output could not be read")),
            }
        }
        if let Some(status) = status.filter(|_| eof) {
            child.finish(deadline);
            if !status.success() {
                return Err(anyhow!("Claude Code /context exited unsuccessfully"));
            }
            return String::from_utf8(bytes)
                .map_err(|_| anyhow!("Claude Code /context stdout was not UTF-8"));
        }
        if eof {
            std::thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50)),
            );
        }
    }
}

/// A folder the user trusted in Claude Code is read exactly as before, inside
/// it (the caller sets the working folder), its hooks included: their output
/// is real start context there. The only additions keep the read out of the
/// user's sessions: a reserved session id and the OpenTelemetry exporters off.
fn configure_trusted_context_command(command: &mut Command, include_mcp_servers: bool) -> Duration {
    // Like the /usage refresher: a probe must not leave a saved session behind.
    command.args([
        "-p",
        "/context",
        "--no-session-persistence",
        "--output-format",
        "json",
        "--settings",
        CONTEXT_TRUSTED_SETTINGS,
    ]);
    command
        .arg("--session-id")
        .arg(crate::internal_session::internal_session_id());
    context_mcp_mode(command, include_mcp_servers)
}

/// Claude Code starts in an empty folder (the caller sets it), so it applies
/// none of the workspace's own settings (hooks, helper commands, environment,
/// MCP servers): print mode never asks whether to trust a folder. The
/// workspace is named with `--add-dir`, from which Claude Code still loads
/// skills, commands and subagents, and its CLAUDE.md files with the variable
/// below. MCP servers never start here: the added workspace's `enabledPlugins`
/// could switch on an installed plugin, whose server would start unattended.
fn configure_claude_context_command(command: &mut Command, workspace: &Path) -> Duration {
    // Like the /usage refresher: a probe must not leave a saved session behind.
    command.args([
        "-p",
        "/context",
        "--no-session-persistence",
        "--output-format",
        "json",
        "--settings",
        CONTEXT_PROBE_SETTINGS,
    ]);
    // Verify's reserved session id: the local telemetry relay drops it, so
    // the read never becomes a session even where OTEL stays on.
    command
        .arg("--session-id")
        .arg(crate::internal_session::internal_session_id());
    command.env("CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD", "1");
    let timeout = context_mcp_mode(command, false);
    // Last: `--add-dir` takes several folders, so nothing may follow it.
    command.arg("--add-dir").arg(workspace);
    timeout
}

/// MCP handling shared by both reads; returns the run's timeout.
fn context_mcp_mode(command: &mut Command, include_mcp_servers: bool) -> Duration {
    if !include_mcp_servers {
        // Keep strict mode everywhere except the single sampled workspace.
        // Dropping it globally would double-count MCP across the context and
        // inventory spines, multiply unattended user-server spawns by 12 per
        // cycle, and put every capture behind a timeout one cold server blows.
        command.arg("--strict-mcp-config");
    }
    if include_mcp_servers {
        // Print mode no longer waits for MCP servers by default, and `/context`
        // is local: it would render before any server connected and report no
        // MCP tools. The sampled run waits for them, bounded by its timeout.
        command.env("MCP_CONNECTION_NONBLOCKING", "0");
        CONTEXT_MCP_COMMAND_TIMEOUT
    } else {
        CONTEXT_COMMAND_TIMEOUT
    }
}

pub(crate) fn resolve_repository_identity(
    workspace: &Path,
    labels_enabled: bool,
) -> RepositoryIdentity {
    if fs::read_dir(workspace).is_err() {
        return unresolved_repository_identity("unknown");
    }
    let toplevel = git_stdout_capped(
        workspace,
        &["rev-parse", "--show-toplevel"],
        GIT_STDOUT_MAX_BYTES,
    );
    let toplevel = match toplevel {
        Ok(bytes) => match String::from_utf8(bytes)
            .ok()
            .filter(|s| !s.trim().is_empty())
        {
            Some(raw) => absolutize_git_path(workspace, raw.trim()),
            None => return unresolved_repository_identity("unknown"),
        },
        Err(error) => return unresolved_repository_identity(unresolved_git_kind(&error)),
    };
    let Some(common_dir_raw) = git_stdout(workspace, &["rev-parse", "--git-common-dir"]) else {
        return unresolved_repository_identity("unknown");
    };
    let Ok(common_dir) = absolutize_git_path(workspace, &common_dir_raw).canonicalize() else {
        return unresolved_repository_identity("unknown");
    };
    let Some(git_dir) = git_stdout(workspace, &["rev-parse", "--git-dir"])
        .and_then(|raw| absolutize_git_path(workspace, &raw).canonicalize().ok())
    else {
        return unresolved_repository_identity("unknown");
    };
    let common_text = common_dir.to_string_lossy();
    let linked_worktree = git_dir != common_dir;
    let workspace_kind = if linked_worktree {
        "linked_worktree"
    } else if same_path(workspace, &toplevel) {
        "repository_root"
    } else {
        "repository_subdir"
    };
    // For linked worktrees, `--show-toplevel` is the throwaway worktree
    // directory, so labels would surface names like "gallant-albattani-9baa0b".
    // Use the main checkout directory (the parent of the shared `.git` common
    // dir) instead, falling back to the toplevel for layouts where the common
    // dir does not end in `.git` (e.g. bare-ish repositories).
    let label_basis: &Path = if linked_worktree {
        main_checkout_dir(&common_dir).unwrap_or(&toplevel)
    } else {
        &toplevel
    };
    let named = labels_enabled && owner_names::known();
    RepositoryIdentity {
        repository_hash: Some(sha256_hex(&[common_text.as_ref()])),
        repository_label: named
            .then(|| owner_names::folder_name(label_basis))
            .flatten()
            .and_then(|name| safe_text(name, 255)),
        repository_label_source: named.then(|| "git_root".to_string()),
        repository_identity_source: Some(
            if linked_worktree {
                "git_worktree"
            } else {
                "git_common_dir"
            }
            .to_string(),
        ),
        workspace_kind: Some(workspace_kind.to_string()),
    }
}

/// Git's own fatal exit (128) on a readable folder is `non_git`; a spawn,
/// pipe, timeout, oversize or any other exit is `unknown`.
fn unresolved_git_kind(error: &GitOutputError) -> &'static str {
    match error {
        GitOutputError::Exit(128) => "non_git",
        _ => "unknown",
    }
}

fn unresolved_repository_identity(kind: &str) -> RepositoryIdentity {
    RepositoryIdentity {
        repository_hash: None,
        repository_label: None,
        repository_label_source: None,
        repository_identity_source: None,
        workspace_kind: Some(kind.to_string()),
    }
}

/// The main checkout folder of the repository holding `workspace` (the
/// parent of its shared `.git` folder), else the workspace's top level for
/// layouts without one. `None` outside git.
pub(crate) fn repository_main_checkout(workspace: &Path) -> Option<PathBuf> {
    let toplevel = git_stdout(workspace, &["rev-parse", "--show-toplevel"])?;
    let toplevel = absolutize_git_path(workspace, &toplevel);
    let Some(common_dir) = git_stdout(workspace, &["rev-parse", "--git-common-dir"]) else {
        return Some(toplevel);
    };
    let common_dir = absolutize_git_path(workspace, &common_dir);
    Some(
        main_checkout_dir(&common_dir)
            .map(Path::to_path_buf)
            .unwrap_or(toplevel),
    )
}

pub(crate) fn git_toplevel(workspace: &Path) -> Option<PathBuf> {
    git_stdout(workspace, &["rev-parse", "--show-toplevel"])
        .map(|raw| absolutize_git_path(workspace, &raw))
}

fn git_stdout(workspace: &Path, args: &[&str]) -> Option<String> {
    let bytes = git_stdout_capped(workspace, args, GIT_STDOUT_MAX_BYTES).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(4096).collect())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GitOutputError {
    /// Git could not be spawned or read, or a signal ended it.
    Failed,
    /// Git ran and exited with this non-zero code.
    Exit(i32),
    TooLarge,
    TimedOut,
}

/// Build the daemon's rev-parse, cached ls-files and worktree list probes. Review any new
/// command separately. For example, status and diff can invoke workspace
/// filters that these settings do not disable.
///
/// Git 2.45+ honors `GIT_NO_LAZY_FETCH`. Older Git may start a fetch child
/// that inherits `GIT_ALLOW_PROTOCOL`. This random allowlist overrides even
/// repository-specific `protocol.<name>.allow` settings. Clear the bundle URI,
/// credential helpers and askpass, and disable prompts, hooks and fsmonitor.
/// Use an empty `core.fsmonitor` because Git 2.35 and older treat `false`
/// as a hook command.
fn git_command(
    dir: &Path,
    args: &[&str],
    env_names: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<Command, GitOutputError> {
    static PROTOCOL: OnceLock<Option<String>> = OnceLock::new();
    let protocol = PROTOCOL
        .get_or_init(|| {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).ok()?;
            Some(crate::hex::encode(&nonce))
        })
        .as_deref()
        .ok_or(GitOutputError::Failed)?;
    let mut command = Command::new("git");
    for config in GIT_SAFE_CONFIG {
        command.args(["-c", config]);
    }
    command
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_ALLOW_PROTOCOL", protocol)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "");
    for name in GIT_CONFIG_ENV {
        command.env_remove(name);
    }
    for name in env_names {
        let text = name.to_string_lossy();
        if text.starts_with("GIT_CONFIG_KEY_") || text.starts_with("GIT_CONFIG_VALUE_") {
            command.env_remove(&name);
        }
    }
    Ok(command)
}

/// Command-line config for every daemon git process. It outranks repository
/// config and reaches git's own child processes.
const GIT_SAFE_CONFIG: [&str; 5] = [
    "core.fsmonitor=",
    "core.hooksPath=/dev/null",
    "protocol.allow=never",
    "credential.helper=",
    "fetch.bundleURI=",
];

/// Environment variables through which git takes config from its caller.
const GIT_CONFIG_ENV: [&str; 6] = [
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
];

/// Successful git stdout, read while git runs so output over the pipe buffer
/// cannot stall it. Reading stops past `max_bytes` (git then gets SIGPIPE).
/// On timeout the child is killed and reaped; a reader still held open by a
/// descendant is left to finish on its own thread.
pub(crate) fn git_stdout_capped(
    dir: &Path,
    args: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, GitOutputError> {
    git_stdout_capped_until(dir, args, max_bytes, Instant::now() + GIT_COMMAND_TIMEOUT)
}

/// [`git_stdout_capped`] within a caller's `deadline`; nothing is started
/// once it has passed.
pub(crate) fn git_stdout_capped_until(
    dir: &Path,
    args: &[&str],
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, GitOutputError> {
    let command = git_command(dir, args, std::env::vars_os().map(|(name, _)| name))?;
    read_git_command(command, max_bytes, deadline)
}

fn read_git_command(
    mut command: Command,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, GitOutputError> {
    if Instant::now() >= deadline {
        return Err(GitOutputError::TimedOut);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| GitOutputError::Failed)?;
    fn stop(
        mut child: std::process::Child,
        error: GitOutputError,
    ) -> Result<Vec<u8>, GitOutputError> {
        let _ = child.kill();
        let _ = child.wait();
        Err(error)
    }
    let Some(stdout) = child.stdout.take() else {
        return stop(child, GitOutputError::Failed);
    };
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name("ottto-git-stdout".to_string())
        .spawn(move || {
            let mut bytes = Vec::new();
            let read = stdout
                .take(max_bytes as u64 + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = sender.send(read);
        });
    if spawned.is_err() {
        return stop(child, GitOutputError::Failed);
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => return stop(child, GitOutputError::TimedOut),
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => return stop(child, GitOutputError::Failed),
        }
    };
    let bytes = match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return Err(GitOutputError::Failed),
        Err(_) => return Err(GitOutputError::TimedOut),
    };
    if bytes.len() > max_bytes {
        return Err(GitOutputError::TooLarge);
    }
    if !status.success() {
        return Err(status
            .code()
            .map_or(GitOutputError::Failed, GitOutputError::Exit));
    }
    Ok(bytes)
}

/// The directory holding the main checkout of a repository whose shared git
/// common dir is `common_dir`. For the standard layout the common dir is
/// `<main-checkout>/.git`, so this is its parent. Returns `None` when the
/// common dir does not end in `.git` (bare or unusual layouts), signalling the
/// caller to fall back to the workspace toplevel.
pub(crate) fn main_checkout_dir(common_dir: &Path) -> Option<&Path> {
    (common_dir.file_name()? == ".git")
        .then(|| common_dir.parent())
        .flatten()
}

fn absolutize_git_path(workspace: &Path, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    let absolute = if path.is_absolute() {
        path
    } else {
        workspace.join(path)
    };
    canonical_or_self(&absolute)
}

fn canonical_or_self(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn same_path(left: &Path, right: &Path) -> bool {
    canonical_or_self(left) == canonical_or_self(right)
}

fn parse_context_markdown(markdown: &str) -> Result<ParsedContextFootprint> {
    let mut model = String::new();
    let mut used_tokens = None;
    let mut context_window_tokens = None;
    let mut pct_context = None;
    let mut categories = Vec::new();
    let mut memory_files = Vec::new();
    let mut skills = Vec::new();
    let mut custom_agents = Vec::new();
    let mut mcp_tools = Vec::new();
    let mut section = String::new();

    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("**Model:**") {
            model = saved_text(&rest.replace("**", ""), 256).unwrap_or_default();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("**Tokens:**") {
            if let Some((used, max, pct)) = parse_tokens_headline(rest) {
                used_tokens = Some(used);
                context_window_tokens = Some(max);
                pct_context = Some(pct);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("### ") {
            section = rest.trim().to_ascii_lowercase();
            continue;
        }
        if !trimmed.starts_with('|') {
            continue;
        }
        let cells = markdown_cells(trimmed);
        if cells.is_empty() || is_separator_row(&cells) || is_header_row(&cells) {
            continue;
        }
        match section.as_str() {
            "estimated usage by category" => {
                if let Some(category) = parse_category_row(&cells) {
                    categories.push(category);
                }
            }
            "memory files" => {
                if let Some(item) = parse_memory_file_row(&cells) {
                    memory_files.push(item);
                }
            }
            "skills" => {
                if let Some(item) = parse_named_item_row(&cells, "skill") {
                    skills.push(item);
                }
            }
            "custom agents" => {
                if let Some(item) = parse_named_item_row(&cells, "custom_agent") {
                    custom_agents.push(item);
                }
            }
            "mcp tools" => {
                if let Some(item) = parse_mcp_tool_row(&cells) {
                    mcp_tools.push(item);
                }
            }
            _ => {}
        }
    }

    let used_tokens = used_tokens.ok_or_else(|| anyhow!("Claude Code /context tokens missing"))?;
    let context_window_tokens =
        context_window_tokens.ok_or_else(|| anyhow!("Claude Code /context window missing"))?;
    let pct_context = pct_context
        .unwrap_or_else(|| used_tokens as f64 * 100.0 / context_window_tokens.max(1) as f64);
    let free_space_tokens = categories
        .iter()
        .find(|category| category.name.eq_ignore_ascii_case("Free space"))
        .map(|category| category.tokens);

    Ok(ParsedContextFootprint {
        model,
        used_tokens,
        context_window_tokens,
        pct_context,
        free_space_tokens,
        categories,
        memory_files,
        skills,
        custom_agents,
        mcp_tools,
    })
}

fn parse_tokens_headline(raw: &str) -> Option<(u64, u64, f64)> {
    let cleaned = raw.replace("**", "");
    let (used_raw, rest) = cleaned.split_once('/')?;
    let used = parse_token_count(used_raw)?;
    let (window_raw, pct_raw) = rest.split_once('(')?;
    let context_window = parse_token_count(window_raw)?;
    let pct = parse_percent(pct_raw.trim_end_matches(')').trim())?;
    Some((used, context_window, pct))
}

fn parse_category_row(cells: &[String]) -> Option<ContextFootprintCategoryInput> {
    if cells.len() < 3 {
        return None;
    }
    let name = clean_inline_markup(&cells[0])?;
    let tokens = parse_token_count(&cells[1])?;
    let pct = parse_percent(&cells[2]).unwrap_or(0.0);
    let loading_mode = if name.to_ascii_lowercase().contains("deferred") {
        "on_demand"
    } else if name.eq_ignore_ascii_case("Free space") {
        "unknown"
    } else {
        "always_on"
    };
    Some(ContextFootprintCategoryInput {
        name,
        tokens,
        pct,
        loading_mode: loading_mode.to_string(),
    })
}

fn parse_memory_file_row(cells: &[String]) -> Option<ContextFootprintItemInput> {
    if cells.len() < 3 {
        return None;
    }
    let source = safe_text(&cells[0], 128);
    let raw_path = cells[1].trim();
    let relative_path = sanitize_relative_path(raw_path);
    let name = name_from_path_or_text(raw_path)?;
    // A relative path is its own name. One that shows the owner goes by its file.
    let raw = raw_path.trim_matches('`');
    let name = if in_path(raw) || in_path(&name) {
        let file = raw.rsplit(['/', '\\']).next();
        file.and_then(|file| safe_path(file, 256))
            .unwrap_or_else(|| "Memory file".to_string())
    } else {
        name
    };
    let tokens = parse_token_count(&cells[2])?;
    Some(ContextFootprintItemInput {
        origin: None,
        o200k_tokens: None,
        kind: "memory_file".to_string(),
        name,
        tokens,
        pct: None,
        source,
        relative_path,
        loading_mode: "always_on".to_string(),
        file_counts: FileCounts::default(),
        local_path: Some(PathBuf::from(raw_path.trim_matches('`'))),
    })
}

/// Measures each loaded memory file and returns the symlink-resolved paths
/// of the Project/Local rows, which the instruction inventory compares with.
fn measure_memory_files(
    parsed: &mut ParsedContextFootprint,
    claude_cwd: &Path,
    home: &Path,
    salt: Option<&[u8; 32]>,
) -> BTreeSet<PathBuf> {
    let mut observed = BTreeSet::new();
    for item in &mut parsed.memory_files {
        let Some(raw_path) = item.local_path.take() else {
            continue;
        };
        let path = if let Ok(relative) = raw_path.strip_prefix("~") {
            home.join(relative)
        } else if raw_path.is_absolute() {
            raw_path
        } else {
            claude_cwd.join(raw_path)
        };
        if item.source.as_deref().is_some_and(|source| {
            source.eq_ignore_ascii_case("Project") || source.eq_ignore_ascii_case("Local")
        }) {
            observed.insert(canonical_or_self(&path));
        }
        let auto_memory = item
            .source
            .as_deref()
            .is_some_and(|source| source.eq_ignore_ascii_case("AutoMem"))
            && path.file_name().is_some_and(|name| name == "MEMORY.md");
        if let Some(counts) = measure_file(&path, auto_memory, salt) {
            item.file_counts = counts;
        }
    }
    observed
}

fn annotate_skill_origins(skills: &mut [ContextFootprintItemInput], home: &Path) {
    use crate::mcp_inventory::plugin_origin::{plugin_name, Origins};

    let mut origins = Origins::new(home);
    for skill in skills {
        skill.origin = plugin_name(&skill.name).and_then(|plugin| origins.lookup(&plugin));
    }
}

fn parse_named_item_row(cells: &[String], kind: &str) -> Option<ContextFootprintItemInput> {
    if cells.len() < 3 {
        return None;
    }
    let name = name_from_path_or_text(&cells[0])?;
    let source = safe_text(&cells[1], 128);
    let tokens = parse_token_count(&cells[2])?;
    Some(ContextFootprintItemInput {
        origin: None,
        o200k_tokens: None,
        kind: kind.to_string(),
        name,
        tokens,
        pct: None,
        source,
        relative_path: None,
        loading_mode: "always_on".to_string(),
        file_counts: FileCounts::default(),
        local_path: None,
    })
}

/// Puts a shared name in place of an id. Only where names are sent: the
/// counts sent without names tell one server from another.
fn name_connectors(tools: &mut [ContextFootprintMcpToolInput]) {
    for tool in tools {
        for name in [&mut tool.name, &mut tool.server] {
            if let Some(shared) = without_ids(name, OTHER_CONNECTOR) {
                *name = shared;
            }
        }
    }
}

fn parse_mcp_tool_row(cells: &[String]) -> Option<ContextFootprintMcpToolInput> {
    if cells.len() < 3 {
        return None;
    }
    let (name, server) = (safe_mcp_identity(&cells[0])?, safe_mcp_identity(&cells[1])?);
    // A key can start in the server's name and end in the tool's.
    if crate::key_shapes::holds_key(&format!("mcp__{server}__{name}")) {
        return None;
    }
    Some(ContextFootprintMcpToolInput {
        name,
        server,
        tokens: parse_token_count(&cells[2])?,
    })
}

pub(crate) fn safe_mcp_identity(raw: &str) -> Option<String> {
    let value = safe_text(raw, 256)?;
    if value.starts_with('/')
        || value.starts_with('\\')
        || value.starts_with('~')
        || value.contains('/')
        || value.contains('\\')
        || value.contains("://")
    {
        return None;
    }
    Some(value)
}

fn parse_token_count(raw: &str) -> Option<u64> {
    let mut value = raw
        .trim()
        .trim_matches('*')
        .trim_start_matches('~')
        .trim_start_matches('<')
        .replace(',', "")
        .replace("tokens", "")
        .to_ascii_lowercase();
    value = value.trim().to_string();
    let multiplier = if let Some(stripped) = value.strip_suffix('k') {
        value = stripped.trim().to_string();
        1_000.0
    } else if let Some(stripped) = value.strip_suffix('m') {
        value = stripped.trim().to_string();
        1_000_000.0
    } else if let Some(stripped) = value.strip_suffix('b') {
        value = stripped.trim().to_string();
        1_000_000_000.0
    } else {
        1.0
    };
    let parsed = value.parse::<f64>().ok()?;
    if !parsed.is_finite() || parsed < 0.0 {
        return None;
    }
    Some((parsed * multiplier).round() as u64)
}

fn parse_percent(raw: &str) -> Option<f64> {
    let cleaned = raw
        .trim()
        .trim_matches('*')
        .trim_end_matches('%')
        .trim()
        .replace(',', "");
    let parsed = cleaned.parse::<f64>().ok()?;
    parsed.is_finite().then_some(parsed.max(0.0))
}

fn markdown_cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|cell| cell.trim().to_string())
        .collect()
}

fn is_separator_row(cells: &[String]) -> bool {
    cells.iter().all(|cell| {
        let trimmed = cell.trim();
        !trimmed.is_empty() && trimmed.chars().all(|ch| matches!(ch, '-' | ':' | ' '))
    })
}

fn is_header_row(cells: &[String]) -> bool {
    cells
        .iter()
        .any(|cell| matches!(cell.to_ascii_lowercase().as_str(), "tokens" | "percentage"))
}

fn clean_inline_markup(raw: &str) -> Option<String> {
    safe_text(&raw.replace("**", ""), 256)
}

fn name_from_path_or_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('`');
    if trimmed.is_empty() {
        return None;
    }
    let looks_pathy = trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.contains("\\")
        || ottto_protocol::path_roots::contains_home_root(&trimmed.to_ascii_lowercase());
    if looks_pathy {
        let path = Path::new(trimmed);
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            return safe_text(name, 256);
        }
        return None;
    }
    safe_text(trimmed, 256)
}

fn sanitize_relative_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('`');
    if trimmed.is_empty() {
        return None;
    }
    let path = Path::new(trimmed);
    let candidate = if path.is_absolute() || trimmed.starts_with('~') {
        path.file_name()
            .and_then(|name| name.to_str())
            .map(str::to_string)
    } else {
        Some(trimmed.replace('\\', "/"))
    }?;
    if candidate.starts_with('/')
        || candidate.starts_with('~')
        || candidate.contains("..")
        || ottto_protocol::path_roots::contains_home_root(&candidate.to_ascii_lowercase())
        || candidate.contains(":/")
        || candidate.contains(":\\")
    {
        return None;
    }
    safe_relative_path(&candidate)
}

/// `safe_path` for the relative path of a file. The server refuses a scan with
/// one that starts elsewhere or leads to a folder above, so none goes out.
pub(crate) fn safe_relative_path(raw: &str) -> Option<String> {
    let refused = |sent: &str| {
        sent.starts_with(['/', '\\', '~'])
            || sent.contains(":/")
            || sent.contains(":\\")
            || sent.split(['/', '\\']).any(|part| part == "..")
    };
    // The cut can leave a space at the end, which the server takes away.
    safe_path(raw, 512).filter(|sent| !refused(sent.trim_end()))
}

/// `safe_text` for a path. It may show the owner neither whole nor cut.
pub(crate) fn safe_path(raw: &str, max_len: usize) -> Option<String> {
    let sent = safe_text(raw, max_len).filter(|sent| !in_path(sent))?;
    (!in_path(raw)).then_some(sent)
}

/// A name, label or path as it may be sent, whitespace normalized and cut to
/// `max_len` characters. The whole text is checked, and again what the cut
/// leaves: its new end can read like a key.
pub(crate) fn safe_text(raw: &str, max_len: usize) -> Option<String> {
    let whole = saved_text(raw, usize::MAX)?;
    let sent: String = whole.chars().take(max_len).collect();
    let refused =
        |text: &str| crate::key_shapes::holds_key(text) || saved_text(text, usize::MAX).is_none();
    (!refused(&whole) && (sent.len() == whole.len() || !refused(&sent))).then_some(sent)
}

/// `safe_text` for a name that is only counted and saved here, and checked for
/// the shape of a key when it is sent.
pub(crate) fn saved_text(raw: &str, max_len: usize) -> Option<String> {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return None;
    }
    let lowered = normalized.to_lowercase();
    if ottto_protocol::path_roots::contains_home_root(&lowered)
        || lowered.contains("\\users\\")
        || lowered.contains("\\home\\")
        || lowered.contains("file://")
        || lowered.contains("transcript_path")
        || lowered.contains("workspace_path")
        || lowered.contains("authorization:")
        || lowered.contains("bearer ")
        || lowered.contains("otdev_")
        || lowered.contains("otsi_")
        || lowered.contains("otsr_")
        || crate::key_shapes::holds_ingest_key_start(&lowered)
        || lowered.contains("otrelay_")
    {
        return None;
    }
    Some(normalized.chars().take(max_len).collect())
}

const OBSERVED_CWDS_PER_FILE: usize = 8;
const OBSERVED_CWD_MAX_BYTES: usize = 4 * 1024;
const PROJECTION_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Charged per projected file for its map slots, on top of its cwd
/// allocations: `merge` keeps the table's slots within twice its files plus
/// eight, and one slot (entry and control byte at 7/8 load) is under 128 bytes.
const PROJECTED_FILE_BYTES: usize = 256;

/// Raw cwds of Claude transcripts, filled by snapshot sync's one read through
/// its line delivery and read by each footprint cycle; footprint opens no
/// transcript. RAM only, keyed by the opened object, never a transcript path,
/// and nothing is persisted: after a daemon restart only files read since
/// then are known, and nothing is known while snapshot sync does not read
/// Claude.
#[derive(Debug, Default)]
pub(crate) struct CwdProjection(Mutex<Projection>, Arc<FootprintInputs>);

/// Counters are since daemon start, for the cycle metrics line.
#[derive(Debug, Default)]
struct Projection {
    files: HashMap<FileObject, ProjectedFile>,
    /// The most `files` has reported it can hold since it was last rebuilt.
    /// Removal frees no slot and its tombstones lower `capacity()`, so only
    /// this bounds the table's allocation.
    table_slots: usize,
    bytes: usize,
    passes: u64,
    evicted_files: u64,
    cwd_dropped: u64,
    incomplete_files: u64,
}

/// A cwd and the UTC day of the last dated line naming it.
type ObservedCwd = (String, Option<UtcDay>);

#[derive(Debug)]
struct ProjectedFile {
    mtime: SystemTime,
    /// Distinct cwds by last occurrence, newest last.
    cwds: Vec<ObservedCwd>,
}

fn projected_bytes(file: &ProjectedFile) -> usize {
    let slots = file.cwds.capacity() * std::mem::size_of::<ObservedCwd>();
    let text: usize = file.cwds.iter().map(|(cwd, _)| cwd.capacity()).sum();
    PROJECTED_FILE_BYTES + slots + text
}

/// Moves `cwd` to the newest position with the later of its days, keeping at
/// most one file's worth.
fn remember_cwd(cwds: &mut Vec<ObservedCwd>, cwd: &str, day: Option<UtcDay>) {
    if let Some((last, seen)) = cwds.last_mut() {
        if last == cwd {
            *seen = (*seen).max(day);
            return;
        }
    }
    let known = cwds
        .iter()
        .position(|(seen, _)| seen == cwd)
        .and_then(|at| cwds.remove(at).1);
    if cwds.len() == OBSERVED_CWDS_PER_FILE {
        cwds.remove(0);
    }
    cwds.push((cwd.to_string(), known.max(day)));
}

impl Projection {
    /// Moves the files into a table sized for them, free of tombstones.
    fn rebuild(&mut self) {
        self.files = std::mem::take(&mut self.files).into_iter().collect();
        self.table_slots = self.files.capacity();
    }
}

impl CwdProjection {
    fn lock(&self) -> std::sync::MutexGuard<'_, Projection> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The wake shared with the Codex feed.
    pub(crate) fn inputs(&self) -> Arc<FootprintInputs> {
        Arc::clone(&self.1)
    }

    /// One snapshot-sync pass's observer.
    pub(crate) fn observer(self: &Arc<Self>) -> Box<CwdObserver> {
        self.lock().passes += 1;
        Box::new(CwdObserver {
            projection: Arc::clone(self),
            cwds: Vec::new(),
            dropped: 0,
            stopped: Vec::new(),
        })
    }

    fn merge(&self, file: &FileView, cwds: Vec<ObservedCwd>, dropped: u64, incomplete: bool) {
        let mut projection = self.lock();
        projection.cwd_dropped += dropped;
        let old = projection.files.remove(&file.object);
        // A Tail or Unchanged read of an unknown file follows a prefix this
        // process never saw (restart, durable restore or eviction): partial,
        // like an interrupted read, and counted once since the file is then
        // remembered even with no cwds.
        let unseen_prefix = old.is_none() && file.mode != DeliveryMode::Full;
        projection.incomplete_files += u64::from(incomplete || unseen_prefix);
        let mut known = Vec::new();
        if let Some(old) = old {
            projection.bytes -= projected_bytes(&old);
            // A Full read starts at offset 0 and replaces what was known.
            if file.mode != DeliveryMode::Full {
                known = old.cwds;
            }
        }
        for (cwd, day) in &cwds {
            remember_cwd(&mut known, cwd, *day);
        }
        if let Some(mtime) = file.mtime {
            if !known.is_empty() && mtime.elapsed().unwrap_or_default() <= RECENT_WORKSPACE_WINDOW {
                self.1.deliver(FootprintInputs::CLAUDE);
            }
            let entry = ProjectedFile { mtime, cwds: known };
            projection.bytes += projected_bytes(&entry);
            projection.files.insert(file.object, entry);
            projection.table_slots = projection.table_slots.max(projection.files.capacity());
        }
        while projection.bytes > PROJECTION_MAX_BYTES {
            let oldest = projection.files.iter().min_by_key(|(_, file)| file.mtime);
            let Some(oldest) = oldest.map(|(object, _)| *object) else {
                break;
            };
            let evicted = projection
                .files
                .remove(&oldest)
                .map_or(0, |file| projected_bytes(&file));
            projection.bytes -= evicted;
            projection.evicted_files += 1;
        }
        if projection.table_slots > 2 * projection.files.len() + 8 {
            projection.rebuild();
        }
    }

    /// Forgets files outside the window, then answers each cwd whose last
    /// day the account `takes` with the newest mtime of a file naming it.
    fn recent_cwds(
        &self,
        now: SystemTime,
        takes: impl Fn(Option<UtcDay>) -> bool,
    ) -> BTreeMap<String, SystemTime> {
        self.recent_cwds_and_left(now, takes).0
    }

    /// [`Self::recent_cwds`], and from the same look at the list how many
    /// cwds have no day the account `takes`. Those are counted only: none
    /// of them is read or named.
    fn recent_cwds_and_left(
        &self,
        now: SystemTime,
        takes: impl Fn(Option<UtcDay>) -> bool,
    ) -> (BTreeMap<String, SystemTime>, usize) {
        let mut projection = self.lock();
        projection.files.retain(|_, file| {
            now.duration_since(file.mtime).unwrap_or(Duration::ZERO) <= RECENT_WORKSPACE_WINDOW
        });
        projection.rebuild();
        projection.bytes = projection.files.values().map(projected_bytes).sum();
        let mut out: BTreeMap<String, SystemTime> = BTreeMap::new();
        let mut refused: Vec<&str> = Vec::new();
        for file in projection.files.values() {
            for (cwd, day) in &file.cwds {
                if !takes(*day) {
                    refused.push(cwd);
                    continue;
                }
                let last_seen = out.entry(cwd.clone()).or_insert(file.mtime);
                *last_seen = (*last_seen).max(file.mtime);
            }
        }
        // A cwd another file dates on a day the account takes is not left.
        refused.retain(|cwd| !out.contains_key(*cwd));
        refused.sort_unstable();
        refused.dedup();
        (out, refused.len())
    }

    fn metrics(&self) -> String {
        let p = self.lock();
        format!(
            "footprint_observer_passes={} footprint_observer_files={} footprint_observer_bytes={} footprint_observer_evicted_files={} footprint_observer_cwd_dropped={} footprint_observer_incomplete_files={}",
            p.passes, p.files.len(), p.bytes, p.evicted_files, p.cwd_dropped, p.incomplete_files
        )
    }
}

/// One snapshot-sync pass's view of the current file's cwds, merged into the
/// projection once at `end`. Its pass state is at most one file's cwds.
pub(crate) struct CwdObserver {
    projection: Arc<CwdProjection>,
    cwds: Vec<ObservedCwd>,
    dropped: u64,
    /// Ordinals of scan roots in stopped folders: their files add no cwd.
    stopped: Vec<u16>,
}

impl CwdObserver {
    pub(crate) fn skipping(mut self: Box<Self>, stopped: Vec<u16>) -> Box<Self> {
        self.stopped = stopped;
        self
    }
    fn takes(&self, file: &FileView) -> bool {
        file.source == SnapshotSource::ClaudeCode
            && !file.root.is_some_and(|root| self.stopped.contains(&root))
    }
}

impl LineObserver for CwdObserver {
    fn begin(&mut self, file: &FileView) -> Want {
        self.cwds.clear();
        self.dropped = 0;
        if self.takes(file) {
            Want::Lines
        } else {
            Want::Skip
        }
    }

    fn line(&mut self, _: &FileView, line: &PhysicalLine<'_>) {
        let Some(value) = line.value else {
            return;
        };
        let Some(cwd) = string_at(value, &["cwd"])
            .or_else(|| string_at(value, &["payload", "cwd"]))
            .or_else(|| string_at(value, &["turn_context", "payload", "cwd"]))
        else {
            return;
        };
        if cwd.len() > OBSERVED_CWD_MAX_BYTES {
            self.dropped += 1;
        } else {
            let day = string_at(value, &["timestamp"]).and_then(pass_account::utc_day);
            remember_cwd(&mut self.cwds, cwd, day);
        }
    }

    fn end(&mut self, file: &FileView, end: &DeliveryEnd) {
        if self.takes(file) {
            let cwds = std::mem::take(&mut self.cwds);
            let incomplete = *end == DeliveryEnd::Incomplete;
            self.projection.merge(file, cwds, self.dropped, incomplete);
        }
    }
}

/// `cwds` holds each raw cwd's newest mtime. `scope_of` answers a
/// workspace's repository scope and whether it fell back to the path itself.
fn discover_workspaces(
    cwds: BTreeMap<String, SystemTime>,
    path_scopes: &mut usize,
    mut scope_of: impl FnMut(&Path) -> (String, bool),
) -> Vec<WorkspaceCandidate> {
    let mut scope_by_path: BTreeMap<String, String> = BTreeMap::new();
    let mut candidates = Vec::new();
    for (cwd, last_seen) in cwds {
        let path = PathBuf::from(&cwd);
        if !path.is_dir() {
            continue;
        }
        let (scope, path_scope) = scope_of(&path);
        *path_scopes += usize::from(path_scope);
        scope_by_path.insert(path.to_string_lossy().to_string(), scope);
        candidates.push(WorkspaceCandidate { path, last_seen });
    }
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.last_seen));
    dedupe_workspace_candidates_by_repository(candidates, |candidate| {
        scope_by_path
            .get(candidate.path.to_string_lossy().as_ref())
            .cloned()
            .unwrap_or_default()
    })
}

/// Workspaces of one repository share a scope; a workspace without a
/// repository hash is its own scope (`true`).
fn repository_scope(path: &Path) -> (String, bool) {
    match resolve_repository_identity(path, false).repository_hash {
        Some(hash) => (hash, false),
        None => (sha256_hex(&[path.to_string_lossy().as_ref()]), true),
    }
}

fn dedupe_workspace_candidates_by_repository(
    candidates: Vec<WorkspaceCandidate>,
    scope_of: impl Fn(&WorkspaceCandidate) -> String,
) -> Vec<WorkspaceCandidate> {
    let mut by_scope: BTreeMap<String, WorkspaceCandidate> = BTreeMap::new();
    for candidate in candidates {
        by_scope
            .entry(scope_of(&candidate))
            .and_modify(|existing| {
                if existing.last_seen < candidate.last_seen {
                    *existing = candidate.clone();
                }
            })
            .or_insert(candidate);
    }
    let mut out: Vec<_> = by_scope.into_values().collect();
    out.sort_by_key(|candidate| std::cmp::Reverse(candidate.last_seen));
    out
}

fn string_at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut current = value;
    for key in path {
        current = current.get(*key)?;
    }
    current.as_str()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FootprintCacheEntry {
    identity: String,
    footprint_sha256: String,
    posted_at: String,
}

/// `may_send` is read after the token is made, right before the send:
/// false sends nothing and records no upload.
pub(crate) fn upload_if_changed(
    client: &SnapshotApiClient,
    mint_relay_token: &dyn Fn() -> Result<String>,
    may_send: &dyn Fn() -> bool,
    support_dir: &Path,
    identity: &str,
    request: &mut ContextFootprintIngestRequest,
    rules: FootprintRules,
) -> Result<bool> {
    filter_footprint(request, rules);
    let hash = request_content_hash_for_request(request)?;
    let path = cache_path(support_dir, &request.workspace_hash);
    let now = OffsetDateTime::now_utc();
    if let Some(entry) = read_cache(&path) {
        if entry.identity == identity
            && entry.footprint_sha256 == hash
            && !cache_is_stale(&entry, now)
        {
            return Ok(false);
        }
    }
    let payload = serde_json::to_value(request)
        .map_err(|error| anyhow!("encode context footprint: {error}"))?;
    let relay_token = mint_relay_token()?;
    if !may_send() {
        return Ok(false);
    }
    client.upload_context_footprint(&relay_token, &payload)?;
    write_json_atomic(
        &path,
        &FootprintCacheEntry {
            identity: identity.to_string(),
            footprint_sha256: hash,
            posted_at: now.format(&Rfc3339).unwrap_or_default(),
        },
        JsonCacheKind::ContextFootprint,
    );
    Ok(true)
}

fn request_content_hash(parsed: &ParsedContextFootprint) -> Result<String> {
    let canonical = serde_json::to_vec(&json!({
        "model": &parsed.model,
        "used_tokens": parsed.used_tokens,
        "context_window_tokens": parsed.context_window_tokens,
        "pct_context": parsed.pct_context,
        "free_space_tokens": parsed.free_space_tokens,
        "categories": &parsed.categories,
        "memory_files": &parsed.memory_files,
        "skills": &parsed.skills,
        "custom_agents": &parsed.custom_agents,
        "mcp_tools": &parsed.mcp_tools,
    }))
    .map_err(|error| anyhow!("hash encode failed: {error}"))?;
    Ok(sha256_bytes(&canonical))
}

pub(crate) fn request_content_hash_for_request(
    request: &ContextFootprintIngestRequest,
) -> Result<String> {
    let mut canonical = json!({
        "cache_schema": "context_footprint_request_v3",
        "agent_source": &request.agent_source,
        "machine_id": &request.machine_id,
        "workspace_hash": &request.workspace_hash,
        "workspace_label": &request.workspace_label,
        "workspace_label_source": &request.workspace_label_source,
        "repository_hash": &request.repository_hash,
        "repository_label": &request.repository_label,
        "repository_label_source": &request.repository_label_source,
        "repository_identity_source": &request.repository_identity_source,
        "workspace_kind": &request.workspace_kind,
        "config_hash": &request.config_hash,
        "collector_version": &request.collector_version,
        "counter_source": &request.counter_source,
        "model": &request.model,
        "used_tokens": request.used_tokens,
        "context_window_tokens": request.context_window_tokens,
        "pct_context": request.pct_context,
        "free_space_tokens": request.free_space_tokens,
        "categories": &request.categories,
        "memory_files": &request.memory_files,
        "skills": &request.skills,
        "custom_agents": &request.custom_agents,
        "mcp_tools": &request.mcp_tools,
    });
    // Only when present, so requests without a block keep their digest
    // (Codex footprints included) and a new block alone forces one upload.
    if let Some(inventory) = &request.instruction_inventory {
        canonical["instruction_inventory"] = serde_json::to_value(inventory)
            .map_err(|error| anyhow!("hash encode failed: {error}"))?;
    }
    if let Some(skill_list) = &request.codex_skill_list {
        canonical["codex_skill_list"] = serde_json::to_value(skill_list)
            .map_err(|error| anyhow!("hash encode failed: {error}"))?;
    }
    if let Some(withheld) = &request.names_withheld {
        canonical["names_withheld"] = serde_json::to_value(withheld)
            .map_err(|error| anyhow!("hash encode failed: {error}"))?;
    }
    let canonical =
        serde_json::to_vec(&canonical).map_err(|error| anyhow!("hash encode failed: {error}"))?;
    Ok(sha256_bytes(&canonical))
}

pub(crate) fn sha256_hex(parts: &[&str]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    format!("{:x}", digest.finalize())
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    format!("{:x}", digest.finalize())
}

fn destination_identity(
    device: &LocalDeviceBinding,
    machine_id: &str,
    api_base_url: &str,
) -> String {
    format!("{}|{}|{}", device.device_id, machine_id, api_base_url)
}

/// Folder of the per-workspace upload witnesses and the opt-out markers.
pub(crate) const STATE_DIR: &str = "context_footprint";

fn cache_path(support_dir: &Path, workspace_hash: &str) -> PathBuf {
    support_dir
        .join(STATE_DIR)
        .join(format!("{workspace_hash}.json"))
}

fn read_cache(path: &Path) -> Option<FootprintCacheEntry> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn cache_is_stale(entry: &FootprintCacheEntry, now: OffsetDateTime) -> bool {
    let Ok(posted) = OffsetDateTime::parse(&entry.posted_at, &Rfc3339) else {
        return true;
    };
    (now - posted).whole_seconds() >= CONTEXT_MAX_STALENESS_SECS
}

const LOCAL_DISABLE_ENV: &str = "OTTTO_CONTEXT_FOOTPRINT_HARVEST_DISABLED";

fn local_harvest_disabled(support_dir: &Path) -> bool {
    if std::env::var(LOCAL_DISABLE_ENV)
        .map(|value| is_truthy(&value))
        .unwrap_or(false)
    {
        return true;
    }
    support_dir
        .join("context_footprint")
        .join("disabled")
        .exists()
}

fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn org_disabled_marker_path(support_dir: &Path) -> PathBuf {
    support_dir.join("context_footprint").join("org_disabled")
}

pub(crate) fn workspace_label(workspace: &Path) -> Option<String> {
    owner_names::folder_name(workspace)
        .and_then(|name| safe_text(name, 255))
        .or_else(|| {
            workspace
                .file_name()
                .is_none()
                .then(|| "workspace".to_string())
        })
        .filter(|label| {
            let lower = label.to_ascii_lowercase();
            !lower.contains(".claude") && !lower.contains(".codex") && !label.contains('\\')
        })
}

/// The local switches may change during a footprint pass, and the device
/// and the account must still be the ones the pass started with: the device
/// file and the signed-in account are unchanged, the Claude source is on and
/// no identity change (logout, registration, claim) is in progress.
pub(crate) fn memory_inventory_may_run(
    account: &PassAccount,
    device: &LocalDeviceBinding,
    support_dir: &Path,
) -> bool {
    account.still_signed_in_and(|| {
        !local_harvest_disabled(support_dir)
            && crate::snapshot_sync::enabled_snapshot_sources_in(device, support_dir)
                .into_iter()
                .any(|source| matches!(source, SnapshotSource::ClaudeCode))
    })
}

/// `reads` first, then the identity reservation, so an identity change
/// reserved while the files are read still refuses the pass.
pub(crate) fn memory_inventory_admitted_after(reads: impl FnOnce() -> bool) -> bool {
    reads() && !crate::control::identity_mutation_in_progress()
}

#[cfg(test)]
mod tests;
