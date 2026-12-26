//! The privacy rules applied to an upload body, and the settings they read.
//!
//! The Readable labels and Session links settings apply here, at upload, and
//! never to local storage or the Mac app. Each rule is total: it returns a
//! sendable body and never refuses, holds or drops a session. Usage, cost,
//! request, account and billing fields are not touched by any rule, and
//! fingerprints, witnesses and receipts are computed afterwards from the
//! filtered body, so they describe the bytes actually sent.
//!
//! With names off, per-item named detail is not uploaded. Totals the server gets
//! from unnamed fields stay. `workspace_hash` and `repository_hash` stay too:
//! they are the identity keys that group a user's sessions.
//!
//! Some rules run earlier, because the builder must not collect or rank what it
//! may not send, and ask these settings instead: composition parts, tools, files
//! and sessions (`context_composition/v2`), footprint workspace labels and
//! instruction inventory, MCP inventory, and `session_start` opening files.

use crate::composition_kinds::names::without_ids;
use crate::context_footprint::{
    sha256_hex, ContextFootprintIngestRequest, ContextFootprintItemInput,
};
use crate::key_shapes::holds_key;
use crate::locked_state_dir::{write_json_atomic, JsonCacheKind};
use crate::snapshot_client::ActivityHintResponse;
use crate::snapshots::{
    snapshot_fingerprint, SnapshotActivityCount, SnapshotItem, SnapshotSource,
    MAX_SESSION_ARTIFACT_VALUE_CHARS,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// The one MCP entry a snapshot sends while names are hidden. Both segments must
/// stay non-empty for the server's `mcp__<server>__<tool>` split.
pub(crate) const HIDDEN_MCP_NAME: &str = "mcp__names-hidden__names-hidden";

/// The server name a session sends for a connector logged by id. An id is
/// never shorter, so a name does not outgrow its limit.
const OTHER_CONNECTORS: &str = "other-connectors";
/// Every other tool that is not on the list below, here and in session days.
const OTHER_TOOL: &str = "other";
/// What an opening file names instead of a tool: the collector's own words.
const OPENING_FILE_SOURCES: [&str; 4] =
    ["mcp", "unknown", "nested_memory", "hook_additional_context"];
const CUSTOM: &str = "custom";

/// Claude Code's own agent types and this daemon's collector-owned kinds.
const PROVIDER_AGENT_KINDS: [&str; 10] = [
    "general-purpose",
    "Explore",
    "Plan",
    "statusline-setup",
    "output-style-setup",
    "claude-code-guide",
    "workflow-subagent",
    "claude_desktop_session",
    "codex_subagent",
    "codex_agent_thread",
];
/// Codex's built-in subagent roles.
const PROVIDER_AGENT_ROLES: [&str; 3] = ["default", "explorer", "worker"];
/// Fixed product tool names that may be sent without readable labels.
pub(crate) const WINDOW_BUILTINS: &str =
    "Agent Artifact ArtifactCheck ArtifactComments ArtifactData AskUserQuestion Bash BashOutput \
    CronCreate CronDelete CronList DesignSync Edit EnterPlanMode EnterWorktree ExitPlanMode \
    ExitWorktree FetchInboxMessage Glob Grep KillShell LS LSP ListAgents ListMcpResourcesTool \
    ListPlugins ListSkills McpTaskCheck Mermaid Monitor MultiEdit NotebookEdit NotebookRead \
    PublishPlugin PushNotification Read ReadMcpResourceTool ReadNotifications RemoteTrigger \
    ReportFindings ScheduleWakeup SearchPlugins SearchSkills SendMessage SendUserFile \
    ShareOnboardingGuide Skill SlashCommand SubagentHandback SuggestPluginInstall SuggestSkills \
    Task TaskCreate TaskGet TaskList TaskOutput TaskStop TaskUpdate TodoWrite ToolSearch WebFetch \
    WebSearch Workflow Write apply_patch bash close_agent computer container.exec exec exec_command \
    fetch followup_task image_query interrupt_agent kill kill_command list_agents local_shell \
    read read_file read_stdout request_user_input_async resume_agent run_command search_query \
    send_input send_message send_message_to_user_async shell shell_command sleep spawn_agent \
    update_plan view view_image wait wait_agent web.run web.search web_fetch web_search \
    write_stdin";

pub(crate) fn withheld_window_tool(name: &str) -> &'static str {
    WINDOW_BUILTINS
        .split_ascii_whitespace()
        .find(|&tool| tool == name)
        .unwrap_or(OTHER_TOOL)
}

/// `names_withheld_contract` from a server that accepts the withheld totals. Its
/// request schemas refuse unknown fields, so nothing else may send them.
const NAMES_WITHHELD_CONTRACT: &str = "v1";
const CODEX_SKILL_LIST_CONTRACT: &str = "v1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotUploadPolicy {
    pub session_titles_enabled: bool,
    pub workspace_labels_enabled: bool,
    pub session_artifacts_enabled: bool,
    pub session_attribution_enabled: bool,
    /// Backend capability derived from the existing session-title privacy
    /// choice. It is not a separate user setting and defaults off for older
    /// backends that do not advertise the additive private-label contract.
    pub session_attribution_labels_enabled: bool,
}

impl Default for SnapshotUploadPolicy {
    fn default() -> Self {
        Self {
            session_titles_enabled: true,
            workspace_labels_enabled: true,
            // Opt-in: artifacts are stripped before upload unless the backend
            // activity hint explicitly enables them for the org.
            session_artifacts_enabled: false,
            // Opt-in: compact facts stay local unless the backend explicitly
            // enables the additive attribution contract.
            session_attribution_enabled: false,
            session_attribution_labels_enabled: false,
        }
    }
}

impl SnapshotUploadPolicy {
    /// Nothing optional leaves the Mac: no fetched or remembered policy exists.
    pub(crate) const MOST_PRIVATE: Self = Self {
        session_titles_enabled: false,
        workspace_labels_enabled: false,
        session_artifacts_enabled: false,
        session_attribution_enabled: false,
        session_attribution_labels_enabled: false,
    };

    pub(crate) fn from_hint(hint: &ActivityHintResponse) -> Self {
        Self {
            session_titles_enabled: hint.session_titles_enabled,
            workspace_labels_enabled: hint.workspace_labels_enabled,
            session_artifacts_enabled: hint.session_artifacts_enabled,
            session_attribution_enabled: hint.session_attribution_enabled,
            session_attribution_labels_enabled: hint.session_attribution_enabled
                && hint.session_titles_enabled
                && hint.session_attribution_labels_enabled,
        }
    }

    pub(crate) fn titles(self) -> bool {
        self.session_titles_enabled
    }

    pub(crate) fn workspace(self) -> bool {
        self.workspace_labels_enabled
    }

    /// Skill, agent, MCP and file names: the most private reading of the two
    /// settings that together are Readable labels.
    pub(crate) fn names(self) -> bool {
        self.titles() && self.workspace()
    }

    /// Whether a pass waits for the next one: its settings request failed and
    /// the saved setting sends folder or item names, which may have been turned
    /// off since. The names setting needs both switches, so folder names decide.
    pub(crate) fn waits_for_answer(self, hint: Option<&ActivityHintResponse>) -> bool {
        hint.is_none() && self.workspace()
    }

    /// Prompt-prefix and skill labels on attribution facts, which the server
    /// envelope ties to attribution and its label capability.
    pub(crate) fn private_labels(self) -> bool {
        self.session_attribution_enabled && self.titles() && self.session_attribution_labels_enabled
    }

    fn scheduler_labels(self, receiver_supports: bool) -> bool {
        self.private_labels() && self.names() && receiver_supports
    }

    pub(crate) fn links(self) -> bool {
        self.session_artifacts_enabled
    }
}

/// The policy for this pass of a harvester that keeps running without a hint: a
/// fetched hint replaces the destination's remembered policy, and a failed fetch
/// reuses it, so one transient failure does not flip what is sent.
pub(crate) fn remembered_policy(
    support_dir: &Path,
    destination: &str,
    hint: Option<&ActivityHintResponse>,
) -> SnapshotUploadPolicy {
    let path = remembered_policy_path(support_dir, destination);
    let saved = fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<SnapshotUploadPolicy>(&bytes).ok());
    let Some(hint) = hint else {
        return saved.unwrap_or(SnapshotUploadPolicy::MOST_PRIVATE);
    };
    let policy = SnapshotUploadPolicy::from_hint(hint);
    if saved != Some(policy) {
        write_json_atomic(&path, &policy, JsonCacheKind::UploadPolicy);
    }
    policy
}

fn remembered_policy_path(support_dir: &Path, destination: &str) -> PathBuf {
    support_dir
        .join("upload_policy")
        .join(format!("{}.json", sha256_hex(&[destination])))
}

/// The existing marker is scoped to the destination. Legacy markers mean Off.
pub(crate) fn saved_harvest_setting(path: &Path, identity: &str) -> Option<bool> {
    let marker = fs::read_to_string(path).ok()?;
    let marker = marker.trim();
    let (saved, enabled) = marker
        .strip_prefix("on\n")
        .map_or((marker, false), |saved| (saved, true));
    (saved == identity).then_some(enabled)
}

pub(crate) fn harvest_allowed(path: &Path, identity: &str, hint: Option<bool>) -> bool {
    let Some(enabled) = hint else {
        return saved_harvest_setting(path, identity) == Some(true);
    };
    let marker = if enabled {
        format!("on\n{identity}")
    } else {
        identity.to_owned()
    };
    if ottto_core::write_owner_only_cache_file_atomic(path, marker.as_bytes()).is_err() && !enabled
    {
        let _ = fs::remove_file(path);
    }
    enabled
}

/// Whether this pass's server accepts withheld totals. A failed hint says no.
fn names_withheld_accepted(hint: Option<&ActivityHintResponse>) -> bool {
    hint.and_then(|hint| hint.names_withheld_contract.as_deref()) == Some(NAMES_WITHHELD_CONTRACT)
}

/// What one footprint pass may send.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FootprintRules {
    pub(crate) policy: SnapshotUploadPolicy,
    pub(crate) names_withheld: bool,
    pub(crate) codex_skill_list: bool,
}

impl FootprintRules {
    pub(crate) fn for_pass(
        support_dir: &Path,
        destination: &str,
        hint: Option<&ActivityHintResponse>,
    ) -> Self {
        Self {
            policy: remembered_policy(support_dir, destination, hint),
            names_withheld: names_withheld_accepted(hint),
            codex_skill_list: hint.and_then(|hint| hint.codex_skill_list_contract.as_deref())
                == Some(CODEX_SKILL_LIST_CONTRACT),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct ItemsWithheld {
    pub(crate) count: u64,
    pub(crate) tokens: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct MemoryWithheld {
    pub(crate) count: u64,
    pub(crate) tokens: u64,
    pub(crate) auto_memory_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct McpWithheld {
    pub(crate) servers: u64,
    pub(crate) tools: u64,
    pub(crate) tokens: u64,
}

/// A footprint's real counts and sizes while its named rows are not sent, so a
/// reader never takes the empty lists for zero. Sizes and counts, not names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct NamesWithheld {
    pub(crate) skills: ItemsWithheld,
    pub(crate) custom_agents: ItemsWithheld,
    pub(crate) memory_files: MemoryWithheld,
    pub(crate) mcp: McpWithheld,
}

impl NamesWithheld {
    fn of(request: &ContextFootprintIngestRequest) -> Self {
        let items = |rows: &[ContextFootprintItemInput]| ItemsWithheld {
            count: rows.len() as u64,
            tokens: rows.iter().map(|row| row.tokens).sum(),
        };
        let memory = items(&request.memory_files);
        let servers: BTreeSet<&str> = request
            .mcp_tools
            .iter()
            .map(|tool| tool.server.as_str())
            .collect();
        Self {
            skills: items(&request.skills),
            custom_agents: items(&request.custom_agents),
            memory_files: MemoryWithheld {
                count: memory.count,
                tokens: memory.tokens,
                auto_memory_count: request
                    .memory_files
                    .iter()
                    .filter(|row| {
                        row.source
                            .as_deref()
                            .is_some_and(|source| source.eq_ignore_ascii_case("AutoMem"))
                    })
                    .count() as u64,
            },
            mcp: McpWithheld {
                servers: servers.len() as u64,
                tools: request.mcp_tools.len() as u64,
                tokens: request.mcp_tools.iter().map(|tool| tool.tokens).sum(),
            },
        }
    }
}

/// Filters snapshots for upload. Runs before the first consumer of a body's
/// identity, because a changed body gets a new fingerprint here.
pub fn apply_upload_policy(
    source: SnapshotSource,
    snapshots: &mut [SnapshotItem],
    policy: SnapshotUploadPolicy,
) {
    apply_upload_policy_with_scheduler_labels(source, snapshots, policy, false, false);
}

pub(crate) fn apply_upload_policy_with_scheduler_labels(
    source: SnapshotSource,
    snapshots: &mut [SnapshotItem],
    policy: SnapshotUploadPolicy,
    receiver_supports: bool,
    host_dispatch_supported: bool,
) {
    apply_upload_policy_with_capabilities(
        source,
        snapshots,
        policy,
        receiver_supports,
        host_dispatch_supported,
        false,
    );
}

pub(crate) fn apply_upload_policy_with_capabilities(
    source: SnapshotSource,
    snapshots: &mut [SnapshotItem],
    policy: SnapshotUploadPolicy,
    receiver_supports: bool,
    host_dispatch_supported: bool,
    entrypoint_inherited_supported: bool,
) {
    let scheduler_labels = policy.scheduler_labels(receiver_supports);
    let mut origins = None;
    let mut links_over_limit = 0_u64;
    for item in snapshots {
        let mut fingerprint_needs_refresh = apply_released_rules(
            item,
            policy,
            scheduler_labels,
            host_dispatch_supported,
            entrypoint_inherited_supported,
        );
        fingerprint_needs_refresh |= leave_out_key_shapes(item);
        fingerprint_needs_refresh |= hide_shared(item, |name| !policy.names() || holds_key(name));
        let links = item.session_artifacts.len();
        item.session_artifacts
            .retain(|link| link.value.chars().count() <= MAX_SESSION_ARTIFACT_VALUE_CHARS);
        if item.session_artifacts.len() != links {
            links_over_limit += (links - item.session_artifacts.len()) as u64;
            fingerprint_needs_refresh = true;
        }
        // A saved Tail can carry a link an older scraper kept; the receiver
        // refuses the whole item for one that fails its URL or SHA checks.
        let links = item.session_artifacts.len();
        item.session_artifacts.retain(|link| {
            crate::snapshots::session_artifact_accepted(link) && !holds_key(&link.value)
        });
        fingerprint_needs_refresh |= item.session_artifacts.len() != links;
        if item
            .session_start
            .as_deref_mut()
            .is_some_and(|start| start.apply_mcp_upload_policy(policy.names()))
        {
            item.session_start = None;
        }
        if let Some(start) = item.session_start.as_mut() {
            start.apply_instruction_policy(source.missing_instruction_files());
        }
        if !policy.names() {
            fingerprint_needs_refresh |= hide_names(item);
        } else if let Some(rows) = item
            .session_start
            .as_deref_mut()
            .and_then(|s| s.start_mcp_servers.as_mut())
        {
            for row in rows {
                if let Some(plugin) = &row.plugin {
                    let origins = origins.get_or_insert_with(|| {
                        crate::snapshot_sync::home_dir()
                            .ok()
                            .map(|home| crate::mcp_inventory::plugin_origin::Origins::new(&home))
                            .unwrap_or_default()
                    });
                    row.origin = origins.lookup(plugin);
                }
            }
        }
        if let Some(start) = item.session_start.as_mut() {
            start.leave_out_missing_files();
        }
        if fingerprint_needs_refresh {
            item.snapshot_fingerprint = snapshot_fingerprint(source, item);
        }
    }
    crate::local_resource_diagnostics::claude_reread::links_over_limit(links_over_limit);
}

/// The rules of the releases before names were filtered. Only for checking a
/// fingerprint such a release persisted; never on an upload path.
#[cfg(test)]
pub(crate) fn apply_upload_policy_v1(
    source: SnapshotSource,
    snapshots: &mut [SnapshotItem],
    policy: SnapshotUploadPolicy,
) {
    for item in snapshots {
        if apply_released_rules(item, policy, false, false, false) {
            item.snapshot_fingerprint = snapshot_fingerprint(source, item);
        }
    }
}

fn apply_released_rules(
    item: &mut SnapshotItem,
    policy: SnapshotUploadPolicy,
    scheduler_labels: bool,
    host_dispatch_supported: bool,
    entrypoint_inherited_supported: bool,
) -> bool {
    let mut changed = (!policy.session_attribution_enabled || !host_dispatch_supported)
        && item.host_dispatch.take().is_some();
    // Part of raw origin, independent of consent for attribution facts.
    if !entrypoint_inherited_supported && let Some(origin) = &mut item.origin {
        changed |= origin.entrypoint_inherited.take().is_some();
    }
    if !policy.titles()
        && (item.session_display_name.is_some() || item.session_display_name_source.is_some())
    {
        item.session_display_name = None;
        item.session_display_name_source = None;
        changed = true;
    }
    if !policy.workspace()
        && (item.workspace_display_label.is_some()
            || item.workspace_label_source.is_some()
            || item.repository_label.is_some()
            || item.repository_label_source.is_some())
    {
        item.workspace_display_label = None;
        item.workspace_label_source = None;
        item.repository_label = None;
        item.repository_label_source = None;
        changed = true;
    }
    if !policy.links() && !item.session_artifacts.is_empty() {
        item.session_artifacts.clear();
        changed = true;
    }
    let private_labels = policy.private_labels();
    if !policy.session_attribution_enabled && !item.attribution_facts.is_empty() {
        item.attribution_facts.clear();
        changed = true;
    } else if !private_labels || !scheduler_labels {
        for fact in &mut item.attribution_facts {
            if !private_labels || fact.display_label_source.as_deref() == Some("scheduler_label") {
                changed |= fact.display_label.take().is_some();
                changed |= fact.display_label_source.take().is_some();
            }
        }
    }
    if !private_labels {
        if let Some(summary) = item.activity_summary.as_mut() {
            if !summary.skills.is_empty() {
                summary.skills.clear();
                changed = true;
            }
        }
    }
    if let Some(start) = item.session_start.as_mut() {
        // Outside the fingerprint: consent changes only which identity an
        // opening file carries, never the session's content.
        start.apply_upload_policy(policy.workspace(), policy.session_attribution_enabled);
    }
    changed
}

/// Leaves out a title, a label or a skill that holds the shape of a key. The
/// fact and its id stay, so the session keeps its group.
fn leave_out_key_shapes(item: &mut SnapshotItem) -> bool {
    let holds = |text: &Option<String>| text.as_deref().is_some_and(holds_key);
    let mut changed = false;
    for (label, source) in [
        (
            &mut item.session_display_name,
            &mut item.session_display_name_source,
        ),
        (
            &mut item.workspace_display_label,
            &mut item.workspace_label_source,
        ),
        (
            &mut item.repository_label,
            &mut item.repository_label_source,
        ),
    ] {
        if holds(label) {
            (*label, *source) = (None, None);
            changed = true;
        }
    }
    for fact in &mut item.attribution_facts {
        if holds(&fact.display_label) {
            fact.display_label = None;
            fact.display_label_source = None;
            changed = true;
        }
    }
    if let Some(summary) = item.activity_summary.as_mut() {
        let listed = summary.skills.len();
        summary.skills.retain(|name| !holds_key(name));
        if summary.skills.len() != listed {
            // Only v2 says that the list names every skill.
            if let Some(version) = summary.capability_collection_version.as_mut() {
                *version = "agent_capability_usage:v1".to_string();
            }
            changed = true;
        }
    }
    changed
}

/// Gives each tool, agent kind and role that `hides` picks the shared name of
/// a hidden one and adds up the calls. The others keep their names.
fn hide_shared(item: &mut SnapshotItem, hides: impl Fn(&str) -> bool) -> bool {
    let hide = |rows: &mut Vec<SnapshotActivityCount>, shared: fn(&str) -> &'static str| {
        rows.iter().any(|row| hides(&row.name))
            && merge_tool_rows(rows, |name| {
                let name = if hides(name) { shared(name) } else { name };
                name.to_string()
            })
    };
    let mut changed = false;
    if let Some(summary) = item.activity_summary.as_mut() {
        changed |= hide(&mut summary.mcp_tool_counts, |_| HIDDEN_MCP_NAME);
        changed |= hide(&mut summary.tool_counts, withheld_tool);
    }
    if let Some(rows) = item.tool_usage.as_mut() {
        changed |= hide(rows, withheld_tool);
    }
    for fact in &mut item.attribution_facts {
        if fact.field == "agent_kind"
            && !PROVIDER_AGENT_KINDS.contains(&fact.value.as_str())
            && hides(&fact.value)
        {
            changed |= fact.value != CUSTOM;
            fact.value = CUSTOM.to_string();
        }
    }
    if let Some(role) = item
        .origin
        .as_mut()
        .and_then(|origin| origin.agent_role.as_mut())
    {
        if !PROVIDER_AGENT_ROLES.contains(&role.as_str()) && hides(role) {
            changed |= role.as_str() != CUSTOM;
            *role = CUSTOM.to_string();
        }
    }
    if let Some(start) = item.session_start.as_mut() {
        // Outside the fingerprint.
        for file in &mut start.opening_files {
            if !OPENING_FILE_SOURCES.contains(&file.tool.as_str()) && hides(&file.tool) {
                // The receiver takes no full connector tool name here.
                file.tool = match withheld_tool(&file.tool) {
                    HIDDEN_MCP_NAME => "mcp",
                    name => name,
                }
                .to_string();
            }
        }
    }
    changed
}

fn hide_names(item: &mut SnapshotItem) -> bool {
    // One opaque id per skill. Prompt and template group ids are a grouping class,
    // not a name list, so they stay.
    let facts = item.attribution_facts.len();
    item.attribution_facts
        .retain(|fact| fact.field != "skill_id");
    if let Some(start) = item.session_start.as_mut() {
        // Outside the fingerprint: a digest of the raw skill and MCP
        // configuration.
        start.start_config_fingerprint = None;
    }
    item.attribution_facts.len() != facts
}

/// `item` with one shared server name for the connectors that its tool list
/// knows only by an id, and their calls of one tool added up. `None` when it
/// names no such connector.
pub(crate) fn name_connectors(item: &SnapshotItem) -> Option<SnapshotItem> {
    let shared = |name: &str| without_ids(name, OTHER_CONNECTORS);
    let rows = item.tool_usage.as_ref()?;
    rows.iter().find_map(|row| shared(&row.name))?;
    let mut item = item.clone();
    merge_tool_rows(item.tool_usage.as_mut()?, |name| {
        shared(name).unwrap_or_else(|| name.to_string())
    });
    Some(item)
}

/// The name a session upload may give a tool while names are off: a name on the
/// fixed list of the apps' built-in tools, else one of two shared names. An
/// unknown kind of tool is therefore hidden until it is listed.
fn withheld_tool(name: &str) -> &'static str {
    // Codex sends both `mcp__<server>__<tool>` and a `tools.`-prefixed spelling.
    // The server counts every such name as an MCP call, so nothing else joins it.
    if name.contains("mcp__") {
        return HIDDEN_MCP_NAME;
    }
    // A Codex code cell calls the listed `web.run` as `web__run`; both count there.
    withheld_window_tool(&name.replacen("__", ".", 1))
}

/// Sums the rows that `label` gives one name, in the collector's order (highest
/// count first, then name). False when no name changes.
fn merge_tool_rows<S: AsRef<str>>(
    rows: &mut Vec<SnapshotActivityCount>,
    label: impl Fn(&str) -> S,
) -> bool {
    if rows.iter().all(|row| label(&row.name).as_ref() == row.name) {
        return false;
    }
    let mut merged = BTreeMap::<String, u64>::new();
    for row in rows.drain(..) {
        let total = merged
            .entry(label(&row.name).as_ref().to_string())
            .or_default();
        *total = total.saturating_add(row.count);
    }
    rows.extend(
        merged
            .into_iter()
            .map(|(name, count)| SnapshotActivityCount { name, count }),
    );
    // Stable, so equal counts keep the map's name order.
    rows.sort_by_key(|row| std::cmp::Reverse(row.count));
    true
}

/// Leaves out each skill and agent whose name holds an id, and a source that
/// holds one; returns the number of rows left out. Only where names are sent:
/// the counts sent without names are of the lists as read.
pub(crate) fn leave_out_ids(
    request: &mut ContextFootprintIngestRequest,
    policy: SnapshotUploadPolicy,
) -> usize {
    use crate::composition_kinds::names::named_by_id;
    if !policy.names() {
        return 0;
    }
    let mut left_out = 0;
    for rows in [&mut request.skills, &mut request.custom_agents] {
        let read = rows.len();
        rows.retain_mut(|row| {
            row.source.take_if(|source| named_by_id(source));
            !named_by_id(&row.name)
        });
        left_out += read - rows.len();
    }
    left_out
}

/// Filters a Claude or Codex footprint for upload. Category totals stay, so "MCP
/// tools use 12k tokens" survives without naming a tool. `config_hash` hashed the
/// names, so it is recomputed over what is sent. Builders already gate workspace
/// labels and instruction paths.
pub(crate) fn filter_footprint(request: &mut ContextFootprintIngestRequest, rules: FootprintRules) {
    if !rules.codex_skill_list {
        request.codex_skill_list = None;
        for skill in &mut request.skills {
            skill.o200k_tokens = None;
        }
    }
    if rules.policy.names() {
        return;
    }
    if rules.names_withheld {
        request.names_withheld = Some(NamesWithheld::of(request));
    }
    request.memory_files.clear();
    request.skills.clear();
    request.custom_agents.clear();
    request.mcp_tools.clear();
    let categories = serde_json::to_string(&request.categories).unwrap_or_default();
    let withheld = serde_json::to_string(&request.names_withheld).unwrap_or_default();
    request.config_hash = sha256_hex(&[
        request.counter_source.as_str(),
        categories.as_str(),
        withheld.as_str(),
    ]);
}

#[cfg(test)]
#[path = "upload_policy/tests.rs"]
mod tests;
