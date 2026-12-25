//! Composition kinds: which kind (and part) of context one transcript
//! contributor is.
//!
//! Pure classification over its arguments: no IO and no state beyond a cache
//! the caller owns. The context-composition reader owns reading, the
//! request-1 phase, residency, copied history, local state and upload; this
//! module only answers "what is this content".
//!
//! This is the interface between the two, kept stable so each side can change
//! on its own. Content classifies into the seven kinds_version 2 kinds and
//! their parts (`v2`). The kinds_version 1 kinds and `Part::Unsplit` remain
//! because stored state written by older builds still names them;
//! `codex_cell` gives an `Unsplit` call's whole output to its class.
//! `GitRootCache` looks up repository folders only when built with
//! `GitRootCache::v2`.
//!
//! `shell` holds the lexical shell-command parser shared with the
//! session-start facts, so there is one parser for both.

pub(crate) mod family;
pub(crate) mod names;
pub(crate) mod shell;
mod v2;
pub(crate) use v2::{claude_behind_reminders, message_texts, split_reminders};

use crate::context_footprint::{plain_text, safe_text};
pub(crate) use family::{is_provider, provider};
use serde_json::Value;
use std::path::Path;

// -------------------------------------------------------------------------
// Kinds and parts.
// -------------------------------------------------------------------------

/// Kind of context (the daily row's `category` wire id). Declaration order is
/// the row order inside a day, so the v1 variants keep their original order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    // kinds_version 1: stored state written by older builds still names them.
    HarnessAttachments,
    ShellOutput,
    CodeReads,
    DocReadsMd,
    DocReadsHtml,
    MemoryNotes,
    BrowserAndImages,
    WebFetchSearch,
    AgentResults,
    /// Shared by both versions (`other_tools`).
    OtherTools,
    // kinds_version 2.
    FilesRead,
    CommandOutput,
    ComputerUse,
    WebAndBrowser,
    AutomaticAdditions,
    YourPrompts,
}

impl Kind {
    /// The kinds_version 1 kinds in wire order, for the wire-order test.
    #[cfg(test)]
    pub(crate) const ALL: [Kind; 10] = [
        Kind::HarnessAttachments,
        Kind::ShellOutput,
        Kind::CodeReads,
        Kind::DocReadsMd,
        Kind::DocReadsHtml,
        Kind::MemoryNotes,
        Kind::BrowserAndImages,
        Kind::WebFetchSearch,
        Kind::AgentResults,
        Kind::OtherTools,
    ];

    /// The kinds_version 2 kinds in wire order.
    pub(crate) const V2: [Kind; 7] = [
        Kind::FilesRead,
        Kind::CommandOutput,
        Kind::ComputerUse,
        Kind::WebAndBrowser,
        Kind::OtherTools,
        Kind::AutomaticAdditions,
        Kind::YourPrompts,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Kind::HarnessAttachments => "harness_attachments",
            Kind::ShellOutput => "shell_output",
            Kind::CodeReads => "code_reads",
            Kind::DocReadsMd => "doc_reads_md",
            Kind::DocReadsHtml => "doc_reads_html",
            Kind::MemoryNotes => "memory_notes",
            Kind::BrowserAndImages => "browser_and_images",
            Kind::WebFetchSearch => "web_fetch_search",
            Kind::AgentResults => "agent_results",
            Kind::OtherTools => "other_tools",
            Kind::FilesRead => "files_read",
            Kind::CommandOutput => "command_output",
            Kind::ComputerUse => "computer_use",
            Kind::WebAndBrowser => "web_and_browser",
            Kind::AutomaticAdditions => "automatic_additions",
            Kind::YourPrompts => "your_prompts",
        }
    }
}

/// Part of a kind. A kinds_version 1 kind has no parts (`Unsplit`); stored
/// state written by older builds may still hold one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Part {
    /// kinds_version 1: the kind is not split into parts.
    Unsplit,
    // files_read
    ShellRead,
    FileTool,
    SkillFile,
    InstructionsLater,
    MemoryFile,
    // command_output
    Git,
    Search,
    TestsBuilds,
    OtherCommands,
    // computer_use
    AppControl,
    Screenshots,
    // web_and_browser
    Web,
    Browser,
    // other_tools
    /// Add-on (MCP) results; the server travels with the call's tool key.
    Addon,
    AgentReports,
    BackgroundReports,
    BuiltInOther,
    // automatic_additions
    /// Request-1 content of a session whose start the session-start facts
    /// did not measure.
    StartNotMeasured,
    ToolDescriptionsLater,
    ListsUpdated,
    InstructionsReloaded,
    MemoryReloaded,
    CompactionSummary,
    Reminders,
    Environment,
    HookOutput,
    FilesMentioned,
    FilesChanged,
    Other,
    // your_prompts
    ByYou,
    ByAgent,
}

impl Part {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Part::Unsplit => "unsplit",
            Part::ShellRead => "shell_read",
            Part::FileTool => "file_tool",
            Part::SkillFile => "skill_file",
            Part::InstructionsLater => "instructions_later",
            Part::MemoryFile => "memory_file",
            Part::Git => "git",
            Part::Search => "search",
            Part::TestsBuilds => "tests_builds",
            Part::OtherCommands => "other_commands",
            Part::AppControl => "app_control",
            Part::Screenshots => "screenshots",
            Part::Web => "web",
            Part::Browser => "browser",
            Part::Addon => "addon",
            Part::AgentReports => "agent_reports",
            Part::BackgroundReports => "background_reports",
            Part::BuiltInOther => "built_in_other",
            Part::StartNotMeasured => "start_not_measured",
            Part::ToolDescriptionsLater => "tool_descriptions_later",
            Part::ListsUpdated => "lists_updated",
            Part::InstructionsReloaded => "instructions_reloaded",
            Part::MemoryReloaded => "memory_reloaded",
            Part::CompactionSummary => "compaction_summary",
            Part::Reminders => "reminders",
            Part::Environment => "environment",
            Part::HookOutput => "hook_output",
            Part::FilesMentioned => "files_mentioned",
            Part::FilesChanged => "files_changed",
            Part::Other => "other",
            Part::ByYou => "by_you",
            Part::ByAgent => "by_agent",
        }
    }

    /// The kinds_version 2 kind a part belongs to; `None` for `Unsplit`.
    pub(crate) fn kind(self) -> Option<Kind> {
        Some(match self {
            Part::Unsplit => return None,
            Part::ShellRead
            | Part::FileTool
            | Part::SkillFile
            | Part::InstructionsLater
            | Part::MemoryFile => Kind::FilesRead,
            Part::Git | Part::Search | Part::TestsBuilds | Part::OtherCommands => {
                Kind::CommandOutput
            }
            Part::AppControl | Part::Screenshots => Kind::ComputerUse,
            Part::Web | Part::Browser => Kind::WebAndBrowser,
            Part::Addon | Part::AgentReports | Part::BackgroundReports | Part::BuiltInOther => {
                Kind::OtherTools
            }
            Part::StartNotMeasured
            | Part::ToolDescriptionsLater
            | Part::ListsUpdated
            | Part::InstructionsReloaded
            | Part::MemoryReloaded
            | Part::CompactionSummary
            | Part::Reminders
            | Part::Environment
            | Part::HookOutput
            | Part::FilesMentioned
            | Part::FilesChanged
            | Part::Other => Kind::AutomaticAdditions,
            Part::ByYou | Part::ByAgent => Kind::YourPrompts,
        })
    }
}

// -------------------------------------------------------------------------
// Line context and verdicts.
// -------------------------------------------------------------------------

/// Who wrote a prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Author {
    You,
    Agent,
}

/// Whether a line belongs to the session's first request, and if so whether
/// the session-start facts measured that start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Request1 {
    /// The line is after the first request.
    No,
    /// The session-start facts measured this session's start, so composition
    /// skips the line.
    StartMeasured,
    /// The session-start facts did not measure this session's start, so
    /// composition counts the line under `automatic_additions`
    /// `start_not_measured`.
    StartNotMeasured,
}

/// What the reader knows about the line being classified.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LineCtx<'a> {
    /// Whether the line belongs to the session's first request.
    pub(crate) request_1: Request1,
    /// The folder the session (or this line's command) runs in.
    pub(crate) cwd: Option<&'a Path>,
    /// The transcript writes the client's `rendered` text on attachments.
    pub(crate) file_has_rendered: bool,
    /// Who wrote the session's prompts: `Agent` for a session another agent
    /// or program drives (Claude `isSidechain` or an SDK entry point; Codex
    /// `exec`/subagent sources or an agent-created thread).
    pub(crate) author: Author,
}

impl<'a> LineCtx<'a> {
    /// A kinds_version 2 context.
    pub(crate) fn v2(
        request_1: Request1,
        cwd: Option<&'a Path>,
        file_has_rendered: bool,
        author: Author,
    ) -> Self {
        Self {
            request_1,
            cwd,
            file_has_rendered,
            author,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SkipReason {
    /// Content no kind counts (a record with no text, a role or event that
    /// is not context).
    NotMeasured,
    /// The session-start facts measure request 1.
    RequestOne,
    /// The client's record of the system prompt and tool list.
    PromptSnapshot,
    /// Bookkeeping for tool descriptions loaded later.
    DeferredToolsRecord,
    /// An attachment without `rendered` text in a file that has it.
    Unrendered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Skip(SkipReason),
    Count { kind: Kind, part: Part },
}

/// `mcp__<server>__<tool>` -> (server, tool), split at the first `__` after
/// the prefix; a name with no second `__` is (rest, ""). Lexical only: each
/// caller keeps its own acceptance rules.
pub(crate) fn split_mcp_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("mcp__")?;
    match rest.split_once("__") {
        Some((server, tool)) => Some((server, tool)),
        None => Some((rest, "")),
    }
}

/// The tool a call used: the raw client tool name, `server/tool` for an
/// add-on (MCP) call. Upload labels and consent are the reader's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ToolKey(Box<str>);

impl ToolKey {
    pub(crate) fn new(name: &str) -> Self {
        Self(name.into())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// How a tool call's result counts, decided when the call is seen. The reader
/// keeps it with the open call without looking inside, and splits the
/// result with `codex_cell` (any agent's call).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallClass {
    /// The call's largest share.
    pub(crate) kind: Kind,
    pub(crate) part: Part,
    pub(crate) tool: ToolKey,
    /// The file the call read, joined to the folder the read ran in.
    pub(crate) file: Option<Box<str>>,
    /// Every share when the result shows more than one thing
    /// (a shell command with several parts, a read of several files) or its
    /// one share names an add-on tool. Empty when `kind`, `part` and `file`
    /// are the whole result.
    pub(crate) shares: Box<[CallShare]>,
}

/// One weighted share of a call's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallShare {
    pub(crate) kind: Kind,
    pub(crate) part: Part,
    /// Relative size: shares split the result in proportion.
    pub(crate) weight: u32,
    pub(crate) file: Option<Box<str>>,
    /// The add-on (MCP) tool behind the share, `server/tool`: a code cell's
    /// call names `exec`, not the add-on tools it ran.
    pub(crate) tool: Option<ToolKey>,
}

impl CallClass {
    /// A class from its shares; equal (kind, part, file, tool) shares merge.
    fn from_shares(tool: ToolKey, shares: Vec<CallShare>) -> Self {
        let mut merged: Vec<CallShare> = Vec::with_capacity(shares.len());
        for share in shares {
            match merged.iter_mut().find(|known| {
                (known.kind, known.part, &known.file, &known.tool)
                    == (share.kind, share.part, &share.file, &share.tool)
            }) {
                Some(known) => known.weight = known.weight.saturating_add(share.weight),
                None => merged.push(share),
            }
        }
        let largest = merged
            .iter()
            .enumerate()
            .max_by(|(left_index, left), (right_index, right)| {
                left.weight
                    .cmp(&right.weight)
                    .then(right_index.cmp(left_index))
            })
            .map(|(_, share)| share.clone())
            .unwrap_or(CallShare {
                kind: Kind::OtherTools,
                part: Part::BuiltInOther,
                weight: 1,
                file: None,
                tool: None,
            });
        Self {
            kind: largest.kind,
            part: largest.part,
            tool,
            file: largest.file,
            shares: if merged.len() > 1 || largest.tool.is_some() {
                merged.into_boxed_slice()
            } else {
                Box::default()
            },
        }
    }

    /// The call's shares (one when `shares` is empty).
    fn share_list(&self) -> Vec<CallShare> {
        if self.shares.is_empty() {
            vec![CallShare {
                kind: self.kind,
                part: self.part,
                weight: 1,
                file: self.file.clone(),
                tool: None,
            }]
        } else {
            self.shares.to_vec()
        }
    }
}

// -------------------------------------------------------------------------
// Claude Code.
// -------------------------------------------------------------------------

/// The fields of a Claude Code attachment record classification reads.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ClaudeAttachment<'a> {
    pub(crate) att_type: &'a str,
    /// The attachment's sub-type: `files[].type` of an instructions
    /// attachment (`AutoMem`, `Project`, ...; the reader classifies each
    /// `files[]` entry on its own), or `commandMode` of a `queued_command`
    /// (`prompt`, `task-notification`).
    pub(crate) file_type: Option<&'a str>,
    /// The record carries the client's `rendered` text.
    pub(crate) has_rendered: bool,
}

pub(crate) fn claude_attachment(ctx: &LineCtx, att: &ClaudeAttachment) -> Verdict {
    v2::claude_attachment(ctx, att)
}

/// Whether kinds_version 2 knows a Claude attachment type; unknown types
/// count as `automatic_additions` / `other` (a health counter's input).
#[cfg(test)]
pub(crate) fn claude_attachment_known(att_type: &str) -> bool {
    v2::claude_attachment_known(att_type)
}

/// A `tool_use` block: `name` is "" when the block has none.
pub(crate) fn claude_tool(ctx: &LineCtx, name: &str, input: &Value) -> CallClass {
    v2::claude_tool(ctx, name, input)
}

/// A Bash `tool_use` block's class and command row name, from one shell pass.
pub(crate) fn claude_bash_named(ctx: &LineCtx, input: &Value) -> (CallClass, Option<Box<str>>) {
    v2::claude_bash_named(ctx, input)
}

/// A user record's own text (not a tool result): the whole record, so its
/// flags (`isMeta`, `isCompactSummary`, `isSidechain`, `entrypoint`) count.
pub(crate) fn claude_user_text(ctx: &LineCtx, line: &Value) -> Verdict {
    v2::claude_user_text(ctx, line)
}

/// The skill named by a user record that holds a skill's text.
pub(crate) fn claude_loaded_skill(ctx: &LineCtx, line: &Value) -> Option<Box<str>> {
    names::loaded_skill(v2::claude_user_text_head(line)?, ctx.cwd)
}

/// Image blocks: in a tool result (`call`) or directly in a message. An
/// `Unsplit` call (restored from state an older build stored) keeps the
/// kinds_version 1 kind.
pub(crate) fn image(ctx: &LineCtx, call: Option<&CallClass>) -> Verdict {
    debug_assert!(
        call.map_or(true, |call| call.part != Part::Unsplit),
        "a line got a kinds_version 1 call class"
    );
    if call.map_or(true, |call| call.part != Part::Unsplit) {
        return v2::image(ctx, call);
    }
    Verdict::Count {
        kind: Kind::BrowserAndImages,
        part: Part::Unsplit,
    }
}

// -------------------------------------------------------------------------
// Codex.
// -------------------------------------------------------------------------

/// A function, custom-tool or local-shell call. `input` is the call's own
/// input text: `input` for a custom-tool call, `arguments` for a function
/// call, the action's command for a local-shell call ("" when it has none).
/// Readers pass `namespace/name` when the call has a `namespace`
/// (`mcp__cua_repl/js`, `collaboration/spawn_agent`).
pub(crate) fn codex_call(ctx: &LineCtx, name: Option<&str>, input: &str) -> CallClass {
    v2::codex_call(ctx, name, input)
}

/// An add-on (MCP) call and its result, from its `invocation`.
pub(crate) fn codex_mcp(invocation: &Value, meta: Option<&Value>) -> (CallClass, Option<Surface>) {
    let server = invocation["server"].as_str().unwrap_or_default();
    let tool = invocation["tool"].as_str().unwrap_or_default();
    let surface = codex_surface(server, tool, meta);
    (v2::server_call(server, tool, surface), surface)
}

pub(crate) fn codex_surface(server: &str, tool: &str, meta: Option<&Value>) -> Option<Surface> {
    let (capability, _) = crate::snapshots::codex_tool_surface_from_meta(meta?)?;
    if provider(&format!("{server}/{tool}")) != Some("browser_or_computer") {
        return None;
    }
    match capability {
        "browser.in_app" => Some(Surface::InApp),
        "browser.chrome" => Some(Surface::Chrome),
        "computer.use" => Some(Surface::Computer),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum Surface {
    InApp,
    Chrome,
    Computer,
}

impl Surface {
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::InApp => "in_app_browser",
            Self::Chrome => "chrome_extension",
            Self::Computer => "computer_use",
        }
    }
}

/// An inner item Codex writes between a call and its output
/// (`event_msg` / `item_completed`).
#[derive(Debug, Clone, Copy)]
pub(crate) enum InnerItem<'a> {
    /// `CommandExecution`. `cwd` as written (a `file://` prefix is fine);
    /// `command` is the script: for a `[shell, -lc, script]` array the last
    /// element (see `command_words_script`); `output_chars` is the length of
    /// `aggregated_output`.
    Command {
        cwd: Option<&'a str>,
        command: &'a str,
        parsed: &'a [ParsedCommand<'a>],
        output_chars: u64,
    },
    /// `McpToolCall`; `output_chars` is the length of `result`.
    Mcp {
        server: &'a str,
        surface: Option<Surface>,
        tool: &'a str,
        output_chars: u64,
    },
    /// `Extension` (its `kind`, such as `web.search`) or a nested function
    /// call (`namespace/name`).
    Extension { name: &'a str, output_chars: u64 },
    /// A web search the call ran.
    WebSearch { output_chars: u64 },
}

/// The script of a Codex command array: the last element of
/// `[shell, -lc, script]`, else the words joined by spaces.
#[cfg(test)] // The reader calls `v2::command_words_script` directly.
pub(crate) fn command_words_script(words: &[Value]) -> String {
    v2::command_words_script(words)
}

/// One entry of Codex's own `parsed_cmd` (`read`, `search`, `list_files`,
/// `unknown`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ParsedCommand<'a> {
    pub(crate) kind: &'a str,
    pub(crate) path: Option<&'a str>,
}

/// One share of a call output's tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CellShare {
    pub(crate) kind: Kind,
    pub(crate) part: Part,
    pub(crate) tokens: u64,
    pub(crate) file: Option<Box<str>>,
    /// The add-on (MCP) tool behind the share, `server/tool`.
    pub(crate) tool: Option<ToolKey>,
}

/// Split a call output's tokens: across the inner items the call wrote (a
/// Codex cell, in proportion to each item's output length), else across the
/// call's own shares (any agent's call). The shares sum to `output_tokens`;
/// shares that round to nothing are dropped, keeping at least one. An
/// `Unsplit` class (restored from state an older build stored) takes the
/// call's whole output, inner items or not.
pub(crate) fn codex_cell(
    call: &CallClass,
    items: &[InnerItem],
    output_tokens: u64,
) -> Vec<CellShare> {
    if call.part == Part::Unsplit {
        return vec![CellShare {
            kind: call.kind,
            part: call.part,
            tokens: output_tokens,
            file: call.file.clone(),
            tool: None,
        }];
    }
    let mut cells: Vec<CellShare> = Vec::new();
    let mut add = |shares: Vec<CallShare>, tokens: u64| {
        let weights: Vec<u64> = shares.iter().map(|share| u64::from(share.weight)).collect();
        for (share, tokens) in shares.into_iter().zip(split_tokens(tokens, &weights)) {
            match cells.iter_mut().find(|cell| {
                (cell.kind, cell.part, &cell.file, &cell.tool)
                    == (share.kind, share.part, &share.file, &share.tool)
            }) {
                Some(cell) => cell.tokens += tokens,
                None => cells.push(CellShare {
                    kind: share.kind,
                    part: share.part,
                    tokens,
                    file: share.file,
                    tool: share.tool,
                }),
            }
        }
    };
    if items.is_empty() {
        add(call.share_list(), output_tokens);
    } else {
        for (item, tokens) in items.iter().zip(codex_item_tokens(items, output_tokens)) {
            add(v2::item_shares(item), tokens);
        }
    }
    if cells.iter().any(|cell| cell.tokens > 0) {
        cells.retain(|cell| cell.tokens > 0);
    } else {
        cells.truncate(1);
    }
    cells
}

/// Allocate the output across inner calls, evenly when none has a length.
pub(crate) fn codex_item_tokens(items: &[InnerItem], total: u64) -> Vec<u64> {
    let mut weights: Vec<_> = items.iter().map(InnerItem::output_chars).collect();
    if weights.iter().all(|&weight| weight == 0) {
        weights.fill(1);
    }
    split_tokens(total, &weights)
}

impl InnerItem<'_> {
    pub(crate) fn class(&self, outer: &CallClass) -> CallClass {
        let shares = v2::item_shares(self);
        let tool = shares
            .first()
            .and_then(|s| s.tool.as_ref())
            .unwrap_or(&outer.tool);
        CallClass::from_shares(tool.clone(), shares)
    }

    fn output_chars(&self) -> u64 {
        match *self {
            InnerItem::Command { output_chars, .. }
            | InnerItem::Mcp { output_chars, .. }
            | InnerItem::Extension { output_chars, .. }
            | InnerItem::WebSearch { output_chars } => output_chars,
        }
    }
}

/// One proportional split, shared with the window counter.
pub(crate) use crate::context_counter::split_tokens;

/// An event's payload type, or `compacted` for a rollout checkpoint.
pub(crate) fn codex_event(ctx: &LineCtx, event_type: &str) -> Verdict {
    v2::codex_event(ctx, event_type)
}

/// Codex's label for one content block of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentLabel<'a> {
    /// The message carries no per-block labels (older rollouts).
    Absent,
    /// The block's `content_item_kinds` entry; `None` when it is not a string.
    Present(Option<&'a str>),
}

/// Text another agent sent this Codex thread (an inbound `agent_message`):
/// a prompt written by an agent.
pub(crate) fn codex_agent_message(ctx: &LineCtx) -> Verdict {
    v2::codex_agent_message(ctx)
}

/// One text block of a `message` record, with its role and label; readers
/// pass every text block of both roles.
pub(crate) fn codex_message(ctx: &LineCtx, role: &str, label: ContentLabel, text: &str) -> Verdict {
    v2::codex_message(ctx, role, label, text)
}

// -------------------------------------------------------------------------
// File names.
// -------------------------------------------------------------------------

/// Most folders remembered by one cache.
pub(crate) const MAX_CACHED_FOLDERS: usize = 4096;
/// Once one scan has checked this many paths, new files read get none.
/// Instruction files can add `MAX_CACHED_FOLDERS` more.
pub(crate) const READ_PATHS: usize = 3072;

/// Folder-to-repository lookups shared across one workspace's files. The
/// default looks nothing up and only strips the workspace
/// prefix; `GitRootCache::v2` also finds each folder's checkout root (the
/// nearest folder holding `.git`, one `stat` per folder walked) and that
/// checkout's repository hash (once per root, from the files under `.git`,
/// without running git), so a file in another checkout of the same
/// repository keeps its repo-relative path. Once a map holds
/// `MAX_CACHED_FOLDERS` entries, new folders and roots are not looked up
/// (the file keeps its basename) and `skipped` counts them. The same holds
/// for file paths: past the caller's limit in one scan, a file is counted
/// without a name.
#[derive(Debug)]
pub(crate) struct GitRootCache {
    lookup: bool,
    /// Folder -> its checkout root, or `None` outside any checkout.
    roots: std::collections::HashMap<String, Option<String>>,
    /// Checkout root -> repository hash.
    hashes: std::collections::HashMap<String, Option<String>>,
    /// Lookups not made because a map was full.
    skipped: u64,
    repository_hash: fn(&Path) -> Option<String>,
    /// Files already checked, by the path as logged: the hash of
    /// the repository and the path in it, when that path is plain.
    plain_paths: std::collections::HashMap<String, Option<(String, String)>>,
}

impl Default for GitRootCache {
    fn default() -> Self {
        Self {
            lookup: false,
            roots: Default::default(),
            hashes: Default::default(),
            skipped: 0,
            repository_hash,
            plain_paths: Default::default(),
        }
    }
}

/// Largest `.git` or `commondir` file read.
const MAX_GIT_POINTER_BYTES: u64 = 4096;

/// The repository hash `resolve_repository_identity` gives a checkout root,
/// read from the files git itself reads instead of running git: the hash of
/// the canonical shared git folder (`--git-common-dir`). `<root>/.git` is that
/// folder in a main checkout; in a linked worktree or submodule `.git` is a
/// file naming the checkout's own git folder (`gitdir: ...`), whose
/// `commondir` file, when present, names the shared one. `None` when the
/// folder is not a git folder as git itself checks it: `HEAD` in the git
/// folder, `objects` and `refs` in the shared one.
pub(crate) fn repository_hash(root: &Path) -> Option<String> {
    /// A pointer file's text. Only a regular file is opened, so a FIFO or a
    /// device in its place never blocks the reader.
    fn read_small(path: &Path) -> Option<String> {
        use std::io::Read as _;
        if !path.is_file() {
            return None;
        }
        let mut text = String::new();
        std::fs::File::open(path)
            .ok()?
            .take(MAX_GIT_POINTER_BYTES)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    }
    let dot_git = root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        let text = read_small(&dot_git)?;
        // git reads `gitdir: ` with its space.
        let target = text.lines().next()?.strip_prefix("gitdir: ")?.trim();
        if target.is_empty() {
            return None;
        }
        root.join(target)
    };
    if !git_dir.join("HEAD").is_file() {
        return None;
    }
    let common_dir = match read_small(&git_dir.join("commondir")) {
        Some(text) if !text.trim().is_empty() => git_dir.join(text.trim()),
        _ => git_dir,
    };
    if !common_dir.join("objects").is_dir() || !common_dir.join("refs").is_dir() {
        return None;
    }
    let common_dir = common_dir.canonicalize().unwrap_or(common_dir);
    Some(crate::context_footprint::sha256_hex(&[common_dir
        .to_string_lossy()
        .as_ref()]))
}

impl GitRootCache {
    /// A cache that looks up checkout roots (kinds_version 2).
    pub(crate) fn v2() -> Self {
        Self {
            lookup: true,
            ..Self::default()
        }
    }

    /// Lookups not made because the cache was full (a health counter's
    /// input).
    pub(crate) fn skipped(&self) -> u64 {
        self.skipped
    }

    /// The checkout root holding `folder` (absolute, normalized).
    fn root_of(&mut self, folder: &str) -> Option<String> {
        let mut walked = Vec::new();
        let mut found = None;
        let mut current = Some(Path::new(folder));
        while let Some(dir) = current {
            let key = dir.to_string_lossy();
            if let Some(cached) = self.roots.get(key.as_ref()) {
                found = cached.clone();
                break;
            }
            if self.roots.len() + walked.len() >= MAX_CACHED_FOLDERS {
                self.skipped += 1;
                return None;
            }
            walked.push(key.into_owned());
            if dir.join(".git").symlink_metadata().is_ok() {
                found = Some(dir.to_string_lossy().into_owned());
                break;
            }
            current = dir.parent();
        }
        for dir in walked {
            self.roots.insert(dir, found.clone());
        }
        found
    }

    fn root_hash(&mut self, root: &str) -> Option<String> {
        if let Some(hash) = self.hashes.get(root) {
            return hash.clone();
        }
        if self.hashes.len() >= MAX_CACHED_FOLDERS {
            self.skipped += 1;
            return None;
        }
        let hash = (self.repository_hash)(Path::new(root));
        self.hashes.insert(root.to_string(), hash.clone());
        hash
    }

    /// `raw` relative to its checkout root, when that checkout is the
    /// workspace's repository.
    fn in_repository(&mut self, raw: &str, ws_repo_hash: &str) -> Option<String> {
        let folder = Path::new(raw).parent()?.to_str()?;
        let root = self.root_of(folder)?;
        if self.root_hash(&root).as_deref() != Some(ws_repo_hash) {
            return None;
        }
        Path::new(raw)
            .strip_prefix(&root)
            .ok()
            .map(|rel| rel.to_string_lossy().into_owned())
            .filter(|rel| !rel.is_empty())
    }
}

impl GitRootCache {
    /// A file's path in the checkout of this repository that
    /// holds it, or `None` unless the path is provably plain (`plain_path`).
    /// Each path is checked once per scan, up to `paths` of them. Nothing is
    /// kept for the next one.
    pub(crate) fn path_in_repository(
        &mut self,
        raw: &str,
        hash: &str,
        paths: usize,
    ) -> Option<String> {
        if !self.lookup {
            return None;
        }
        if !self.plain_paths.contains_key(raw) {
            if self.plain_paths.len() >= paths {
                self.skipped += 1;
                return None;
            }
            let plain = plain_path(raw).and_then(|(root, relative)| {
                Some((self.root_hash(root.to_str()?)?, relative.to_string()))
            });
            self.plain_paths.insert(raw.to_string(), plain);
        }
        let (repository, relative) = self.plain_paths.get(raw)?.as_ref()?;
        (repository == hash).then(|| relative.clone())
    }
}

/// The checkout root and the path below it, for a path that is plain: a real
/// file at the end, real folders from the root down to it, no link at any
/// step, no `..`, and no other checkout on the way. This proves the good case
/// and lists no bad ones: whatever is not proven, also by an error, is `None`.
fn plain_path(raw: &str) -> Option<(&Path, &str)> {
    let normal = |part: &str| !matches!(part, "" | "." | "..");
    if !raw.strip_prefix('/')?.split('/').all(normal) {
        return None;
    }
    let file = Path::new(raw);
    if !file.symlink_metadata().ok()?.is_file() {
        return None;
    }
    // The first folder with a `.git` is the root, so none lies below it.
    for folder in file.ancestors().skip(1) {
        if !folder.symlink_metadata().ok()?.is_dir() {
            return None;
        }
        match folder.join(".git").symlink_metadata() {
            Ok(_) => return Some((folder, file.strip_prefix(folder).ok()?.to_str()?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

/// Make a transcript-referenced path safe for the aggregate payload: strip the
/// workspace prefix to a repo-relative path (with a `GitRootCache::v2`, also
/// the root of another checkout of the workspace's repository), else reduce to
/// a bare basename. Returns `None` when even the basename would leak a
/// path/secret.
pub(crate) fn repo_relative(
    raw: &str,
    workspace: &Path,
    ws_repo_hash: Option<&str>,
    cache: &mut GitRootCache,
) -> Option<String> {
    let normalized;
    let raw = if cache.lookup && raw.starts_with('/') {
        normalized = shell::normalize_lexically(raw);
        normalized.as_str()
    } else {
        raw
    };
    let candidate = Path::new(raw)
        .strip_prefix(workspace)
        .ok()
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .filter(|rel| !rel.is_empty())
        .or_else(|| {
            let hash = ws_repo_hash.filter(|_| cache.lookup && raw.starts_with('/'))?;
            cache.in_repository(raw, hash)
        })
        .or_else(|| {
            Path::new(raw)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        })?;
    if candidate.starts_with('/')
        || candidate.starts_with('~')
        || candidate.starts_with('\\')
        || candidate.contains("..")
        || candidate.contains(":/")
        || candidate.contains(":\\")
    {
        return None;
    }
    // Reuse the footprint secret/path guard; require the value to survive it.
    let safe = safe_text(&candidate, 512)?;
    if safe != candidate {
        // safe_text collapses internal whitespace; a name that changed under
        // normalization is suspicious, keep the normalized form only if it is
        // still a plain relative token.
        if safe.starts_with('/') || safe.contains("..") {
            return None;
        }
    }
    Some(safe.chars().take(512).collect())
}

// -------------------------------------------------------------------------
// Memory paths.
// -------------------------------------------------------------------------

/// Auto-memory recall channel: basename `MEMORY.md`, or `AutoMem/`, or
/// `/memory/` in the path (either separator).
pub(crate) fn is_memory_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let basename = path.rsplit(['/', '\\']).next().unwrap_or("");
    if basename == "MEMORY.md" {
        return true;
    }
    path.contains("AutoMem/")
        || path.contains("AutoMem\\")
        || path.contains("/memory/")
        || path.contains("\\memory\\")
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v2;
