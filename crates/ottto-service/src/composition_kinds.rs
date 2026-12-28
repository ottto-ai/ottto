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
//! `GitRootCache` alone looks at the disk: which repository a file is in.
//!
//! `shell` holds the lexical shell-command parser shared with the
//! session-start facts, so there is one parser for both.

pub(crate) mod family;
pub(crate) mod names;
pub(crate) mod shell;
mod v2;
pub(crate) use v2::{claude_behind_reminders, message_texts, split_reminders, CLAUDE_FROM_SESSION};

use crate::context_footprint::plain_text;
pub(crate) use family::{is_provider, provider};
use serde_json::Value;
use std::borrow::Cow;
use std::path::{Path, PathBuf};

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
    /// The program of a shell command behind the share, from the closed list.
    pub(crate) command: Option<Box<str>>,
    /// The most lines that program shows, where the command sets a limit.
    pub(crate) lines: Option<u32>,
}

impl CallClass {
    /// A class from its shares. Shares that differ in weight only merge. A
    /// shell command's main share is its first, else the largest is.
    fn from_shares(tool: ToolKey, shares: Vec<CallShare>) -> Self {
        let mut merged: Vec<CallShare> = Vec::with_capacity(shares.len());
        for share in shares {
            match merged.iter_mut().find(|known| {
                (known.kind, known.part, &known.file, &known.tool)
                    == (share.kind, share.part, &share.file, &share.tool)
                    && (&known.command, known.lines) == (&share.command, share.lines)
            }) {
                Some(known) => known.weight = known.weight.saturating_add(share.weight),
                None => merged.push(share),
            }
        }
        let shell = merged.first().is_some_and(|share| share.command.is_some());
        let largest = merged[..if shell { 1 } else { merged.len() }]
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
                command: None,
                lines: None,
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
                command: None,
                lines: None,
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
    /// Another session sent it, by the sender Claude Code writes beside it.
    pub(crate) from_session: bool,
}

impl<'a> ClaudeAttachment<'a> {
    pub(crate) fn of(att: &'a Value) -> Self {
        let text = |value: &'a Value| value.as_str();
        Self {
            att_type: text(&att["type"]).unwrap_or(""),
            file_type: text(&att["files"][0]["type"]).or_else(|| text(&att["commandMode"])),
            has_rendered: att.get("rendered").is_some(),
            from_session: att["origin"]["kind"] == CLAUDE_FROM_SESSION,
        }
    }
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
    /// element (see `command_words_script`); `output_chars` and `output_lines`
    /// are the length of `aggregated_output`.
    Command {
        cwd: Option<&'a str>,
        command: &'a str,
        output_chars: u64,
        output_lines: Option<u64>,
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
/// `[shell, -lc, script]`, else the words as one command, quoted where needed.
pub(crate) fn command_words_script(words: &[Value]) -> String {
    v2::command_words_script(words)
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
    cell_parts(call, items, output_tokens, None, |_, _, _, _| {})
}

/// Report each contribution in item order before equal cells are joined.
/// A repeated file still counts as a single read in the output. `lines` are
/// the lines of an output without items.
pub(crate) fn cell_parts(
    call: &CallClass,
    items: &[InnerItem],
    output_tokens: u64,
    lines: Option<u64>,
    mut part: impl FnMut(usize, &CallShare, u64, bool),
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
    let mut add = |index, shares: Vec<CallShare>, tokens: u64, lines| {
        let weights = v2::line_weights(&shares, lines);
        for (share, tokens) in shares.into_iter().zip(split_tokens(tokens, &weights)) {
            let existing = cells.iter_mut().find(|cell| {
                (cell.kind, cell.part, &cell.file, &cell.tool)
                    == (share.kind, share.part, &share.file, &share.tool)
            });
            if tokens != 0 {
                part(
                    index,
                    &share,
                    tokens,
                    existing.as_ref().is_none_or(|cell| cell.tokens == 0),
                );
            }
            match existing {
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
        add(0, call.share_list(), output_tokens, lines);
    } else {
        for (i, (item, tokens)) in items
            .iter()
            .zip(codex_item_tokens(items, output_tokens))
            .enumerate()
        {
            add(i, v2::item_shares(item), tokens, item.output_lines());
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
    /// The item's class and, for a shell command, the name of its main part.
    pub(crate) fn class(&self, outer: &CallClass) -> (CallClass, Option<Box<str>>) {
        let shares = v2::item_shares(self);
        let tool = shares
            .first()
            .and_then(|s| s.tool.as_ref())
            .unwrap_or(&outer.tool);
        let command = shares.first().and_then(|share| share.command.clone());
        (CallClass::from_shares(tool.clone(), shares), command)
    }

    pub(crate) fn output_lines(&self) -> Option<u64> {
        match *self {
            InnerItem::Command { output_lines, .. } => output_lines,
            _ => None,
        }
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
pub(crate) use v2::line_weights;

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

/// Most checkouts, and most file paths, remembered by one cache. At the limit
/// a new checkout is not looked up and `skipped` counts it; the paths are
/// forgotten and checked again when they come back, so no path goes unchecked.
pub(crate) const MAX_CACHED_FOLDERS: usize = 4096;

/// Which repository a file is in, shared by every scope of one scan: each
/// checkout's repository hash is read once (from the files under `.git`,
/// without running git), so a file in any checkout of the scope's repository
/// has its path there.
pub(crate) struct GitRootCache {
    /// The folder `~/` stands for.
    pub(crate) home: Option<PathBuf>,
    /// Checkout root -> its repository.
    hashes: std::collections::HashMap<String, Option<Repository>>,
    /// Checkouts not looked up because `hashes` was full.
    skipped: u64,
    /// Paths checked in this scan.
    checked: u64,
    repository: fn(&Path, Option<&Path>, u32) -> Option<Repository>,
    /// The account this process runs under.
    user: u32,
    /// Files already checked, by the path as logged, when that path is plain.
    plain_paths: std::collections::HashMap<String, Option<Plain>>,
    /// Whether something is at a full path outside the repository.
    present: std::collections::HashMap<String, bool>,
}

#[cfg(test)]
thread_local! {
    pub(crate) static ASKED: std::cell::RefCell<std::collections::BTreeSet<PathBuf>> =
        Default::default();
}

/// Every path `GitRootCache` asks the disk about goes through here, so a test
/// can name them.
fn asked<P: AsRef<Path>>(path: P) -> P {
    #[cfg(test)]
    ASKED.with_borrow_mut(|all| all.insert(path.as_ref().to_path_buf()));
    path
}

/// Where a file with a plain path lies.
enum Plain {
    /// The root of the checkout, and the path in it.
    Checkout(String, String),
    /// In the home folder and no checkout.
    Home,
}

/// The repository of a checkout.
pub(crate) struct Repository {
    pub(crate) hash: String,
    /// The folder name of the main checkout, as `resolve_repository_identity`
    /// has it. `None` where the place alone says whose folder it is, or where
    /// the checkout, its main one or a git folder belongs to another account.
    pub(crate) name: Option<String>,
}

/// A `.git` or `commondir` file larger than this is not read.
const MAX_GIT_POINTER_BYTES: u64 = 4096;

/// The repository hash `resolve_repository_identity` gives a checkout root,
/// read from the files git itself reads instead of running git: the hash of
/// the canonical shared git folder (`--git-common-dir`). `<root>/.git` is that
/// folder in a main checkout; in a linked worktree or submodule `.git` is a
/// file naming the checkout's own git folder (`gitdir: ...`), whose
/// `commondir` file, when present, names the shared one. `None` when the
/// folder is not a git folder as git itself checks it: `HEAD` in the git
/// folder, `objects` and `refs` in the shared one.
pub(crate) fn repository(root: &Path, home: Option<&Path>, user: u32) -> Option<Repository> {
    use std::os::unix::fs::MetadataExt as _;
    repository_owned(root, home, &|folder| {
        asked(folder)
            .metadata()
            .is_ok_and(|entry| entry.uid() == user)
    })
}

/// `owned` tells whether a folder belongs to the account that asks.
fn repository_owned(
    root: &Path,
    home: Option<&Path>,
    owned: &dyn Fn(&Path) -> bool,
) -> Option<Repository> {
    /// A pointer file's text. The file is opened once, without waiting for a
    /// writer, and its kind and size are checked on the open file. Like git,
    /// this follows links.
    fn read_small(path: &Path) -> Option<String> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let file = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(asked(path))
            .ok()?;
        let bytes = crate::context_footprint::read_regular(&file, MAX_GIT_POINTER_BYTES)?;
        String::from_utf8(bytes).ok()
    }
    let dot_git = root.join(".git");
    let git_dir = if asked(&dot_git).is_dir() {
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
    if !asked(git_dir.join("HEAD")).is_file() {
        return None;
    }
    let (common_dir, linked) = match read_small(&git_dir.join("commondir")) {
        Some(text) if !matches!(text.trim(), "" | ".") => (git_dir.join(text.trim()), true),
        _ => (git_dir.clone(), false),
    };
    if !asked(common_dir.join("objects")).is_dir() || !asked(common_dir.join("refs")).is_dir() {
        return None;
    }
    let own = owned(root) && owned(&git_dir) && owned(&common_dir);
    // An unresolved folder can still be compared. It gives no name.
    let real = asked(&common_dir).canonicalize().ok();
    let resolved = real.is_some();
    let common_dir = real.unwrap_or(common_dir);
    let hash = crate::context_footprint::sha256_hex(&[common_dir.to_string_lossy().as_ref()]);
    let name = asked(root).canonicalize().ok().and_then(|root| {
        let main = crate::context_footprint::main_checkout_dir(&common_dir);
        let hidden = |folder: &Path| names_an_owner(folder, home);
        let place = main.unwrap_or(&common_dir);
        let linked_to = main.filter(|_| linked);
        // The disk is asked about the main checkout only at its real path.
        let own = own && resolved && linked_to.is_none_or(owned);
        let named = linked_to.unwrap_or(&root);
        (own && !hidden(&root) && !hidden(place))
            .then(|| named.file_name()?.to_str().map(str::to_string))?
    });
    Some(Repository { hash, name })
}

#[cfg(test)]
pub(crate) fn repository_hash(root: &Path) -> Option<String> {
    repository(root, None, user()).map(|found| found.hash)
}

pub(crate) fn user() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Whether a checkout at this real path gives no name: the home folder of any
/// account or a folder above it, a folder of another account, also on another
/// disk, the agents' own folders, and the top folder of a disk or a cloud
/// drive. Compared without case, as the disk does.
fn names_an_owner(folder: &Path, home: Option<&Path>) -> bool {
    let lower = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
    let folder = lower(folder);
    let folder = match folder.strip_prefix("/system/volumes/data") {
        Ok(rest) => Path::new("/").join(rest),
        Err(_) => folder,
    };
    let home = home.map(lower);
    if folder.parent().is_none() || home.as_ref().is_some_and(|h| h.starts_with(&folder)) {
        return true;
    }
    let of_account = |place: &Path, root: &str| {
        let Ok(rest) = place.strip_prefix(root.to_lowercase()) else {
            return false;
        };
        let mut parts = rest.components();
        let shared = parts
            .next()
            .is_some_and(|part| part.as_os_str() == "shared");
        parts.next().is_none() || !(shared || home.as_ref().is_some_and(|h| folder.starts_with(h)))
    };
    use ottto_protocol::path_roots;
    let account = |place: &Path| {
        of_account(place, path_roots::users()) || of_account(place, path_roots::home())
    };
    let on_disk = folder.strip_prefix("/volumes").ok().map(|rest| {
        let inside: PathBuf = rest.components().skip(1).collect();
        Path::new("/").join(inside)
    });
    if account(&folder) || on_disk.as_deref().is_some_and(account) {
        return true;
    }
    let mut agents = (home.iter()).flat_map(|home| [".claude", ".codex"].map(|own| home.join(own)));
    if agents.any(|own| folder.starts_with(own)) {
        return true;
    }
    let drives = home.iter().flat_map(|home| {
        ["library/cloudstorage", "library/mobile documents"].map(|drives| home.join(drives))
    });
    (drives.chain([PathBuf::from("/volumes")]))
        .any(|top| folder == top || folder.parent() == Some(top.as_path()))
}

impl GitRootCache {
    pub(crate) fn v2() -> Self {
        Self {
            home: crate::snapshot_sync::home_dir().ok(),
            hashes: Default::default(),
            skipped: 0,
            checked: 0,
            repository,
            user: user(),
            plain_paths: Default::default(),
            present: Default::default(),
        }
    }

    pub(crate) fn checked(&self) -> u64 {
        self.checked
    }

    /// Checkouts not looked up because the cache was full (a health
    /// counter's input).
    pub(crate) fn skipped(&self) -> u64 {
        self.skipped
    }

    fn root_repository(&mut self, root: &str) -> Option<&Repository> {
        if self.hashes.contains_key(root) {
            return self.hashes.get(root)?.as_ref();
        }
        if self.hashes.len() >= MAX_CACHED_FOLDERS {
            self.skipped += 1;
            return None;
        }
        let found = (self.repository)(Path::new(root), self.home.as_deref(), self.user);
        self.hashes
            .entry(root.to_string())
            .or_insert(found)
            .as_ref()
    }

    /// The full path to check for a file a call named: `~/` is the home
    /// folder, and a path after `FROM_ROOT` is below the root of the checkout
    /// that holds the folder, `None` without one.
    pub(crate) fn full_path<'a>(&self, raw: &'a str) -> Option<Cow<'a, str>> {
        let below_home = |raw: &'a str| match raw.strip_prefix('~') {
            Some(path) if path.is_empty() || path.starts_with('/') => {
                let full = format!("{}{path}", self.home.as_ref()?.to_str()?);
                Some(Cow::from(shell::normalize_lexically(&full)))
            }
            _ => Some(raw.into()),
        };
        let Some((folder, path)) = raw.split_once(shell::FROM_ROOT) else {
            return below_home(raw);
        };
        let folder = below_home(folder)?;
        // Git looks for the root from the real folder, not from a link to it.
        let folder = folder.starts_with('/').then_some(Path::new(&*folder))?;
        let folder = asked(folder).canonicalize().ok()?;
        let is_root = |folder: &&Path| asked(folder.join(".git")).symlink_metadata().is_ok();
        let full = folder.ancestors().find(is_root)?.join(path);
        Some(full.to_str()?.to_string().into())
    }

    /// A file's path in the checkout of this repository that
    /// holds it, or `None` unless the path is provably plain (`plain_path`).
    pub(crate) fn path_in_repository(&mut self, raw: &str, hash: &str) -> Option<String> {
        let (repository, relative) = self.file_in_checkout(raw)?;
        (repository.hash == hash).then(|| relative.to_string())
    }

    /// The repository whose checkout holds a file, and the file's path in it.
    /// The disk is asked once a scan for each path.
    pub(crate) fn file_in_checkout(&mut self, raw: &str) -> Option<(&Repository, &str)> {
        self.look_up(raw);
        let Plain::Checkout(root, _) = self.plain_paths.get(raw)?.as_ref()? else {
            return None;
        };
        let root = root.clone();
        self.root_repository(&root)?;
        let Plain::Checkout(_, relative) = self.plain_paths.get(raw)?.as_ref()? else {
            return None;
        };
        Some((self.hashes.get(&root)?.as_ref()?, relative))
    }

    /// Whether a file lies in the home folder and in no checkout. Asks what
    /// `file_in_checkout` asks, and opens nothing.
    pub(crate) fn is_home_file(&mut self, raw: &str) -> bool {
        self.look_up(raw);
        matches!(self.plain_paths.get(raw), Some(Some(Plain::Home)))
    }

    fn look_up(&mut self, raw: &str) {
        if self.plain_paths.contains_key(raw) {
            return;
        }
        if self.plain_paths.len() >= MAX_CACHED_FOLDERS {
            self.plain_paths.clear();
        }
        self.checked += 1;
        self.plain_paths
            .insert(raw.to_string(), plain_path(raw, self.home.as_deref()));
    }

    /// Whether something is at this full path. The disk is asked once a scan,
    /// however often the file is read.
    pub(crate) fn is_present(&mut self, full: &str) -> bool {
        if let Some(present) = self.present.get(full) {
            return *present;
        }
        if self.present.len() >= MAX_CACHED_FOLDERS {
            self.present.clear();
        }
        self.checked += 1;
        let present = asked(Path::new(full)).symlink_metadata().is_ok();
        self.present.insert(full.to_string(), present);
        present
    }
}

/// Where a file lies whose path is plain: a real file at the end, real folders
/// from the root down to it, no link at any step, no `..`, and no other
/// checkout on the way. In no checkout it is below the home folder, on the home
/// folder's disk and of the same owner. This proves the good cases and lists no
/// bad ones: whatever is not proven, also by an error, is `None`.
fn plain_path(raw: &str, home: Option<&Path>) -> Option<Plain> {
    use std::os::unix::fs::MetadataExt;
    let normal = |part: &str| !matches!(part, "" | "." | "..");
    if !raw.strip_prefix('/')?.split('/').all(normal) {
        return None;
    }
    let file = Path::new(raw);
    let found = asked(file).symlink_metadata().ok()?;
    if !found.is_file() {
        return None;
    }
    let mut in_home = false;
    // The first folder with a `.git` is the root, so none lies below it.
    for folder in file.ancestors().skip(1) {
        let real = asked(folder).symlink_metadata().ok()?;
        if !real.is_dir() {
            return None;
        }
        in_home |= Some(folder) == home && (real.dev(), real.uid()) == (found.dev(), found.uid());
        match asked(folder.join(".git")).symlink_metadata() {
            Ok(_) => {
                let path = file.strip_prefix(folder).ok()?.to_str()?;
                return Some(Plain::Checkout(folder.to_str()?.into(), path.into()));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    in_home.then_some(Plain::Home)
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
