//! kinds_version 2 classification: the seven kinds and their parts.
//!
//! Rules, in the order they apply to one line:
//! - Never counted: the Claude client's `prompt_snapshot` (its own record of
//!   the system prompt and tool list) and `deferred_tools_record`
//!   (bookkeeping); in a file whose attachments carry the client's `rendered`
//!   text, an attachment without it never reached the model.
//! - Request 1: skipped when the session-start facts measured that start,
//!   else counted as `automatic_additions` / `start_not_measured`.
//! - Everything else by what it is. A Codex surface tag can identify a browser.
//!   Otherwise use the server name after unwrapping remote devices. Browser
//!   servers themselves have a tool called `computer`.

use super::names::{one_command, USUAL_LINES};
use super::shell::{
    is_script_flag, join_to, shell_output, ShellClass, ShellOutput, ShellSegment, Shown, FROM_ROOT,
    SHELLS,
};
use super::{
    is_memory_path, names, split_mcp_name, Author, CallClass, CallShare, ContentLabel, InnerItem,
    Kind, LineCtx, Part, Request1, SkipReason, Surface, ToolKey, Verdict,
};
use serde_json::Value;
use std::cmp::Reverse;
use std::path::Path;

fn count(part: Part) -> Verdict {
    Verdict::Count {
        kind: part.kind().unwrap_or(Kind::AutomaticAdditions),
        part,
    }
}

/// The verdict for request-1 content, when the line is in request 1.
fn request_1(ctx: &LineCtx) -> Option<Verdict> {
    match ctx.request_1 {
        Request1::No => None,
        Request1::StartMeasured => Some(Verdict::Skip(SkipReason::RequestOne)),
        Request1::StartNotMeasured => Some(count(Part::StartNotMeasured)),
    }
}

fn prompt(ctx: &LineCtx, agent_written: bool) -> Verdict {
    if agent_written || ctx.author == Author::Agent {
        count(Part::ByAgent)
    } else {
        count(Part::ByYou)
    }
}

// -------------------------------------------------------------------------
// Files.
// -------------------------------------------------------------------------

/// Instruction files an agent loads on its own; reading one is
/// `instructions_later`.
const INSTRUCTION_FILES: [&str; 5] = [
    "AGENTS.md",
    "AGENTS.override.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
];

/// The files_read part of a read of `path`: skill, memory and instruction
/// files have their own parts; everything else takes `default`.
pub(super) fn read_part(path: &str, default: Part) -> Part {
    let basename = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if basename == "SKILL.md" {
        Part::SkillFile
    } else if is_memory_file(path) {
        Part::MemoryFile
    } else if INSTRUCTION_FILES.contains(&basename) {
        Part::InstructionsLater
    } else {
        default
    }
}

/// Auto-memory files: `MEMORY.md`, anything under `AutoMem/`, and Markdown
/// notes under a `memory/` folder (a source folder named `memory` is code).
fn is_memory_file(path: &str) -> bool {
    let markdown = path.to_ascii_lowercase().ends_with(".md");
    is_memory_path(path) && (markdown || path.contains("AutoMem/") || path.contains("AutoMem\\"))
}

fn read_share(path: Option<&str>, default: Part, weight: u32) -> CallShare {
    CallShare {
        kind: Kind::FilesRead,
        part: path.map_or(default, |path| {
            // The folder git ran in does not tell what was read.
            let path = path.split_once(FROM_ROOT).map_or(path, |(_, path)| path);
            read_part(path, default)
        }),
        weight,
        file: path.map(Into::into),
        tool: None,
        command: None,
        lines: None,
    }
}

fn share(part: Part, weight: u32) -> CallShare {
    CallShare {
        kind: part.kind().unwrap_or(Kind::OtherTools),
        part,
        weight,
        file: None,
        tool: None,
        command: None,
        lines: None,
    }
}

/// The share of an add-on (MCP) tool's result, labelled `server/tool`.
fn server_share(server: &str, tool: &str, part: Part) -> CallShare {
    CallShare {
        tool: Some(ToolKey::new(&format!("{server}/{tool}"))),
        ..share(part, 1)
    }
}

/// Least common multiple of 1..=16: every read's path count divides it, so
/// equal shares stay whole numbers.
const SEGMENT_WEIGHT: u32 = 720_720;

/// A shell command's output by the kind of work and the program that printed
/// it, the main part first: the one with the largest line limit. A part's line
/// limit is its amount, and the parts without one share the rest. Where the
/// limits do not tell how much was printed, every part has an equal share and
/// the programs of one kind share a row.
pub(super) fn shell_shares(output: &ShellOutput) -> Vec<CallShare> {
    let mut parts: Vec<&ShellSegment> = output.segments.iter().collect();
    if !output.uneven {
        let one = |part: &ShellSegment| part.shown.lines == Some(1);
        let longer = parts.iter().any(|part| !one(part));
        // One line beside others is no part of its own, unless a file is named.
        let named = parts.iter().position(|part| part.shown.name.is_some());
        let only = (!longer).then_some(named.unwrap_or(0));
        let keeps = |(at, part): &(usize, &ShellSegment)| {
            !one(part) || !part.paths.is_empty() || only == Some(*at)
        };
        parts = parts
            .into_iter()
            .enumerate()
            .filter(keeps)
            .map(|(_, part)| part)
            .collect();
    }
    // The first of the largest, a known program before an unknown one.
    let main = (0..parts.len()).min_by_key(|&i| {
        let Shown { name, lines } = parts[i].shown;
        let unknown = name.is_none_or(|name| name == "other");
        (Reverse(lines.unwrap_or(USUAL_LINES)), unknown)
    });
    let Some(main) = main else {
        // Only writes or directory changes: what it prints is errors.
        return vec![CallShare {
            command: Some("other".into()),
            ..share(Part::OtherCommands, 1)
        }];
    };
    parts[..=main].rotate_right(1);
    let mut shares: Vec<(CallShare, Shown)> = Vec::new();
    for part in parts {
        let shown = part.shown;
        let lines = shown.lines.filter(|_| !output.uneven);
        let lines = lines.map(|lines| u32::try_from(lines).unwrap_or(u32::MAX));
        let files = part.paths.len().clamp(1, 16);
        let weight = SEGMENT_WEIGHT / files as u32;
        let paths = part.paths.iter().take(16).map(|path| Some(path.as_str()));
        for path in paths.chain(part.paths.is_empty().then_some(None)) {
            let share = match part.class {
                ShellClass::Read => read_share(path, Part::ShellRead, weight),
                ShellClass::Git => share(Part::Git, weight),
                ShellClass::Search => share(Part::Search, weight),
                ShellClass::TestsBuilds => share(Part::TestsBuilds, weight),
                ShellClass::Other => share(Part::OtherCommands, weight),
            };
            shares.push((CallShare { lines, ..share }, shown));
        }
    }
    // Each kind's programs, with one name where the amounts are not known.
    let mut kinds: Vec<(Part, Vec<Shown>)> = Vec::new();
    for (share, shown) in shares.iter().filter(|_| output.uneven) {
        match kinds.iter_mut().find(|(part, _)| *part == share.part) {
            Some((_, programs)) => programs.push(*shown),
            None => kinds.push((share.part, vec![*shown])),
        }
    }
    let joined: Vec<(Part, Box<str>)> = (kinds.iter())
        .map(|(part, programs)| (*part, one_command(programs)))
        .collect();
    let mut shares: Vec<CallShare> = shares
        .into_iter()
        .map(|(share, shown)| {
            let joined = joined.iter().find(|(part, _)| *part == share.part);
            let own = || shown.name.unwrap_or("other").into();
            CallShare {
                command: Some(joined.map_or_else(own, |(_, name)| name.clone())),
                ..share
            }
        })
        .collect();
    // The call counts beside the skill its main program read.
    let skill =
        |share: &CallShare| share.part == Part::SkillFile && share.command == shares[0].command;
    if let Some(skill) = shares.iter().position(skill) {
        shares[..=skill].rotate_right(1);
    }
    shares
}

/// How the shares divide an output of `lines` lines.
pub(crate) fn line_weights(shares: &[CallShare], lines: Option<u64>) -> Vec<u64> {
    let limited = |share: &CallShare| {
        let lines = share.lines?;
        Some(u64::from(share.weight) * u64::from(lines))
    };
    let open = shares.iter().filter(|share| share.lines.is_none());
    let open: u64 = open.map(|share| u64::from(share.weight)).sum();
    // The lines the parts without a limit share. Each is taken to have shown one,
    // also when the limits leave fewer.
    let rest = lines.map_or(open * USUAL_LINES, |lines| {
        let known: u64 = shares.iter().filter_map(limited).sum();
        let all = lines.saturating_mul(SEGMENT_WEIGHT.into());
        all.saturating_sub(known).max(open)
    });
    let part = |weight: u32| u128::from(weight) * u128::from(rest) / u128::from(open.max(1));
    // No part of `rest` is larger than it.
    let weigh = |share| limited(share).unwrap_or_else(|| part(share.weight) as u64);
    shares.iter().map(weigh).collect()
}

// -------------------------------------------------------------------------
// Add-on servers.
// -------------------------------------------------------------------------

/// Browser add-on servers (lowercase, `-` as `_`). A plugin (`plugin_<p>_<s>`)
/// or connector (`claude_ai_<s>`) form ends with the same name.
const BROWSER_SERVERS: [&str; 7] = [
    "claude_browser",
    "claude_in_chrome",
    "control_chrome",
    "claude_preview",
    "puppeteer",
    "browser_use",
    "browsermcp",
];

/// Browser server names matched anywhere in the name (`chrome_devtools_mcp`).
const BROWSER_SERVER_WORDS: [&str; 2] = ["chrome_devtools", "playwright"];

/// Computer-use add-on servers, same form.
const COMPUTER_SERVERS: [&str; 3] = ["computer_use", "cua_repl", "remote_devices"];

/// Kind and part of an add-on (MCP) result, shared by calls and inner items.
fn server_part(server: &str, tool: &str, surface: Option<Surface>) -> Part {
    let server = server.to_ascii_lowercase().replace('-', "_");
    if matches!(surface, Some(Surface::InApp | Surface::Chrome))
        || server.ends_with("remote_devices")
            && super::provider(&format!("{server}/{tool}")) == Some("in_app_browser")
    {
        return Part::Browser;
    }
    if surface == Some(Surface::Computer)
        || COMPUTER_SERVERS.iter().any(|name| server.ends_with(name))
    {
        let tool = tool.to_ascii_lowercase();
        return if tool.contains("screenshot") || tool.contains("zoom") {
            Part::Screenshots
        } else {
            Part::AppControl
        };
    }
    if BROWSER_SERVERS.iter().any(|name| server.ends_with(name))
        || BROWSER_SERVER_WORDS
            .iter()
            .any(|word| server.contains(word))
    {
        return Part::Browser;
    }
    // Codex's own thread tools report other threads' work.
    if server == "codex_app" {
        return Part::AgentReports;
    }
    Part::Addon
}

pub(super) fn server_call(server: &str, tool: &str, surface: Option<Surface>) -> CallClass {
    let part = server_part(server, tool, surface);
    let share = server_share(server, tool, part);
    CallClass::from_shares(ToolKey::new(&format!("{server}/{tool}")), vec![share])
}

// -------------------------------------------------------------------------
// Claude Code.
// -------------------------------------------------------------------------

/// Claude attachment types and their parts. Types not listed count as
/// `automatic_additions` / `other`.
const CLAUDE_ATTACHMENT_PARTS: [(&str, Part); 45] = [
    ("nested_memory", Part::InstructionsLater),
    ("invoked_skills", Part::InstructionsReloaded),
    ("deferred_tools_delta", Part::ToolDescriptionsLater),
    ("skill_listing", Part::ListsUpdated),
    ("agent_listing_delta", Part::ListsUpdated),
    ("mcp_instructions_delta", Part::ListsUpdated),
    ("skill_mention", Part::ListsUpdated),
    ("total_tokens_reminder", Part::Reminders),
    ("silent_turn_reminder", Part::Reminders),
    ("task_reminder", Part::Reminders),
    ("todo_reminder", Part::Reminders),
    ("batching_reminder_sent", Part::Reminders),
    ("critical_system_reminder", Part::Reminders),
    ("auto_mode", Part::Reminders),
    ("auto_mode_exit", Part::Reminders),
    ("plan_mode", Part::Reminders),
    ("plan_mode_exit", Part::Reminders),
    ("plan_mode_reentry", Part::Reminders),
    ("ultra_effort_enter", Part::Reminders),
    ("ultra_effort_exit", Part::Reminders),
    ("environment", Part::Environment),
    ("session_context", Part::Environment),
    ("model", Part::Environment),
    ("date", Part::Environment),
    ("date_change", Part::Environment),
    ("remote_session_change", Part::Environment),
    ("credential_org", Part::Environment),
    ("command_permissions", Part::Environment),
    ("hook_additional_context", Part::HookOutput),
    ("hook_blocking_error", Part::HookOutput),
    ("hook_non_blocking_error", Part::HookOutput),
    ("hook_success", Part::HookOutput),
    ("hook_cancelled", Part::HookOutput),
    ("async_hook_response", Part::HookOutput),
    ("file", Part::FilesMentioned),
    ("compact_file_reference", Part::FilesMentioned),
    ("already_read_file", Part::FilesMentioned),
    ("directory", Part::FilesMentioned),
    ("pdf_reference", Part::FilesMentioned),
    ("selected_lines_in_ide", Part::FilesMentioned),
    ("opened_file_in_ide", Part::FilesMentioned),
    ("inlined_image_paths", Part::FilesMentioned),
    ("edited_text_file", Part::FilesChanged),
    ("edited_image_file", Part::FilesChanged),
    ("task_status", Part::BackgroundReports),
];

/// Types handled by rule rather than by the table above.
#[cfg(test)]
const CLAUDE_ATTACHMENT_RULES: [&str; 4] = [
    "prompt_snapshot",
    "deferred_tools_record",
    "instructions",
    "queued_command",
];

#[cfg(test)]
pub(super) fn claude_attachment_known(att_type: &str) -> bool {
    CLAUDE_ATTACHMENT_RULES.contains(&att_type)
        || CLAUDE_ATTACHMENT_PARTS
            .iter()
            .any(|(known, _)| *known == att_type)
}

pub(super) fn claude_attachment(ctx: &LineCtx, att: &super::ClaudeAttachment) -> Verdict {
    match att.att_type {
        "prompt_snapshot" => return Verdict::Skip(SkipReason::PromptSnapshot),
        "deferred_tools_record" => return Verdict::Skip(SkipReason::DeferredToolsRecord),
        _ => {}
    }
    // A measured start skips everything in request 1, rendered or not, so
    // the unrendered count holds only what would otherwise have counted.
    if ctx.request_1 == Request1::StartMeasured {
        return Verdict::Skip(SkipReason::RequestOne);
    }
    if ctx.file_has_rendered && !att.has_rendered {
        return Verdict::Skip(SkipReason::Unrendered);
    }
    if let Some(verdict) = request_1(ctx) {
        return verdict;
    }
    match att.att_type {
        // One call per `files[]` entry, with that entry's `type`.
        "instructions" => match att.file_type {
            Some("AutoMem") => count(Part::MemoryReloaded),
            _ => count(Part::InstructionsReloaded),
        },
        // A message that came while the agent worked, or a background task's
        // report, by its `commandMode`.
        "queued_command" => match att.file_type {
            Some("task-notification") => count(Part::BackgroundReports),
            _ => prompt(ctx, att.from_session),
        },
        att_type => count(
            CLAUDE_ATTACHMENT_PARTS
                .iter()
                .find(|(known, _)| *known == att_type)
                .map_or(Part::Other, |(_, part)| *part),
        ),
    }
}

/// Claude Code entry points that are another program driving the agent.
const CLAUDE_SDK_ENTRYPOINTS: [&str; 3] = ["sdk-cli", "sdk-ts", "sdk-py"];

/// What Claude Code's `turnOrigin` calls a message the app wrote, one
/// another session sent (also the `kind` of its `origin`), and a notice the
/// app sends to let the agent go on.
const CLAUDE_WRITTEN_BY_APP: &str = "host_synthetic";
pub(crate) const CLAUDE_FROM_SESSION: &str = "peer";
const CLAUDE_CONTINUED_BY_APP: &str = "auto_continuation";

const REMINDER: &str = "<system-reminder>";
const REMINDER_END: &str = "</system-reminder>";

/// The texts of a message's content: a string, or its text blocks.
pub(crate) fn message_texts(content: &Value) -> impl Iterator<Item = &str> {
    let blocks = content.as_array().into_iter().flatten();
    let texts = blocks.filter(|block| block["type"] == "text");
    (content.as_str().into_iter()).chain(texts.filter_map(|block| block["text"].as_str()))
}

/// The first text of a user record's message, `None` when it has none (a
/// record of tool results only).
pub(super) fn claude_user_text_head(line: &Value) -> Option<&str> {
    message_texts(&line["message"]["content"]).next()
}

/// The reminders the app put in front of a text, and the text behind them.
/// When one never closes, or nothing stands behind, all of it is reminder.
pub(crate) fn split_reminders(text: &str) -> (&str, &str) {
    let mut rest = text;
    while rest.trim_start().starts_with(REMINDER) {
        match rest.split_once(REMINDER_END) {
            Some((_, behind)) if !behind.trim_start().is_empty() => rest = behind,
            _ => return (text, ""),
        }
    }
    text.split_at(text.len() - rest.len())
}

/// The first text of a message that is not reminder, when a reminder stands
/// in front of one of its texts. `None` when the message is one item: no
/// such reminder, nothing else in it, or no sender known here.
pub(crate) fn claude_behind_reminders(line: &Value) -> Option<&str> {
    let known = matches!(
        line["turnOrigin"].as_str(),
        Some("human" | CLAUDE_WRITTEN_BY_APP)
    );
    let content = &line["message"]["content"];
    if !known
        || truthy(line, "isMeta")
        || truthy(line, "isCompactSummary")
        || !message_texts(content).any(|text| text.trim_start().starts_with(REMINDER))
    {
        return None;
    }
    let mut behind = message_texts(content).map(|text| split_reminders(text).1);
    behind.find(|text| !text.trim_start().is_empty())
}

fn truthy(line: &Value, key: &str) -> bool {
    match line.get(key) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Null) | None => false,
        Some(Value::String(value)) => !value.is_empty(),
        Some(_) => true,
    }
}

pub(super) fn claude_user_text(ctx: &LineCtx, line: &Value) -> Verdict {
    let Some(text) = claude_user_text_head(line) else {
        return Verdict::Skip(SkipReason::NotMeasured);
    };
    if let Some(verdict) = request_1(ctx) {
        return verdict;
    }
    if truthy(line, "isCompactSummary") {
        return count(Part::CompactionSummary);
    }
    let text = claude_behind_reminders(line).unwrap_or(text).trim_start();
    if text.starts_with("<task-notification>") {
        return count(Part::BackgroundReports);
    }
    if truthy(line, "isMeta") {
        // Another session's message arrives marked as an addition.
        if line["turnOrigin"] == CLAUDE_FROM_SESSION {
            return prompt(ctx, true);
        }
        // A skill's body, loaded when the skill is used.
        return if text.starts_with(names::SKILL_TEXT) {
            count(Part::SkillFile)
        } else {
            count(Part::Other)
        };
    }
    let origin = line["turnOrigin"].as_str();
    if text.starts_with(REMINDER) || origin == Some(CLAUDE_CONTINUED_BY_APP) {
        return count(Part::Reminders);
    }
    if text.starts_with("<local-command-stdout>") || text.starts_with("<local-command-stderr>") {
        return count(Part::Other);
    }
    let entrypoint = line.get("entrypoint").and_then(Value::as_str);
    let agent_written = truthy(line, "isSidechain")
        || origin == Some(CLAUDE_WRITTEN_BY_APP)
        || entrypoint.is_some_and(|entrypoint| CLAUDE_SDK_ENTRYPOINTS.contains(&entrypoint));
    prompt(ctx, agent_written)
}

pub(super) fn claude_tool(ctx: &LineCtx, name: &str, input: &Value) -> CallClass {
    let text = |key| input.get(key).and_then(Value::as_str);
    if let Some((server, tool)) = split_mcp_name(name) {
        return server_call(server, tool, None);
    }
    let tool = ToolKey::new(name);
    let shares = match name {
        "Bash" => shell_shares(&shell_output(text("command").unwrap_or(""), ctx.cwd)),
        "Read" | "NotebookRead" => {
            let path = text("file_path").and_then(|path| join_to(ctx.cwd, path));
            vec![read_share(path.as_deref(), Part::FileTool, 1)]
        }
        "Skill" => vec![share(Part::SkillFile, 1)],
        "Grep" | "Glob" | "LS" => vec![share(Part::Search, 1)],
        "BashOutput" => vec![share(Part::OtherCommands, 1)],
        "Task" | "Agent" | "SendMessage" | "ListAgents" | "SubagentHandback" => {
            vec![share(Part::AgentReports, 1)]
        }
        "TaskOutput" => vec![share(Part::BackgroundReports, 1)],
        "WebFetch" | "WebSearch" => vec![share(Part::Web, 1)],
        _ => vec![share(Part::BuiltInOther, 1)],
    };
    CallClass::from_shares(tool, shares)
}

/// `claude_tool(ctx, "Bash", input)` and, when the call has a command, the
/// name of its main part.
pub(super) fn claude_bash_named(ctx: &LineCtx, input: &Value) -> (CallClass, Option<Box<str>>) {
    let script = input.get("command").and_then(Value::as_str);
    let shares = shell_shares(&shell_output(script.unwrap_or(""), ctx.cwd));
    let name = script.and_then(|_| shares[0].command.clone());
    (CallClass::from_shares(ToolKey::new("Bash"), shares), name)
}

pub(super) fn image(ctx: &LineCtx, call: Option<&CallClass>) -> Verdict {
    match call {
        Some(call) => match call.kind {
            Kind::ComputerUse => count(Part::Screenshots),
            Kind::WebAndBrowser => count(Part::Browser),
            kind => Verdict::Count {
                kind,
                part: call.part,
            },
        },
        // An image in a message: pasted or attached with the prompt.
        None => request_1(ctx).unwrap_or_else(|| prompt(ctx, false)),
    }
}

// -------------------------------------------------------------------------
// Codex.
// -------------------------------------------------------------------------

/// Codex's built-in tool namespaces.
const CODEX_AGENT_NAMESPACES: [&str; 2] = ["collaboration", "codex_app"];
const CODEX_AGENT_TOOLS: [&str; 9] = [
    "spawn_agent",
    "send_input",
    "wait_agent",
    "close_agent",
    "list_agents",
    "resume_agent",
    "followup_task",
    "interrupt_agent",
    "send_message",
];
const CODEX_COMMAND_POLLS: [&str; 5] =
    ["write_stdin", "wait", "read_stdout", "kill", "kill_command"];
pub(super) const CODEX_SHELLS: [&str; 6] = [
    "shell",
    "local_shell",
    "shell_command",
    "container.exec",
    "run_command",
    "bash",
];
const CODEX_WEB_TOOLS: [&str; 7] = [
    "web_search",
    "web.search",
    "web.run",
    "search_query",
    "image_query",
    "web_fetch",
    "fetch",
];
const CODEX_FILE_TOOLS: [&str; 4] = ["view_image", "read_file", "view", "read"];

/// Most bytes of a cell's code searched for its first tool call.
const MAX_FALLBACK_SCAN: usize = 64 * 1024;

pub(super) fn codex_call(ctx: &LineCtx, name: Option<&str>, input: &str) -> CallClass {
    let Some(name) = name else {
        return CallClass::from_shares(ToolKey::new(""), vec![share(Part::BuiltInOther, 1)]);
    };
    CallClass::from_shares(ToolKey::new(name), codex_function(name, input, ctx.cwd, 0))
}

/// Shares of one Codex function by its name (`namespace/name` when the call
/// has a namespace) and its input.
fn codex_function(name: &str, input: &str, cwd: Option<&Path>, depth: u8) -> Vec<CallShare> {
    let (namespace, base) = name.split_once('/').unwrap_or(("", name));
    if let Some(server) = namespace.strip_prefix("mcp__") {
        return vec![server_share(server, base, server_part(server, base, None))];
    }
    if let Some((server, tool)) = split_mcp_name(base) {
        return vec![server_share(server, tool, server_part(server, tool, None))];
    }
    if CODEX_AGENT_NAMESPACES.contains(&namespace) {
        return vec![share(Part::AgentReports, 1)];
    }
    if let Some((server, tool)) = base.split_once("__") {
        // A code cell's `tools.<server>__<tool>(` form.
        let part = if CODEX_AGENT_NAMESPACES.contains(&server) {
            Part::AgentReports
        } else if matches!(server, "clock" | "tool_search") {
            Part::BuiltInOther
        } else {
            server_part(server, tool, None)
        };
        return vec![server_share(server, tool, part)];
    }
    if namespace.is_empty() && base == "exec" && depth == 0 {
        return codex_code_cell(input, cwd);
    }
    if super::names::is_codex_shell(base) {
        return codex_shell_call(input, cwd);
    }
    if CODEX_COMMAND_POLLS.contains(&base) {
        return vec![share(Part::OtherCommands, 1)];
    }
    if CODEX_WEB_TOOLS.contains(&base) {
        return vec![share(Part::Web, 1)];
    }
    if CODEX_FILE_TOOLS.contains(&base) {
        let arguments = serde_json::from_str::<Value>(input).ok();
        let arguments = arguments.as_ref();
        let workdir = arguments
            .and_then(|arguments| arguments.get("workdir"))
            .and_then(Value::as_str)
            .map(Path::new);
        let path = arguments
            .and_then(|arguments| arguments.get("path").or_else(|| arguments.get("file_path")))
            .and_then(Value::as_str)
            .and_then(|path| join_to(workdir.or(cwd), path));
        return vec![read_share(path.as_deref(), Part::FileTool, 1)];
    }
    if CODEX_AGENT_TOOLS.contains(&base) {
        return vec![share(Part::AgentReports, 1)];
    }
    vec![share(Part::BuiltInOther, 1)]
}

/// A function call running a shell command: `{"cmd": ".."}` (exec_command),
/// `{"command": [..]}` (shell), or the command words themselves.
fn codex_shell_call(input: &str, cwd: Option<&Path>) -> Vec<CallShare> {
    let arguments = serde_json::from_str::<Value>(input).ok();
    let workdir = arguments
        .as_ref()
        .and_then(|arguments| arguments.get("workdir"))
        .and_then(Value::as_str)
        .map(Path::new);
    shell_shares(&shell_output(
        &shell_script(input, arguments.as_ref()),
        workdir.or(cwd),
    ))
}

pub(super) fn shell_script(input: &str, arguments: Option<&Value>) -> String {
    match arguments.and_then(|arguments| arguments.get("cmd").or_else(|| arguments.get("command")))
    {
        Some(Value::String(command)) => command.clone(),
        Some(Value::Array(words)) => command_words_script(words),
        Some(_) => String::new(),
        None if arguments.is_some() => String::new(),
        None => input.to_string(),
    }
}

/// `["bash", "-lc", "script", ...]` -> `script` (a shell executable and its
/// script flag); any other array becomes one command whose words are quoted,
/// so an argument keeps its boundaries (`["cat", "my notes.md"]`) and never
/// reads as shell syntax (`["python", "-c", "..."]` is not a shell script).
pub(super) fn command_words_script(words: &[Value]) -> String {
    let words: Vec<&str> = words.iter().filter_map(Value::as_str).collect();
    let shell = words
        .first()
        .is_some_and(|program| SHELLS.contains(&program.rsplit('/').next().unwrap_or(program)));
    let script = shell
        .then(|| words.iter().position(|word| is_script_flag(word)))
        .flatten()
        .and_then(|flag| words.get(flag + 1));
    match script {
        Some(script) => (*script).to_string(),
        None => words
            .iter()
            .map(|word| shell_quote(word))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// `word` as one shell word: unchanged when plain, else single-quoted.
fn shell_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_./:=@%+,-".contains(ch));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// A code cell with no inner items: its first `tools.<name>(` call decides.
fn codex_code_cell(input: &str, cwd: Option<&Path>) -> Vec<CallShare> {
    let Some((name, args)) = first_tool_call(input) else {
        return vec![share(Part::BuiltInOther, 1)];
    };
    if name == "exec_command" {
        return match js_string_field(args, "cmd") {
            Some(command) => {
                let workdir = js_string_field(args, "workdir");
                let workdir = workdir.as_deref().map(Path::new);
                shell_shares(&shell_output(&command, workdir.or(cwd)))
            }
            None => vec![share(Part::OtherCommands, 1)],
        };
    }
    codex_function(name, "", cwd, 1)
}

/// The first `tools.<name>(` in a code cell: the name and the text after `(`.
pub(super) fn first_tool_call(code: &str) -> Option<(&str, &str)> {
    let mut rest = &code[..code.floor_char_boundary(MAX_FALLBACK_SCAN)];
    while let Some(at) = rest.find("tools.") {
        let after = &rest[at + "tools.".len()..];
        let end = after
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .unwrap_or(after.len());
        let name = &after[..end];
        let tail = after[end..].trim_start();
        let preceded_by_ident = rest[..at]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.');
        if !name.is_empty() && !preceded_by_ident {
            if let Some(args) = tail.strip_prefix('(') {
                return Some((name, args));
            }
        }
        rest = &after[end..];
    }
    None
}

/// The string value of `key` in a JavaScript object literal's text
/// (`key: "..."`, `"key": '...'` or a template string without `${`).
pub(super) fn js_string_field(args: &str, key: &str) -> Option<String> {
    let mut rest = args;
    loop {
        let at = rest.find(key)?;
        let before = rest[..at].chars().next_back();
        let after = rest[at + key.len()..].trim_start_matches(['"', '\'']);
        rest = &rest[at + key.len()..];
        if before.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
            continue;
        }
        let Some(value) = after.trim_start().strip_prefix(':') else {
            continue;
        };
        let value = value.trim_start();
        let quote = value.chars().next()?;
        if !matches!(quote, '"' | '\'' | '`') {
            return None;
        }
        let mut text = String::new();
        let mut chars = value[1..].chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next()? {
                    'n' => text.push('\n'),
                    't' => text.push('\t'),
                    other => text.push(other),
                },
                '$' if quote == '`' && chars.clone().next() == Some('{') => return None,
                ch if ch == quote => return Some(text),
                ch => text.push(ch),
            }
        }
        return None;
    }
}

/// One inner item's shares of its cell.
pub(super) fn item_shares(item: &InnerItem) -> Vec<CallShare> {
    match *item {
        InnerItem::Command { cwd, command, .. } => {
            let cwd = cwd.map(|cwd| cwd.strip_prefix("file://").unwrap_or(cwd));
            shell_shares(&shell_output(command, cwd.map(Path::new)))
        }
        InnerItem::Mcp {
            server,
            tool,
            surface,
            ..
        } => {
            let part = server_part(server, tool, surface);
            vec![server_share(server, tool, part)]
        }
        InnerItem::Extension { name, .. } => codex_function(name, "", None, 1),
        InnerItem::WebSearch { .. } => vec![share(Part::Web, 1)],
    }
}

pub(super) fn codex_event(ctx: &LineCtx, event_type: &str) -> Verdict {
    match event_type {
        "web_search_end" => count(Part::Web),
        "compacted" => request_1(ctx).unwrap_or_else(|| count(Part::CompactionSummary)),
        _ => Verdict::Skip(SkipReason::NotMeasured),
    }
}

/// Part of a labelled Codex content block (`content_item_kinds`).
fn codex_label_part(ctx: &LineCtx, label: &str) -> Verdict {
    let family = label.split('.').next().unwrap_or(label);
    match family {
        _ if label == "compaction.summary" => count(Part::CompactionSummary),
        _ if label == "user.heartbeat" => count(Part::Other),
        "user" => prompt(ctx, false),
        "tools" => count(Part::ToolDescriptionsLater),
        "host_skills" | "plugins" | "apps" => count(Part::ListsUpdated),
        "agents_md" => count(Part::InstructionsReloaded),
        "hooks" => count(Part::HookOutput),
        _ if label.contains("environment_context") || label.contains("client_time_context") => {
            count(Part::Environment)
        }
        _ => count(Part::Other),
    }
}

/// Text prefixes of injected blocks in rollouts without labels.
const CODEX_INJECTED_PREFIXES: [(&str, Part); 7] = [
    ("# AGENTS.md instructions", Part::InstructionsReloaded),
    ("<user_instructions>", Part::InstructionsReloaded),
    ("<environment_context>", Part::Environment),
    ("<skills_instructions>", Part::ListsUpdated),
    ("<plugins_instructions>", Part::ListsUpdated),
    ("<recommended_plugins>", Part::ListsUpdated),
    ("<heartbeat", Part::Other),
];

pub(super) fn codex_agent_message(ctx: &LineCtx) -> Verdict {
    if let Some(verdict) = request_1(ctx) {
        return verdict;
    }
    prompt(ctx, true)
}

pub(super) fn codex_message(ctx: &LineCtx, role: &str, label: ContentLabel, text: &str) -> Verdict {
    if !matches!(role, "developer" | "user") {
        return Verdict::Skip(SkipReason::NotMeasured);
    }
    if let Some(verdict) = request_1(ctx) {
        return verdict;
    }
    if let ContentLabel::Present(Some(label)) = label {
        return codex_label_part(ctx, label);
    }
    let head = text.trim_start();
    if let Some((_, part)) = CODEX_INJECTED_PREFIXES
        .iter()
        .find(|(prefix, _)| head.starts_with(prefix))
    {
        return count(*part);
    }
    match role {
        "developer" => count(Part::Other),
        _ => prompt(ctx, false),
    }
}

#[cfg(test)]
mod tests;
