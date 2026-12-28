//! Display names for window rows and tool definitions.

use super::shell::{self, Shown};
use super::{is_provider, plain_text, provider, split_mcp_name};
use crate::context_footprint::saved_text;
use crate::key_shapes::holds_key;
use std::cmp::Reverse;
use std::path::Path;

/// How the text of a loaded skill begins.
pub(crate) const SKILL_TEXT: &str = "Base directory for this skill:";

fn sorted(names: impl IntoIterator<Item = &'static str>) -> Vec<&'static str> {
    let mut names: Vec<_> = names.into_iter().collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// Names joined sorted: at most three, else `overflow`.
pub(crate) fn combined(names: impl IntoIterator<Item = &'static str>, overflow: &str) -> Box<str> {
    let names = sorted(names);
    match names.len() {
        0 => "other".into(),
        1..=3 => names.join(" + ").into(),
        _ => overflow.into(),
    }
}

/// Programs, and `git` commands, that show one line.
pub(super) const ONE_LINE: [&str; 10] = [
    "pwd", "date", "whoami", "which", "hostname", "uname", "uptime", "basename", "dirname", "wc",
];
pub(super) const ONE_LINE_GIT: [&str; 2] = ["rev-parse", "merge-base"];

/// Two programs that often print side by side and keep both names.
const PAIRS: &str = "cat + grep|cat + ls|cat + sed|git grep + git show|git grep + sed|\
    grep + ls|grep + python3|grep + sed|ls + python3|ls + sed|rg + sed";

/// How a program without a line limit ranks: the usual limit where one is set.
pub(super) const USUAL_LINES: u64 = 20;

/// The one name of parts whose amounts are not known: the program, one of the
/// fixed pairs, or the program with the largest line limit and `other`. A part
/// that shows one line counts only when nothing else does. Names are joined
/// sorted, as the server expects them.
pub(super) fn one_command(shown: &[Shown]) -> Box<str> {
    let shown: Vec<_> = shown
        .iter()
        .filter_map(|shown| Some((shown.name?, shown.lines)))
        .collect();
    let long = shown.iter().filter(|s| s.1.is_none_or(|n| n > 1));
    let names = sorted(long.clone().map(|shown| shown.0));
    let joined = names.join(" + ");
    match names.len() {
        0 => shown.first().map_or("other", |shown| shown.0).into(),
        1 => joined.into(),
        2 if PAIRS.split('|').any(|pair| pair == joined) => joined.into(),
        _ => {
            // The first of those with the largest limit.
            let known = long.filter(|shown| shown.0 != "other");
            let main = known.min_by_key(|shown| Reverse(shown.1.unwrap_or(USUAL_LINES)));
            combined([main.map_or("other", |shown| shown.0), "other"], "other")
        }
    }
}

/// The name of a command line's main part, which its call counts under.
pub(crate) fn command_name(script: &str) -> Box<str> {
    let shares = super::v2::shell_shares(&shell::shell_output(script, None));
    let main = shares.into_iter().next().and_then(|share| share.command);
    main.unwrap_or_else(|| "other".into())
}

/// A Codex tool that runs a shell command.
pub(crate) fn is_codex_shell(name: &str) -> bool {
    name == "exec_command" || super::v2::CODEX_SHELLS.contains(&name)
}

/// Whether paginated Codex history records the end of this tool's calls as an
/// item: a shell command or an MCP call.
pub(crate) fn ends_as_codex_item(name: &str) -> bool {
    is_codex_shell(name) || name.starts_with("mcp__")
}

pub(crate) fn codex_command(name: &str, input: &str) -> Option<Box<str>> {
    use super::v2;
    if name == "exec" {
        let (tool, args) = v2::first_tool_call(input)?;
        return (tool == "exec_command")
            .then(|| command_name(&v2::js_string_field(args, "cmd").unwrap_or_default()));
    }
    is_codex_shell(name).then(|| {
        let arguments = serde_json::from_str(input).ok();
        command_name(&v2::shell_script(input, arguments.as_ref()))
    })
}

// Exact public spellings only. An MCP server named Skill is an ordinary tool.
pub(crate) const BUILTIN_SKILLS: [&str; 29] = [
    "artifact-capabilities",
    "artifact-diagramming",
    "batch",
    "checkup",
    "claude-api",
    "claude-approvals",
    "claude-in-chrome",
    "code-review",
    "dataviz",
    "debug",
    "design",
    "design-sync",
    "doctor",
    "eval-builder",
    "fewer-permission-prompts",
    "loop",
    "motion",
    "proactive",
    "review",
    "run",
    "run-skill-generator",
    "ship",
    "simplify",
    "slides",
    "steward",
    "update-config",
    "verify",
    "whiteboard",
    "workflow-authoring",
];

pub(crate) fn skill_name(raw: &str, labels: bool) -> Option<Box<str>> {
    let raw = raw.trim();
    let name = raw.strip_prefix('/').unwrap_or(raw);
    if !labels && !BUILTIN_SKILLS.contains(&name) {
        return None;
    }
    if name.chars().count() > 58 {
        return refused();
    }
    let tool = format!("Skill/{name}");
    let checked = tool_name(&tool)?;
    if checked.as_ref() == tool {
        Some(checked)
    } else {
        refused()
    }
}

/// The skill whose text Claude Code loaded without a call, from the folder
/// the text's first line names: `<root>/.claude/skills/<name>`, or a skill
/// bundled with the app, `<temp>/bundled-skills/<version>/<id>/<name>`.
/// A call names a skill of a folder below the current one, or of a plugin,
/// with a prefix the folder does not show: no name.
pub(crate) fn loaded_skill(text: &str, cwd: Option<&Path>) -> Option<Box<str>> {
    let line = text.trim_start().strip_prefix(SKILL_TEXT)?.lines().next()?;
    let (parent, name) = line.trim().rsplit_once('/')?;
    let known = if let Some(root) = parent.strip_suffix("/.claude/skills") {
        let cwd = cwd?;
        cwd.starts_with(root) || !Path::new(root).starts_with(cwd)
    } else {
        BUILTIN_SKILLS.contains(&name)
            && parent
                .split_once("/bundled-skills/")
                .and_then(|(_, rest)| rest.split_once('/'))
                .is_some_and(|(version, id)| {
                    version.starts_with(|c: char| c.is_ascii_digit()) && !id.contains('/')
                })
    };
    known.then(|| skill_name(name, true)).flatten()
}

pub(crate) fn skill_tool(tool: &str, labels: bool) -> &str {
    if labels
        || tool
            .strip_prefix("Skill/")
            .is_some_and(|name| BUILTIN_SKILLS.contains(&name))
    {
        tool
    } else {
        "Skill"
    }
}

pub(crate) fn visible(raw: &str, labels: bool) -> Box<str> {
    if labels && let Some(name) = tool_name(raw).filter(|n| !is_provider(n)) {
        return name;
    }
    provider(raw)
        .unwrap_or_else(|| crate::upload_policy::withheld_window_tool(raw))
        .into()
}

/// Whether a tool's saved name holds the shape of a key. A saved
/// `<server>/<tool>` was written with a double underscore, which a key can hold.
pub(crate) fn tool_holds_key(name: &str) -> bool {
    holds_key(name) || (name.contains('/') && holds_key(&name.replace('/', "__")))
}

/// A saved name has already passed the raw-name guard above.
pub(crate) fn masked(name: &str) -> Box<str> {
    if is_provider(name) {
        return name.into();
    }
    visible(name, false)
}

pub(super) fn fixed_command(program: &str, sub: Option<&str>) -> &'static str {
    const COMMANDS: &str = "cat head tail sed awk grep rg find ls tree wc jq curl wget python \
        python3 node npm npx pnpm yarn uv pip cargo make pytest go docker kubectl aws gcloud \
        terraform psql sqlite3 ssh scp rsync tar diff echo printf sleep cd mkdir rm cp mv chmod \
        touch which env export source bash sh zsh xcodebuild swift open osascript security \
        launchctl brew date ps kill lsof du df stat file xxd base64 sort uniq cut tr xargs tee \
        test nl bat less more fd ag ack yq xmllint column comm paste fold rev seq cmp patch \
        realpath dirname basename readlink ln mktemp pwd whoami uname hostname id printenv true \
        false read set unset trap wait exec command timeout time nice nohup sudo watch perl \
        ruby php java javac gradle mvn dotnet deno bun tsc tsx eslint prettier vitest jest vite \
        next playwright ruff mypy black isort pyright pipx poetry rustc rustfmt rustup \
        clippy-driver gofmt clang gcc cmake ninja shasum sha256sum md5 md5sum openssl zip unzip \
        gzip gunzip zstd bzip2 xz pgrep pkill top htop uptime free vm_stat sysctl sw_vers \
        system_profiler defaults plutil codesign xcrun spctl mdfind mdls pbcopy pbpaste say \
        caffeinate ifconfig ping dig nslookup nc netstat traceroute otool nm strings hexdump od \
        lldb gdb strace dtrace tmux screen crontab systemctl journalctl redis-cli mysql mongosh \
        pg_dump duckdb helm gsutil bq az doctl flyctl heroku vercel wrangler supabase stripe \
        ffmpeg ffprobe convert magick sips pandoc claude codex wt";
    const SUBCOMMANDS: &str = "git show|git diff|git log|git status|git grep|git ls-files|git add|\
        git commit|git fetch|git pull|git push|git switch|git checkout|git branch|git merge|\
        git rebase|git restore|git reset|git rev-parse|git worktree|git blame|git stash|git tag|\
        git cat-file|git ls-tree|git clone|git remote|git config|gh pr|gh api|gh issue|gh repo|\
        gh run|gh workflow|gh release|gh auth|gh search";
    if matches!(program, "git" | "gh") {
        return SUBCOMMANDS
            .split('|')
            .find(|name| name.split_once(' ') == Some((program, sub.unwrap_or_default())))
            .unwrap_or(if program == "git" {
                "git other"
            } else {
                "gh other"
            });
    }
    COMMANDS
        .split_ascii_whitespace()
        .find(|&name| name == program)
        .unwrap_or("other")
}

/// The longest label that is sent, in characters. A longer one is refused
/// whole, never cut: its row goes without a name.
const MAX_LABEL_CHARS: usize = 64;

thread_local! {
    /// Names this thread asked for and the rules below refused, since the
    /// last `take_refused`: those refused for a server part that holds a
    /// double underscore, then all others.
    static REFUSED: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// How many names the rules below refused on this thread since the last
/// call: each went unsent, its tokens under the general label or under no
/// name. First those of a server whose own name holds a double underscore
/// (a known open naming item), then all others. Counts for the pass line;
/// nothing is saved or sent.
pub(crate) fn take_refused() -> (u64, u64) {
    REFUSED.with(|count| count.replace((0, 0)))
}

pub(crate) fn refused<T>() -> Option<T> {
    REFUSED.with(|count| count.set((count.get().0, count.get().1 + 1)));
    None
}

/// A UUID anywhere in a name, with `-`, `_` or no separators: an opaque
/// connector id may also have a namespace prefix.
fn holds_id(name: &str) -> bool {
    let dashed = name.replace('_', "-");
    let mut spans = dashed.as_bytes().windows(36);
    spans.any(|span| std::str::from_utf8(span).is_ok_and(crate::hex::is_uuid))
        || name
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|word| word.len() == 32)
}

/// One part of a name as the server takes it: a tool, a server, or the folder
/// name of another repository.
pub(crate) fn label(raw: &str) -> Option<String> {
    if raw.contains(['/', '\\']) || raw.chars().count() > MAX_LABEL_CHARS {
        return refused();
    }
    if holds_id(raw) {
        return refused();
    }
    // The receiver refuses a control or direction character in a name, and
    // the whole unit with it.
    saved_text(raw, usize::MAX)
        .filter(|name| plain_text(name))
        .or_else(refused)
}

pub(crate) fn tool_name(raw_tool: &str) -> Option<Box<str>> {
    let parts = match raw_tool.split_once('/') {
        Some((server, tool)) => {
            let server = server.strip_prefix("mcp__").unwrap_or(server);
            if server.contains("__") {
                REFUSED.with(|count| count.set((count.get().0 + 1, count.get().1)));
                return None;
            }
            Some((server, tool))
        }
        None => split_mcp_name(raw_tool).or_else(|| raw_tool.split_once("__")),
    };
    let name = match parts {
        Some((server, tool)) => format!("{}/{}", label(server)?, label(tool)?),
        None => label(raw_tool)?,
    };
    if name.chars().count() > MAX_LABEL_CHARS {
        return refused();
    }
    Some(name.into_boxed_str())
}

/// Where the rows of a connector without a name go.
pub(crate) const OTHER_CONNECTOR: &str = "other connector";

/// Whether an id stands in this part of a name: a UUID, or one long hex word,
/// with other words around it or not (`claude_ai_<id>`, `<id>_<tool>`).
pub(crate) fn named_by_id(part: &str) -> bool {
    let long_hex = |word: &str| word.len() >= 16 && word.chars().all(|c| c.is_ascii_hexdigit());
    let mut words = part.split(|c: char| !c.is_ascii_alphanumeric());
    words.any(long_hex)
        || part
            .replace(['-', '_'], "")
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|run| run.len() >= 32)
}

/// `<server>/<tool>` or `mcp__<server>__<tool>` with `word` for each part that
/// has an id, also one behind another server's name. `None` when no part has.
pub(crate) fn without_ids(name: &str, word: &str) -> Option<String> {
    if name.len() < 16 {
        return None;
    }
    let mut found = false;
    let mut sides = Vec::new();
    for side in name.split('/') {
        let mut parts: Vec<&str> = side.split("__").collect();
        for part in &mut parts {
            if named_by_id(part) {
                *part = word;
                found = true;
            }
        }
        sides.push(parts.join("__"));
    }
    found.then(|| sides.join("/"))
}

pub(crate) fn connector_name(product_hint: &str, tool: &str) -> Box<str> {
    const PRODUCTS: &str = "Slack|Gmail|Google Calendar|Google Drive|Notion|Linear|GitHub|Jira|\
        Confluence|Asana|Figma|Sentry|Stripe|HubSpot|Intercom|Zapier|Atlassian|Box|Canva|\
        Cloudflare|Vercel|Supabase|PayPal|Square|Airtable|Monday";
    let hint = product_hint.to_ascii_lowercase().replace(['_', '-'], " ");
    let product = PRODUCTS
        .split('|')
        .find(|product| {
            let name = product.to_ascii_lowercase();
            hint.strip_prefix(&name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '.']))
        })
        .unwrap_or(OTHER_CONNECTOR);
    label(tool)
        .map(|name| format!("{product}/{name}"))
        .filter(|name| name.chars().count() <= MAX_LABEL_CHARS)
        .map_or_else(|| product.into(), String::into_boxed_str)
}

/// The server name of a claude.ai connector the Claude app logged by id, in
/// the form a terminal session gives that server: `claude_ai_` and the
/// display name, with one `_` for each run of characters other than ASCII
/// letters, digits and `-`, and none at the end. So `__` never occurs inside
/// it and still only separates the tool in `mcp__<server>__<tool>`.
///
/// `block` is the instructions block the Claude app logged for `id`: the
/// id's heading, then one sentence with the name in one of two forms, then
/// the connector's own instructions. Only that first sentence counts; the
/// same words further down are the connector's own. The caller checks the
/// line's version: an older client wrote no sentence.
///
/// The display name is free text a person typed, so it passes `label` like
/// any server name, and so does the whole `claude_ai_<Name>` that is sent. A
/// name that fails either check names nothing; no part of it is sent.
pub(crate) fn connector_server(id: &str, block: &str) -> Option<Box<str>> {
    const NAMED: &str = "This connector is named \"";
    const WITH_OWN: &str = ", whatever its own instructions below say.\n";
    const CLAUDE_AI: &str = "claude_ai";
    if !crate::hex::is_uuid(id) {
        return None;
    }
    let rest = block
        .strip_prefix("## ")?
        .strip_prefix(id)?
        .strip_prefix('\n')?;
    let (name, after) = rest.strip_prefix(NAMED)?.split_once('"')?;
    if name.contains('\n') || !(after == "." || after.starts_with(WITH_OWN)) {
        return None;
    }
    let name = label(name)?;
    let mut server = String::from(CLAUDE_AI);
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '-';
    for word in name.split(|c| !plain(c)).filter(|word| !word.is_empty()) {
        server.push('_');
        server.push_str(word);
    }
    if server.len() == CLAUDE_AI.len() {
        return None;
    }
    label(&server)
        .filter(|server| !named_by_id(server))
        .map(String::into_boxed_str)
}

#[cfg(test)]
mod tests;
