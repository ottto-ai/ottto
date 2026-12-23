//! Display names for window rows and tool definitions.

use super::{is_provider, provider, safe_text, shell, split_mcp_name};

fn sorted(names: impl IntoIterator<Item = &'static str>) -> Vec<&'static str> {
    let mut names: Vec<_> = names.into_iter().collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// A part chain: at most three kinds, else `overflow`.
pub(crate) fn combined(names: impl IntoIterator<Item = &'static str>, overflow: &str) -> Box<str> {
    let names = sorted(names);
    match names.len() {
        0 => "other".into(),
        1..=3 => names.join(" + ").into(),
        _ => overflow.into(),
    }
}

/// A command line names every program it runs, sorted and distinct, with no
/// count or length limit. Each name is from the closed list, so the server
/// bounds the length by that list.
pub(crate) fn every_command(names: impl IntoIterator<Item = &'static str>) -> Box<str> {
    let names = sorted(names);
    if names.is_empty() {
        return "other".into();
    }
    names.join(" + ").into()
}

pub(crate) fn command_name(script: &str) -> Box<str> {
    every_command(shell::command_names(script))
}

pub(crate) fn codex_command(name: &str, input: &str) -> Option<Box<str>> {
    use super::v2;
    if name == "exec" {
        let (tool, args) = v2::first_tool_call(input)?;
        return (tool == "exec_command")
            .then(|| command_name(&v2::js_string_field(args, "cmd").unwrap_or_default()));
    }
    (name == "exec_command" || v2::CODEX_SHELLS.contains(&name)).then(|| {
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
    if !labels && !BUILTIN_SKILLS.contains(&name) || name.chars().count() > 58 {
        return None;
    }
    let tool = format!("Skill/{name}");
    tool_name(&tool).filter(|checked| checked.as_ref() == tool)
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

fn label(raw: &str) -> Option<String> {
    if raw.contains(['/', '\\']) || raw.chars().count() > MAX_LABEL_CHARS {
        return None;
    }
    // An opaque connector id may also have a namespace prefix.
    if raw
        .as_bytes()
        .windows(36)
        .any(|bytes| std::str::from_utf8(bytes).is_ok_and(crate::hex::is_uuid))
        || raw
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|s| s.len() == 32)
    {
        return None;
    }
    safe_text(raw, usize::MAX)
}

pub(crate) fn tool_name(raw_tool: &str) -> Option<Box<str>> {
    let parts = match raw_tool.split_once('/') {
        Some((server, tool)) => {
            let server = server.strip_prefix("mcp__").unwrap_or(server);
            if server.contains("__") {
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
    (name.chars().count() <= MAX_LABEL_CHARS).then(|| name.into_boxed_str())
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
        .unwrap_or("other connector");
    label(tool)
        .map(|name| format!("{product}/{name}"))
        .filter(|name| name.chars().count() <= MAX_LABEL_CHARS)
        .map_or_else(|| product.into(), String::into_boxed_str)
}

/// The first Claude Code version seen to write the sentence that names a
/// claude.ai connector. Before it a block held only the connector's own
/// instructions, which must never name anything.
const CONNECTOR_SENTENCE_SINCE: [u64; 3] = [2, 1, 341];

/// Whether a line logged by `version` can name a claude.ai connector: three
/// numbers of digits only, at or after the first version that writes the
/// sentence. Anything else names nothing.
pub(crate) fn names_connectors(version: &str) -> bool {
    let mut numbers = [0u64; 3];
    let mut parts = version.split('.');
    for number in &mut numbers {
        let digits = |part: &&str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        let Some(Ok(part)) = parts.next().filter(digits).map(str::parse::<u64>) else {
            return false;
        };
        *number = part;
    }
    parts.next().is_none() && numbers >= CONNECTOR_SENTENCE_SINCE
}

/// The server name of a claude.ai connector the Claude app logged by id, in
/// the form a terminal session gives that server: `claude_ai_` and the
/// display name, with one `_` for each run of characters other than ASCII
/// letters, digits and `-`, and none at the end. So `__` never occurs inside
/// it and still only separates the tool in `mcp__<server>__<tool>`.
///
/// `block` is the instructions block logged for `id` and `own` the same
/// entry of the line's server instructions. The app writes the heading and
/// then one sentence with the name; a connector's own instructions only
/// follow. So the name counts only when the block opens with this id's
/// heading, the sentence comes at once in one of the app's two forms, and
/// `own` is the block without its heading. A heading or sentence further
/// down is another server's text or the connector's own. The caller checks
/// the line's version first (`names_connectors`): an older client wrote no
/// sentence, so the same words there are the connector's own.
///
/// The display name is free text a person typed, so it passes `label` like
/// any server name, and so does the whole `claude_ai_<Name>` that is sent
/// (`MAX_LABEL_CHARS`, prefix included). A name that fails either check
/// names nothing; no part of it is sent.
pub(crate) fn connector_server(id: &str, block: &str, own: &str) -> Option<Box<str>> {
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
    if own != rest {
        return None;
    }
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
    label(&server).map(String::into_boxed_str)
}

#[cfg(test)]
mod tests;
