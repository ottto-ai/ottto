//! Public provider IDs, display names, parts and stored-name patterns.
//! Mirrors `connectors` in `fixtures/context_counter/lists.json`. Every entry must be a
//! public product connector, never a private or custom server name. Deploy the server's
//! copy before a release sends a new ID: an older server reads an unknown ID as `other`.
type Connector<'a> = (&'a str, &'a str, &'a str, &'a [&'a str]);

macro_rules! connectors {
    ($($id:literal, $name:literal, $part:literal => $patterns:expr;)+) => {
        pub(crate) const CONNECTORS: &[Connector<'static>] = &[$(($id, $name, $part, $patterns)),+];
    };
}

connectors! {
    "in_app_browser", "In-app browser", "browser" => &[
        "claude_browser/*", "claude_preview/*", "claude_ai_claude_browser/*",
        "claude_ai_claude_preview/*", "remote_devices/claude_browser__*",
        "remote_devices/mcp__claude_browser__*", "plugin_fleet_remote_devices/claude_browser__*",
        "plugin_fleet_remote_devices/mcp__claude_browser__*"];
    "chrome_extension", "Chrome extension", "browser" => &[
        "claude_in_chrome/*", "plugin_chrome_claude_in_chrome/*", "claude_ai_claude_in_chrome/*"];
    "computer_use", "Computer use", "app_control" => &[
        "computer", "computer_use/*", "plugin_desktop_computer_use/*", "claude_ai_computer_use/*",
        "remote_devices/computer*", "remote_devices/click", "remote_devices/screenshot",
        "plugin_fleet_remote_devices/computer*", "plugin_fleet_remote_devices/click",
        "plugin_fleet_remote_devices/screenshot"];
    "playwright", "Playwright", "browser" => &[
        "playwright/*", "plugin_playwright_playwright/*", "claude_ai_playwright/*"];
    "chrome_devtools", "Chrome DevTools", "browser" => &[
        "chrome_devtools/*", "chrome_devtools_mcp/*", "claude_ai_chrome_devtools/*"];
    "control_chrome", "Control Chrome", "browser" => &[
        "control_chrome/*", "claude_ai_control_chrome/*"];
    "openai_browser", "OpenAI browser", "addon" => &[
        "codex_apps/connector_openai_browser"];
    "browser_or_computer", "Browser or computer", "app_control" => &[
        "cua_repl/js", "tools.mcp/cua_repl__js"];
}

pub(crate) fn provider(raw: &str) -> Option<&'static str> {
    let raw = raw.strip_prefix("mcp__").unwrap_or(raw);
    let mut name = raw.to_ascii_lowercase();
    if let Some(i) = name.find("__").filter(|&i| !name[..i].contains('/')) {
        name.replace_range(i..i + 2, "/");
    }
    let name = name.replace('-', "_");
    CONNECTORS.iter().find_map(|&(id, _, _, patterns)| {
        let found = patterns.iter().any(|&p| match p.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == p,
        });
        found.then_some(id)
    })
}

pub(crate) fn is_provider(name: &str) -> bool {
    CONNECTORS.iter().any(|c| c.0 == name)
}
