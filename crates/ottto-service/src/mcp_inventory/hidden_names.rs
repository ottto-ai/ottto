//! Configured names with the shape of a key, in the inventory as it is sent.

use super::McpServerInput;
use crate::key_shapes::holds_key;
use std::collections::BTreeSet;

/// Gives a server or a tool whose name holds the shape of a key a numbered
/// word, and leaves out such a plugin name. A key that starts in the server's
/// name and ends in the tool's hides both. The receiver writes the same words.
pub(super) fn hide_key_shapes(servers: &mut [McpServerInput]) {
    let mut hidden = Vec::with_capacity(servers.len());
    for McpServerInput {
        server,
        plugin,
        tools,
        ..
    } in &mut *servers
    {
        let own = holds_key(server);
        let mut across = false;
        let hides: Vec<bool> = tools
            .iter()
            .map(|tool| {
                if holds_key(&tool.name) {
                    return true;
                }
                let both = !own && holds_key(&format!("mcp__{server}__{}", tool.name));
                across |= both;
                both
            })
            .collect();
        number(
            tools.iter_mut().map(|tool| &mut tool.name),
            &hides,
            "hidden tool",
        );
        *plugin = plugin.take().filter(|name| !holds_key(name));
        hidden.push(own || across);
    }
    let names = servers.iter_mut().map(|server| &mut server.server);
    number(names, &hidden, "hidden connector");
}

/// Sizes are added up by name, so the hidden names of one list differ: `word`,
/// `word 2` and so on, without a number that a name in the list already has.
fn number<'a>(names: impl Iterator<Item = &'a mut String>, hides: &[bool], word: &str) {
    if !hides.contains(&true) {
        return;
    }
    let (hidden, kept): (Vec<_>, Vec<_>) = names.zip(hides).partition(|(_, hide)| **hide);
    let taken: BTreeSet<String> = kept.iter().map(|(name, _)| matched(name)).collect();
    let words = (1..).map(|n| match n {
        1 => word.to_string(),
        n => format!("{word} {n}"),
    });
    let free = words.filter(|word| !taken.contains(&matched(word)));
    for ((name, _), word) in hidden.into_iter().zip(free) {
        *name = word;
    }
}

/// The form in which the receiver compares two names: letters and digits in
/// lower case, everything between them one underscore.
fn matched(name: &str) -> String {
    let lowered = name.to_lowercase();
    let words = lowered.split(|c: char| !c.is_ascii_alphanumeric());
    words
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

#[cfg(test)]
mod tests;
