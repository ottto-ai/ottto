//! Match returned text to the reads that could have produced it.

use super::{texts, Read, SkillOpenCall, Wait};
use crate::snapshots::SnapshotAccumulator;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

impl SnapshotAccumulator {
    pub(super) fn skill_result(&mut self, id: &Value, content: &Value, error: bool, codex: bool) {
        let Some(id) = id.as_str() else { return };
        let mut calls = self.skill_use.take_waiting(Wait::Call, id);
        if calls.is_empty() {
            return;
        }
        if calls[0].reads == Read::Skill {
            if !error {
                self.started(calls.remove(0).name);
            }
            return;
        }
        let mut pieces = Vec::new();
        for text in texts(content) {
            if codex {
                codex_texts(text, &mut pieces);
            } else {
                pieces.push(Cow::Borrowed(text));
            }
        }
        let text = match pieces.as_slice() {
            [only] => Cow::Borrowed(only.as_ref()),
            _ => Cow::Owned(pieces.join("\n")),
        };
        let fronts = fronts(&text);
        if codex && let Some(cell) = running_cell(content) {
            // A yielded cell may already have printed a complete skill.
            for mut call in calls {
                if let Some(name) = &call.name
                    && fronts.get(name.as_str()) == Some(&true)
                {
                    self.opened(name);
                    continue;
                }
                call.waits_for = Wait::Cell;
                call.id = cell.clone();
                self.skill_use.open.push(call);
            }
            return;
        }
        let cut = pattern!(r"tokens truncated|Warning: truncated output|<persisted-output>|\[output truncated|truncated [0-9]+ ").is_match(&text);
        let edges = kept_edges(&pieces);
        let size = text.chars().take(1500).count();
        let short_error = error && size < 300;
        let missing = size < 1500
            && (text.contains("does not exist") || text.contains("No such file or directory"));
        for call in &calls {
            let Some(name) = &call.name else {
                let mut found = false;
                for (&name, &body) in &fronts {
                    if !calls.iter().any(|c| c.name.as_deref() == Some(name)) {
                        found = true;
                        if body && call.reads == Read::Mention {
                            // Other files of a folder without a plain name.
                            self.skill_detector_incomplete = true;
                        } else if body {
                            self.opened(name);
                        }
                    }
                }
                self.skill_detector_incomplete |=
                    !found && !short_error && call.reads != Read::Mention;
                continue;
            };
            if let Some(&body) = fronts.get(name.as_str()) {
                if body {
                    self.opened(name);
                }
            } else if call.reads != Read::Mention
                && !text.starts_with("Script error:")
                && !missing
                && !(size < 1500 && missing_file(&text, name))
            {
                match call.reads {
                    Read::Part if !cut => {
                        if !short_error && !text.trim().is_empty() {
                            self.opened(name);
                        }
                    }
                    Read::Script => self.unsure(name),
                    _ if cut => {
                        if edge_visible(call, edges) {
                            self.opened(name);
                        } else {
                            self.unsure(name);
                        }
                    }
                    _ if error => {}
                    _ if text.trim().is_empty() => self.unsure(name),
                    _ => self.opened(name),
                }
            }
        }
    }
}

fn missing_file(text: &str, name: &str) -> bool {
    text.match_indices(&format!("{name}/SKILL.md"))
        .any(|(at, path)| {
            text[at + path.len()..]
                .trim_start_matches(['\'', '"', '’'])
                .starts_with(": No such file")
        })
}

fn running_cell(content: &Value) -> Option<String> {
    let mut prefix = String::new();
    for piece in texts(content) {
        if !prefix.is_empty() {
            prefix.push(' ');
        }
        prefix.extend(piece.chars().take(300 - prefix.chars().count()));
        if prefix.chars().count() == 300 {
            break;
        }
    }
    if !pattern!(r"[Rr]unning|RUNNING|[Yy]ielded").is_match(&prefix) {
        return None;
    }
    let found =
        pattern!(r#"[Cc]ell(?:_id| id| ID)?[" \t\r\n:]+([A-Za-z0-9_-]+)"#).captures(&prefix)?;
    Some(found[1].to_string())
}

// Read and nl can prefix every line, including a blank line, with its number.
fn unnumbered(line: &str) -> &str {
    pattern!(r"^[ \t]*[0-9]+[ \t]*[\t→:|│][ \t]?")
        .find(line)
        .map_or(line, |m| &line[m.end()..])
}

/// A name and description identify the block. Only nearby text after its
/// closing line proves the instructions were shown.
fn fronts(text: &str) -> BTreeMap<&str, bool> {
    let mut found = BTreeMap::new();
    for start in pattern!(r"(?m)---[ \t]*$").find_iter(text) {
        let rest = &text[start.end()..];
        let mut lines = rest[..rest.floor_char_boundary(6000)]
            .split('\n')
            .skip(1)
            .take(39)
            .peekable();
        if !lines
            .peek()
            .is_some_and(|line| pattern!(r"^[a-z_-]+:").is_match(unnumbered(line)))
        {
            continue;
        }
        let mut name = None;
        let mut description = false;
        let mut count = 0;
        let mut closed = false;
        for line in &mut lines {
            count += 1;
            let line = unnumbered(line);
            if line.trim_end() == "---" {
                closed = true;
                break;
            }
            if name.is_none()
                && let Some(raw) = line.strip_prefix("name:")
            {
                name = Some(raw.trim().trim_matches(['\'', '"']));
            }
            description |= line.starts_with("description:");
        }
        if let Some(name) = name
            && description
            && (closed || count < 39)
        {
            let body = lines.take(7).any(|line| {
                !unnumbered(line).is_empty()
                    && !["==>", "… ", "[", "Chunk"]
                        .iter()
                        .any(|p| line.starts_with(p))
            });
            *found.entry(name).or_default() |= body;
        }
    }
    found
}

fn edge_visible(call: &SkillOpenCall, (head, tail): (bool, bool)) -> bool {
    call.first && head || call.last && tail
}

fn kept_edges(pieces: &[Cow<'_, str>]) -> (bool, bool) {
    let mut cut = pieces.iter().filter(|p| p.contains("tokens truncated"));
    let Some(text) = cut.next() else {
        return (false, false);
    };
    if cut.next().is_some() {
        return (false, false);
    }
    let mut marks = pattern!(r"(?m)^.*tokens truncated.*$").find_iter(text);
    let Some(first) = marks.next() else {
        return (false, false);
    };
    let last = marks.last().unwrap_or(first);
    let head =
        pattern!(r"^[ \t\r\n]*Warning: truncated output[^\n]*\n(Total output lines[^\n]*\n)?")
            .replace(&text[..first.start()], "");
    let kept = |s: &str| {
        s.lines()
            .filter(|l| l.trim().chars().nth(30).is_some())
            .nth(9)
            .is_some()
            && !pattern!(r"SKILL\.md[^\n]*No such file").is_match(s)
    };
    (kept(&head), kept(&text[last.end()..]))
}

/// Decode one transport envelope. Text inside it stays text, even when it
/// happens to be a transcript containing more result envelopes.
fn codex_texts<'a>(text: &'a str, out: &mut Vec<Cow<'a, str>>) {
    fn walk(value: Value, out: &mut Vec<Cow<'_, str>>) {
        match value {
            Value::Object(map) => {
                for (key, v) in map {
                    if !v.is_string()
                        || matches!(
                            key.as_str(),
                            "output" | "stdout" | "text" | "value" | "contents"
                        )
                    {
                        walk(v, out);
                    }
                }
            }
            Value::Array(list) => {
                for v in list {
                    walk(v, out);
                }
            }
            Value::String(s) => out.push(Cow::Owned(s)),
            _ => {}
        }
    }
    let raw = text.trim_start();
    if pattern!(
        r"^Script (completed|running|failed)[^\n]*\n(Wall time[^\n]*\n)?(Output:)?[ \t\r\n]*$"
    )
    .is_match(raw)
    {
        return;
    }
    if raw.starts_with(['{', '['])
        && let Ok(value) = serde_json::from_str(raw)
    {
        walk(value, out);
    } else if text.contains("\"output\":\"")
        || pattern!(r#"^(Warning: [^\n]*\n(Total output lines[^\n]*\n)?[ \t\r\n]*)?\[["{\[]"#)
            .is_match(text)
    {
        // A cut can leave the JSON incomplete. Unescape just one level.
        let raw = if text.contains("\"output\":\"") {
            text.replace("\"output\":\"", "\"output\":\"\n")
        } else {
            text.replace("\"---\\n", "\n---\\n")
        };
        let mut decoded = String::new();
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => decoded.push('\n'),
                    Some('t') => decoded.push('\t'),
                    Some(c) => decoded.extend(['\\', c]),
                    None => decoded.push('\\'),
                }
            } else {
                decoded.push(ch);
            }
        }
        out.push(Cow::Owned(decoded));
    } else {
        out.push(Cow::Borrowed(text));
    }
}
