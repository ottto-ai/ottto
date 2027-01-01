//! Match returned text to the reads that could have produced it.

use super::{texts, Read, Shown, SkillOpenCall, Wait, MAX_TEXT};
use crate::snapshots::SnapshotAccumulator;
use serde_json::Value;
use std::borrow::Cow;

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
        let (mut failed, mut silent) = (0, false);
        // An empty text takes room too.
        let small = texts(content).map(|t| t.len() + 64).sum::<usize>() <= MAX_TEXT;
        for text in texts(content).take_while(|_| small) {
            if codex {
                let (bad, none) = codex_texts(text, &mut pieces);
                failed += bad;
                silent |= none;
            } else {
                pieces.push(Cow::Borrowed(text));
            }
        }
        let text = match pieces.as_slice() {
            [only] => Cow::Borrowed(only.as_ref()),
            _ => Cow::Owned(pieces.join("\n")),
        };
        let stopped = |first: &str| first.trim_start().starts_with("Script failed");
        let error = error
            || codex
                && texts(content).next().is_some_and(stopped)
                && text.starts_with("Script error:");
        let reply = small.then(|| {
            let mut reply = Reply::new(&text, &pieces, &calls, error);
            reply.nonzero |= failed > 0 && failed == pieces.len();
            reply
        });
        self.skill_detector_incomplete |= reply.as_ref().is_none_or(|reply| reply.blocks.more);
        let cell = codex.then(|| running_cell(content)).flatten();
        let mut waiting = Vec::new();
        for call in &calls {
            let now = match &reply {
                None => Shown::Unclear,
                Some(reply) if call.name.is_some() => reply.shows(call),
                Some(reply) => self.unnamed_skills(call, &calls, reply),
            };
            let read = call.reads > Read::Mention;
            let shown = match call.shown.with(now) {
                Shown::Nothing | Shown::NotUsed if silent && read => Shown::Unclear,
                shown => shown,
            };
            if let Some(name) = &call.name
                && (shown == Shown::Body || shown == Shown::Text && read)
            {
                self.opened(name);
            } else if let Some(cell) = &cell {
                // More may come. What was shown so far stays with the call.
                waiting.push(SkillOpenCall {
                    waits_for: Wait::Cell,
                    id: cell.clone(),
                    shown,
                    ..call.clone()
                });
            } else if shown == Shown::Unclear
                || read && matches!(shown, Shown::Nothing | Shown::Text)
            {
                match &call.name {
                    Some(name) => self.unsure(name),
                    None => self.skill_detector_incomplete = true,
                }
            }
        }
        self.skill_use.open.extend(waiting);
    }

    /// Blocks that no read of this call names belong to its read without one.
    fn unnamed_skills(
        &mut self,
        read: &SkillOpenCall,
        calls: &[SkillOpenCall],
        reply: &Reply<'_>,
    ) -> Shown {
        let mut shown = Shown::Nothing;
        for &(name, body) in &reply.blocks.found {
            if calls.iter().any(|call| call.is(name)) {
                continue;
            }
            shown = shown.with(reply.block(body));
            if body && read.reads == Read::Mention {
                // Other files of a folder without a plain name.
                self.skill_detector_incomplete = true;
            } else if body {
                self.opened(name);
            }
        }
        if shown == Shown::Nothing {
            shown = reply.shows(read);
        }
        shown
    }
}

impl SkillOpenCall {
    fn is(&self, name: &str) -> bool {
        let own = self.name.as_deref();
        own.is_some_and(|own| own.eq_ignore_ascii_case(name))
    }
}

/// Less text than this next to a failure can be a message about it.
const SOME: usize = 300;
/// Blocks looked at for reads without a name.
const MAX_FRONTS: usize = 64;

/// What one result shows.
struct Reply<'a> {
    blocks: Blocks<'a>,
    /// The call did not run.
    denied: bool,
    /// It ran, and a command in it failed.
    nonzero: bool,
    /// A line is a known message about a failure, and one names a skill.
    errors: bool,
    skill_error: bool,
    /// Length of the text that is no such line.
    said: usize,
    cut: bool,
    edges: (bool, bool),
}

impl<'a> Reply<'a> {
    fn new(text: &'a str, pieces: &[Cow<'_, str>], calls: &[SkillOpenCall], error: bool) -> Self {
        let exit = |line: &str| {
            pattern!(r"^[ \t]*(?:Exit code [0-9]+|Command (?:exited with code [0-9]+|timed out after .*|aborted))[ \t\r]*$")
                .is_match(line)
        };
        let lines = text.split('\n').filter(|line| !line.trim().is_empty());
        let ran = error
            && (lines.clone().next().is_some_and(exit)
                || lines.clone().next_back().is_some_and(exit));
        let (mut errors, mut skill_error, mut said) = (false, false, 0);
        for line in lines {
            let skill = line.contains("SKILL.md");
            if (said < SOME || skill) && failure(line) {
                errors = true;
                skill_error |= skill;
            } else if !exit(line) {
                said += line.chars().count();
            }
        }
        Self {
            blocks: blocks(text, calls),
            denied: error && !ran,
            nonzero: ran,
            errors,
            skill_error,
            said,
            cut: pattern!(r"tokens truncated|Warning: truncated output|<persisted-output>|\[output truncated|truncated [0-9]+ ").is_match(text),
            edges: kept_edges(pieces),
        }
    }

    fn block(&self, body: bool) -> Shown {
        if body {
            Shown::Body
        } else if self.blocks.only {
            Shown::NotUsed
        } else {
            Shown::Unclear
        }
    }

    /// "Not used" needs a proof: nothing came back but names and descriptions,
    /// the app says that the call failed, or every line is a known failure.
    fn shows(&self, call: &SkillOpenCall) -> Shown {
        let mut blocks = self.blocks.found.iter();
        if let Some(&(_, body)) = blocks.find(|(name, _)| call.is(name)) {
            self.block(body)
        } else if self.denied || self.said == 0 && (self.errors || self.nonzero) {
            Shown::NotUsed
        } else if self.said == 0 {
            Shown::Nothing
        } else if call.reads == Read::Mention {
            Shown::Text
        } else if self.cut && call.reads != Read::Script {
            if edge_visible(call, self.edges) && !self.skill_error {
                Shown::Body
            } else {
                Shown::Unclear
            }
        } else if call.reads == Read::Script
            || self.skill_error
            || (self.errors || self.nonzero) && self.said < SOME
            || self.blocks.only
        {
            Shown::Unclear
        } else {
            Shown::Text
        }
    }
}

/// A known message of a program or an app about a file it did not read.
fn failure(line: &str) -> bool {
    pattern!(r#"^(?:.*: (?:No such file(?: or directory)?|Permission denied|Is a directory|Not a directory|Operation not permitted)(?: \(os error [0-9]+\))?[ \t\r"'}\]]*$|[A-Za-z]*Error: .*(?:No such file|[Pp]ermission denied|Is a directory|ENOENT|EACCES|not exist)|(?:ENOENT|EACCES|EISDIR|EPERM|ENOTDIR): |fatal: |File does not exist\.[ \t\r]*$|[^ \t]+: (?:no matches found|permission denied|no such file or directory): |[gm]?awk: )"#)
        .is_match(line)
}

/// Codex names the cell in the first line of a result that is not the last.
fn running_cell(content: &Value) -> Option<String> {
    let first = texts(content).next()?;
    let cell =
        pattern!(r"^Script running with cell ID ([A-Za-z0-9_:-]{1,64})\n").captures(first)?;
    Some(cell[1].to_string())
}

// Read and nl can prefix every line, including a blank line, with its number.
fn unnumbered(line: &str) -> &str {
    pattern!(r"^[ \t]*[0-9]+[ \t]*[\t→:|│][ \t]?")
        .find(line)
        .map_or(line, |m| &line[m.end()..])
}

/// The blocks of a result that hold a name and a description.
struct Blocks<'a> {
    /// The second value tells that text follows before the next block.
    found: Vec<(&'a str, bool)>,
    /// Others did not fit. Names of the calls always do.
    more: bool,
    /// There are blocks, and nothing else.
    only: bool,
}

fn blocks<'a>(text: &'a str, calls: &[SkillOpenCall]) -> Blocks<'a> {
    let mut found: Vec<(&str, bool)> = Vec::new();
    let (mut more, mut other, mut end) = (false, false, 0);
    let mut last = None::<usize>;
    for start in pattern!(r"(?m)---[ \t]*$").find_iter(text) {
        if start.start() < end {
            continue;
        }
        let rest = &text[start.end()..];
        let mut lines = rest[..rest.floor_char_boundary(6000)]
            .split('\n')
            .skip(1)
            .take(39)
            .peekable();
        let key = |line: &&str| pattern!(r"^[a-z_-]+:").is_match(unnumbered(line));
        if !lines.peek().is_some_and(key) {
            continue;
        }
        let (mut name, mut description, mut closed) = (None, false, false);
        let mut odd = false;
        let (mut count, mut stop) = (0, start.end() + 1);
        for line in lines {
            count += 1;
            stop += line.len() + 1;
            let line = unnumbered(line);
            if line.trim_end() == "---" {
                closed = true;
                break;
            }
            if name.is_none()
                && let Some(raw) = line.strip_prefix("name:")
            {
                name = Some(raw.trim().trim_matches(['\'', '"']).trim()).filter(|n| !n.is_empty());
            }
            description |= line.starts_with("description:");
            odd |= !pattern!(r"^(?:[A-Za-z_-]+:|[ \t#-]|\r?$)").is_match(line);
        }
        let Some(name) = name.filter(|_| description && (closed || count < 39)) else {
            continue;
        };
        let (any, body) = has_text(&text[end..start.start()]);
        // Without its end, text can have run into the block.
        other |= any || odd && !closed;
        if let Some(at) = last {
            found[at].1 |= body;
        }
        end = text.floor_char_boundary(stop);
        last = found.iter().position(|(n, _)| n.eq_ignore_ascii_case(name));
        if last.is_none() && (found.len() < MAX_FRONTS || calls.iter().any(|call| call.is(name))) {
            last = Some(found.len());
            found.push((name, false));
        }
        more |= last.is_none();
    }
    let (any, body) = has_text(&text[end..]);
    if let Some(at) = last {
        found[at].1 |= body;
    }
    let only = !found.is_empty() && !other && !any;
    Blocks { found, more, only }
}

/// Whether there is more than blank lines, rules and marks between files, and
/// whether that is more than failures and notes about a cut.
fn has_text(text: &str) -> (bool, bool) {
    let mut lines = text.split('\n').filter(|line| {
        let bare = unnumbered(line).trim().trim_matches('\u{feff}');
        !bare.is_empty()
            && bare != "---"
            && !pattern!(r"^(?:==> .* <==|\[(?:Showing lines |[0-9]+ more lines )[^\]]*\]|Chunk ID: [0-9A-Za-z_]+)[ \t\r]*$")
                .is_match(line)
    });
    let note = |line| {
        pattern!(r"^[ \t]*(?:…[0-9]+ tokens truncated…|Warning: truncated output[^\n]*|<persisted-output>|\[output truncated[^\]]*\]?)[ \t\r]*$")
            .is_match(line)
    };
    let skill = |line| !failure(line) && !note(line);
    let Some(first) = lines.next() else {
        return (false, false);
    };
    (true, skill(first) || lines.any(skill))
}

fn edge_visible(call: &SkillOpenCall, (head, tail): (bool, bool)) -> bool {
    call.first && head || call.last && tail
}

fn kept_edges(pieces: &[Cow<'_, str>]) -> (bool, bool) {
    let mut cut = pieces.iter().filter(|p| p.contains("tokens truncated"));
    let (Some(text), None) = (cut.next(), cut.next()) else {
        return (false, false);
    };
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
    };
    (kept(&head), kept(&text[last.end()..]))
}

/// Decode one transport envelope. Text inside it stays text, and so does a
/// printed line of a transcript, which holds result envelopes of its own.
/// Returns how many of the added texts come from a failed command, and whether
/// the envelope holds no text at all.
fn codex_texts<'a>(text: &'a str, out: &mut Vec<Cow<'a, str>>) -> (usize, bool) {
    fn walk(value: Value, out: &mut Vec<Cow<'_, str>>) -> usize {
        let mut failed = 0;
        match value {
            Value::Object(map) => {
                if ["payload", "call_id", "tool_use_id", "toolCallId"]
                    .iter()
                    .any(|key| map.contains_key(*key))
                    || map.get("message").is_some_and(Value::is_object)
                {
                    out.push("[record]".into());
                    return 0;
                }
                let exit = map.get("exit_code").and_then(Value::as_i64);
                for (key, v) in map {
                    match v {
                        Value::String(text) => {
                            if matches!(
                                key.as_str(),
                                "output" | "stdout" | "text" | "value" | "contents"
                            ) {
                                let bad = exit.is_some_and(|code| code != 0);
                                failed += usize::from(bad);
                                out.push(Cow::Owned(text));
                            }
                        }
                        v => failed += walk(v, out),
                    }
                }
            }
            Value::Array(list) => {
                for v in list {
                    failed += walk(v, out);
                }
            }
            Value::String(s) => out.push(Cow::Owned(s)),
            _ => {}
        }
        failed
    }
    let header = pattern!(
        r"^[ \t\r\n]*Script (?:completed|failed|running with cell ID [^\n]*)\n(?:Wall time[^\n]*\n)?(?:Output:[ \t]*(?:\n|$))?"
    );
    let text = header.find(text).map_or(text, |m| &text[m.end()..]);
    let raw = text.trim_start();
    if raw.is_empty() {
        return (0, false);
    }
    if raw.starts_with(['{', '['])
        && let Ok(value) = serde_json::from_str(raw)
    {
        let before = out.len();
        let failed = walk(value, out);
        return (failed, out.len() == before);
    }
    let record =
        pattern!(r#""(?:payload|message)":[ \t]*\{|"(?:call_id|tool_use_id|toolCallId)":[ \t]*""#);
    if !record.is_match(text)
        && (text.contains("\"output\":\"")
            || pattern!(r#"^(Warning: [^\n]*\n(Total output lines[^\n]*\n)?[ \t\r\n]*)?\[["{\[]"#)
                .is_match(text))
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
    (0, false)
}
