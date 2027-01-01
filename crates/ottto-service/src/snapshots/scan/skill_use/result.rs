//! Match returned text to the reads that could have produced it.

use super::{texts, Read, Shown, SkillOpenCall, Wait};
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
        let mut failed = 0;
        for text in texts(content) {
            if codex {
                failed += codex_texts(text, &mut pieces);
            } else {
                pieces.push(Cow::Borrowed(text));
            }
        }
        let text = match pieces.as_slice() {
            [only] => Cow::Borrowed(only.as_ref()),
            _ => Cow::Owned(pieces.join("\n")),
        };
        let mut reply = Reply::new(&text, &calls, error);
        reply.nonzero |= failed > 0 && failed == pieces.len();
        if reply.cut {
            reply.edges = kept_edges(&pieces);
        }
        let cell = codex.then(|| running_cell(content)).flatten();
        let mut waiting = Vec::new();
        for call in &calls {
            let now = match &call.name {
                Some(name) => reply.shows(call, name),
                None => self.unnamed_skills(call.reads, &calls, &reply),
            };
            if let Some(cell) = &cell
                && (now != Shown::Body || call.reads == Read::Other)
            {
                // More may come. What was shown so far stays with the call.
                waiting.push(SkillOpenCall {
                    waits_for: Wait::Cell,
                    id: cell.clone(),
                    shown: call.shown.with(now),
                    ..call.clone()
                });
                continue;
            }
            let Some(name) = &call.name else {
                let silent = reply.said == 0 && (reply.nonzero || !reply.failures.is_empty());
                self.skill_detector_incomplete |= call.shown.with(now) != Shown::Top
                    && call.reads != Read::Mention
                    && !reply.denied
                    && !silent;
                continue;
            };
            match call.shown.with(now) {
                _ if call.reads == Read::Other => {}
                Shown::Body | Shown::Text => self.opened(name),
                Shown::Top | Shown::Failed => {}
                Shown::Nothing
                    if reply.denied || !matches!(call.reads, Read::Whole | Read::Script) => {}
                Shown::Nothing | Shown::Unclear => self.unsure(name),
            }
        }
        self.skill_use.open.extend(waiting);
    }

    /// Blocks that no read of this call names belong to its read without one.
    fn unnamed_skills(&mut self, read: Read, calls: &[SkillOpenCall], reply: &Reply<'_>) -> Shown {
        let mut shown = Shown::Nothing;
        for &(name, body) in &reply.fronts {
            if calls.iter().any(|call| call.is(name)) {
                continue;
            }
            shown = Shown::Top;
            if body && read == Read::Mention {
                // Other files of a folder without a plain name.
                self.skill_detector_incomplete = true;
            } else if body {
                self.opened(name);
            }
        }
        self.skill_detector_incomplete |= reply.more_fronts;
        shown
    }
}

impl SkillOpenCall {
    fn is(&self, name: &str) -> bool {
        let own = self.name.as_deref();
        own.is_some_and(|own| own.eq_ignore_ascii_case(name))
    }
}

/// From this size on a text with more than failures in it holds none.
const LONG: usize = 1500;
/// Text that is more than a message next to a failure.
const SOME: usize = 300;
/// Blocks looked at for reads without a name.
const MAX_FRONTS: usize = 64;

/// What one result shows.
struct Reply<'a> {
    fronts: Vec<(&'a str, bool)>,
    more_fronts: bool,
    /// The call did not run.
    denied: bool,
    /// It ran, and a command in it failed.
    nonzero: bool,
    failures: Vec<&'a str>,
    /// Length of the text that is no message about a failure, up to `SOME`.
    said: usize,
    cut: bool,
    edges: (bool, bool),
}

impl<'a> Reply<'a> {
    fn new(text: &'a str, calls: &[SkillOpenCall], error: bool) -> Self {
        let exit = |line: &&str| {
            pattern!(r"^[ \t]*(?:Exit code [0-9]+|Command (?:exited with code [0-9]+|timed out after .*|aborted))[ \t\r]*$")
                .is_match(line)
        };
        let failure = |line: &&str| {
            pattern!(r#"^(?:.*: (?:No such file(?: or directory)?|Permission denied|Is a directory|Not a directory|Operation not permitted)(?: \(os error [0-9]+\))?[ \t\r"'}\]]*$|[A-Za-z]*Error: .*(?:No such file|[Pp]ermission denied|Is a directory|ENOENT|EACCES|not exist)|(?:ENOENT|EACCES|EISDIR|EPERM|ENOTDIR): |fatal: |File does not exist\.|[^ \t]+: (?:no matches found|permission denied|no such file or directory): |[gm]?awk: )"#)
                .is_match(line)
        };
        let lines = text.split('\n').filter(|line| !line.trim().is_empty());
        let ran = error
            && (lines.clone().next().is_some_and(|l| exit(&l))
                || lines.clone().next_back().is_some_and(|l| exit(&l)));
        let short = text.chars().nth(LONG - 1).is_none();
        let mut failures = Vec::new();
        let mut said = 0;
        for line in lines {
            if failure(&line) {
                failures.push(line);
            } else if !exit(&line) {
                said += line.chars().take(SOME).count();
            }
            if said >= SOME && !short {
                failures.clear();
                break;
            }
        }
        let (fronts, more_fronts) = fronts(text, calls);
        Self {
            fronts,
            more_fronts,
            denied: error && !ran || text.starts_with("Script error:"),
            nonzero: ran,
            failures,
            said,
            cut: pattern!(r"tokens truncated|Warning: truncated output|<persisted-output>|\[output truncated|truncated [0-9]+ ").is_match(text),
            edges: (false, false),
        }
    }

    fn shows(&self, call: &SkillOpenCall, name: &str) -> Shown {
        if let Some((_, body)) = self.fronts.iter().find(|(front, _)| call.is(front)) {
            return if *body { Shown::Body } else { Shown::Top };
        }
        if call.reads <= Read::Mention || self.denied {
            return Shown::Nothing;
        }
        let file = format!("{name}/SKILL.md").to_lowercase();
        if self
            .failures
            .iter()
            .any(|line| names_file(&line.to_lowercase(), &file))
        {
            return Shown::Failed;
        }
        let vague = self.failures.iter().any(|line| !line.contains("/SKILL.md"));
        if self.said == 0 {
            return if vague || self.nonzero && self.failures.is_empty() {
                Shown::Failed
            } else {
                Shown::Nothing
            };
        }
        if self.cut && call.reads != Read::Script {
            return if edge_visible(call, self.edges) {
                Shown::Body
            } else {
                Shown::Unclear
            };
        }
        let only_tops = !self.fronts.is_empty() && self.fronts.iter().all(|(_, body)| !body);
        if call.reads == Read::Script || (vague || self.nonzero) && self.said < SOME || only_tops {
            Shown::Unclear
        } else if call.reads == Read::Part {
            Shown::Body
        } else {
            Shown::Text
        }
    }
}

/// Whether the line holds this path, and not one that only ends like it.
fn names_file(line: &str, file: &str) -> bool {
    line.match_indices(file)
        .any(|(at, _)| !line[..at].ends_with(|c: char| c.is_alphanumeric() || "_.:-".contains(c)))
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

/// A name and description identify the block. Only nearby text after its
/// closing line proves the instructions were shown. Names of the calls always
/// fit. The second value tells that other names did not.
fn fronts<'a>(text: &'a str, calls: &[SkillOpenCall]) -> (Vec<(&'a str, bool)>, bool) {
    let mut found: Vec<(&str, bool)> = Vec::new();
    let mut more = false;
    for start in pattern!(r"(?m)---[ \t]*$").find_iter(text) {
        let rest = &text[start.end()..];
        let mut lines = rest[..rest.floor_char_boundary(6000)]
            .split('\n')
            .skip(1)
            .take(39)
            .peekable();
        let key = |line: &str| pattern!(r"^[a-z_-]+:").is_match(unnumbered(line));
        if !lines.peek().is_some_and(|line| key(line)) {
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
                name = Some(raw.trim().trim_matches(['\'', '"']).trim()).filter(|n| !n.is_empty());
            }
            description |= line.starts_with("description:");
        }
        if let Some(name) = name
            && description
            && (closed || count < 39)
        {
            let after: Vec<_> = lines.take(8).collect();
            // The next block is no text of this one. A rule alone is none.
            let rule = |line: &str| unnumbered(line).trim_end() == "---";
            let next = after
                .windows(2)
                .position(|pair| rule(pair[0]) && key(pair[1]));
            let body = after[..next.unwrap_or(after.len()).min(7)]
                .iter()
                .any(|line| {
                    !unnumbered(line).is_empty()
                        && !rule(line)
                        && !["==>", "… ", "[", "Chunk"]
                            .iter()
                            .any(|p| line.starts_with(p))
                });
            if let Some(known) = found.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
                known.1 |= body;
            } else if found.len() < MAX_FRONTS || calls.iter().any(|call| call.is(name)) {
                found.push((name, body));
            } else {
                more = true;
            }
        }
    }
    (found, more)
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

/// Decode one transport envelope. Text inside it stays text, and so does a
/// printed line of a transcript, which holds result envelopes of its own.
/// Returns how many of the added texts come from a failed command.
fn codex_texts<'a>(text: &'a str, out: &mut Vec<Cow<'a, str>>) -> usize {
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
        r"^[ \t\r\n]*Script (?:completed|running|failed)[^\n]*\n(?:Wall time[^\n]*\n)?(?:Output:[ \t]*(?:\n|$))?"
    );
    let text = header.find(text).map_or(text, |m| &text[m.end()..]);
    let raw = text.trim_start();
    if raw.is_empty() {
        return 0;
    }
    if raw.starts_with(['{', '['])
        && let Ok(value) = serde_json::from_str(raw)
    {
        return walk(value, out);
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
    0
}
