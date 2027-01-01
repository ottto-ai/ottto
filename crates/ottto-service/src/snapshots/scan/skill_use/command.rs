//! Which skills a call can show, and how much evidence its output needs.

use super::{kept_id, Read, Shown, SkillOpenCall, Wait};
use crate::composition_kinds::shell::shell_pipelines;
use crate::snapshots::{
    bounded_activity_label, for_each_skill_md_reference, u64_at, SnapshotAccumulator,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Reads {
    named: BTreeMap<String, Read>,
    /// Files of the same name that are no skills.
    others: BTreeSet<String>,
    unnamed: Option<Read>,
    first: Option<String>,
    last: Option<String>,
    written: usize,
}

/// More names than can wait for a result.
const MAX_NAMES: usize = 64;
/// What the variables of one call may add to its text.
const MAX_WRITTEN: usize = 64 * 1024;
const MAX_HEREDOCS: usize = 32;

impl Reads {
    fn add(&mut self, name: String, read: Read) {
        if read == Read::Other {
            if self.others.len() < MAX_NAMES {
                self.others.insert(name);
            }
        } else if self.named.len() < MAX_NAMES || self.named.contains_key(&name) {
            let entry = self.named.entry(name).or_insert(read);
            *entry = (*entry).max(read);
        } else {
            self.unnamed = self.unnamed.max(Some(read.max(Read::Mention)));
        }
    }

    fn paths(&mut self, text: &str, read: Read) {
        let unknown = references(text, |name, skill| {
            self.add(name, if skill { read } else { Read::Other });
        });
        if unknown && read != Read::Mention {
            self.unnamed = Some(Read::Whole);
        }
    }

    /// Whether a variable may be written out once more. Without it the call
    /// has a read that it cannot name.
    fn write(&mut self, value: &str) -> bool {
        self.written += value.len();
        if self.written > MAX_WRITTEN {
            self.unnamed = Some(Read::Whole);
        }
        self.written <= MAX_WRITTEN
    }

    fn register(mut self, acc: &mut SnapshotAccumulator, id: &str, raw: &str) {
        if !raw.contains("SKILL.md") {
            for m in pattern!(r#"skills/([^/\\ \t\r\n"'`;|&()<>]+)"#).captures_iter(raw) {
                if let Some(name) = bounded_activity_label(&m[1]) {
                    self.add(name, Read::Mention);
                } else {
                    self.unnamed = self.unnamed.max(Some(Read::Mention));
                }
            }
        }
        // Another file matters only when a read without a name could show it.
        if self.unnamed > Some(Read::Mention) {
            for name in self.others {
                self.named.entry(name).or_insert(Read::Other);
            }
        }
        let named = self.named.into_iter().map(|(n, r)| (Some(n), r));
        let mut calls: Vec<_> = named.chain(self.unnamed.map(|read| (None, read))).collect();
        // The places go to the reads first.
        calls.sort_by_key(|(_, read)| std::cmp::Reverse(*read));
        for (name, reads) in calls {
            acc.wait_for_skill(SkillOpenCall {
                waits_for: Wait::Call,
                id: kept_id(id),
                first: name.is_some() && self.first == name,
                last: name.is_some() && self.last == name,
                name,
                reads,
                shown: Shown::Nothing,
            });
        }
    }
}

pub(super) fn file(
    acc: &mut SnapshotAccumulator,
    id: &str,
    path: &str,
    input: &Value,
    search: bool,
) {
    if !path.contains("SKILL.md") && !path.contains("skills/") {
        return;
    }
    let mut reads = Reads::default();
    let read = if search {
        Read::Mention
    } else if u64_at(input, &["offset"]).is_some_and(|n| n > 1) {
        Read::Part
    } else {
        Read::Whole
    };
    reads.paths(&without_spaces(path), read);
    reads.register(acc, id, path);
}

pub(super) fn attachment(acc: &mut SnapshotAccumulator, path: &str) {
    if path.ends_with("/SKILL.md") {
        let unknown = references(&without_spaces(path), |name, skill| {
            if skill {
                acc.opened(&name);
            }
        });
        acc.skill_detector_incomplete |= unknown;
    }
}

/// A space ends a path in a command. In one path it must not turn the last
/// word of a folder's name into a skill, so that name is then unknown. The
/// same goes for a quote that belongs to the name.
fn without_spaces(path: &str) -> String {
    path.replace(|c: char| c.is_whitespace() || QUOTES.contains(&c), "?")
}

const QUOTES: [char; 3] = ['"', '\'', '`'];

/// A bare name, a skill root or a variable root can denote a skill. A
/// concrete unrelated folder (for example a task definition) cannot: its name
/// comes with `false`. Returns whether a skill has no name here.
fn references(text: &str, mut put: impl FnMut(String, bool)) -> bool {
    let mut unknown = false;
    let quoted = pattern!(r#"(^|[ \t\r\n=(,\[{])(["'`][~./$][^"'`\n;|&]*/SKILL\.md)"#);
    let text = &quoted.replace_all(text, |m: &regex::Captures<'_>| {
        let (quote, path) = m[2].split_at(1);
        format!("{}{quote}{}", &m[1], without_spaces(path))
    });
    for m in pattern!(r#"[^ \t\r\n"'=();|&<>`]*?SKILL\.md"#).find_iter(text) {
        if text[m.end()..].starts_with(|c: char| c.is_alphanumeric() || "_.-".contains(c)) {
            continue;
        }
        let path = m.as_str();
        let Some(dir) = path.strip_suffix("/SKILL.md") else {
            unknown |= path == "SKILL.md"
                || [",SKILL.md", "{SKILL.md", "*SKILL.md"]
                    .iter()
                    .any(|end| path.ends_with(end));
            continue;
        };
        let (root, name) = dir.rsplit_once('/').unwrap_or(("", dir));
        let other = dir.contains(TASKS)
            || root.bytes().any(|b| b.is_ascii_alphabetic())
                && !root.contains("skills")
                && !root.contains(['$', '{', '*'])
                && !pattern!(r"^r[0-9]+$").is_match(root)
                && !name.contains(['$', '*', '?']);
        let mut put = |name| put(name, !other);
        if let Some(parts) =
            pattern!(r"^([A-Za-z0-9_.:-]*)\{([A-Za-z0-9_.,:-]+)\}([A-Za-z0-9_.:-]*)$")
                .captures(name)
            && (!parts[1].is_empty() || !parts[3].is_empty())
        {
            if parts[1].len() + parts[3].len() > 96 {
                unknown |= !other;
                continue;
            }
            for word in parts[2].split(',') {
                let expanded = format!("{}{word}{}/SKILL.md", &parts[1], &parts[3]);
                unknown |= !for_each_skill_md_reference(&expanded, &mut put) && !other;
            }
        } else {
            unknown |= !for_each_skill_md_reference(path, &mut put) && !other;
        }
    }
    unknown
}

fn literals(text: &str) -> impl Iterator<Item = String> + '_ {
    pattern!(r#"(?s)"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`"#)
        .find_iter(text)
        .filter(|m| m.as_str() != "\"\"")
        .map(|m| {
            let quoted = m.as_str();
            let raw = &quoted[1..quoted.len() - 1];
            pattern!(r"(?s)\\(.)")
                .replace_all(raw, |m: &regex::Captures<'_>| match &m[1] {
                    "n" => "\n".to_owned(),
                    "t" => "\t".to_owned(),
                    s => s.to_owned(),
                })
                .into_owned()
        })
}

fn codex_commands(raw: &str) -> Vec<String> {
    if let Ok(Value::Object(args)) = serde_json::from_str(raw) {
        return vec![match args.get("cmd").or_else(|| args.get("command")) {
            Some(Value::Array(words)) => words
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            Some(Value::String(text)) => text.clone(),
            _ => raw.into(),
        }];
    }
    let commands: Vec<_> = literals(raw).collect();
    if commands.is_empty() {
        vec![raw.into()]
    } else {
        commands
    }
}

pub(super) fn shell(acc: &mut SnapshotAccumulator, id: &str, raw: &str, codex: bool) {
    if !raw.contains("SKILL.md") && !raw.contains("skills/") {
        return;
    }
    let mut reads = Reads::default();
    if raw.contains("SKILL.md") {
        let commands = if codex {
            codex_commands(raw)
        } else {
            vec![raw.to_owned()]
        };
        let mut printing = commands.iter().filter(|s| {
            s.trim().contains(char::is_whitespace)
                && pattern!(r"(^|[;&|\n(][ \t\r\n]*)(cat|sed|head|tail|nl|git|rg|grep|ls|cd|find|awk|jq|python3?|title=|printf|echo|for|wc|bat|test|source|set|gh|S=|bash|scripts/|\./|\.agents/)").is_match(s)
        });
        let single = printing.next().filter(|_| printing.next().is_none());
        let mut dirs = Scope::default();
        if codex {
            for m in pattern!(r#"([a-zA-Z_][A-Za-z0-9_]*)[ \t\r\n]*=[ \t\r\n]*["'`]?([^ \t\r\n"'`;&|()<>]*skills/[A-Za-z0-9_.-]+)"#)
                .captures_iter(raw)
            {
                dirs.set(m[1].to_owned(), &m[2]);
            }
            for m in
                pattern!(r#"store\([ \t\r\n]*["'`]([A-Za-z0-9_]+)["'`][ \t\r\n]*,[ \t\r\n]*["'`]([^ \t\r\n"'`;&|()<>]*skills/[A-Za-z0-9_.-]+)"#)
                    .captures_iter(raw)
            {
                dirs.set(format!("load:{}", &m[1]), &m[2]);
            }
        }
        for command in &commands {
            if command.contains("SKILL.md") {
                classify(command, &mut reads, &dirs, single == Some(command), 0);
            }
        }
    }
    reads.register(acc, id, raw);
}

#[derive(PartialEq, Eq)]
enum Kind {
    Whole,
    Part,
    Script,
    Shell,
    Write,
    Search,
}

const SCRIPTS: [&str; 6] = ["python", "node", "ruby", "perl", "deno", "uv"];

/// Programs whose output is known. Any other may be a helper that prints files.
const KNOWN: &str =
    "grep rg egrep fgrep ag wc ls find fd stat test echo printf cp mv rm ln mkdir touch diff \
    cmp git shasum md5 sha256sum du file basename dirname cut sort uniq jq awk sed gh chmod \
    readlink realpath open code tar zip rsync scp comm tr cd pwd date for done fi";

fn identifier(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with(|c: char| c.is_ascii_digit())
        && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

struct Stage<'a> {
    program: &'a str,
    args: &'a [String],
    text: String,
    kind: Kind,
}

impl<'a> Stage<'a> {
    fn new(words: &'a [String]) -> Self {
        let mut words = words;
        while let Some(w) = words.first() {
            if matches!(
                w.as_str(),
                "sudo"
                    | "nice"
                    | "command"
                    | "time"
                    | "do"
                    | "then"
                    | "else"
                    | "if"
                    | "while"
                    | "until"
                    | "!"
                    | "{"
                    | "env"
                    | "exec"
                    | "builtin"
                    | "elif"
            ) || w.split_once('=').is_some_and(|(var, _)| identifier(var))
            {
                words = &words[1..];
            } else {
                break;
            }
        }
        if words.first().is_some_and(|w| w == "timeout") {
            words = words.get(2..).unwrap_or_default();
        }
        let program = words
            .first()
            .and_then(|w| w.rsplit('/').next())
            .unwrap_or_default();
        let args = words.get(1..).unwrap_or_default();
        let text = words.join(" ");
        let kind = if args.iter().any(|arg| arg == ">") {
            Kind::Write
        } else {
            match program {
                "cat" | "bat" | "batcat" | "less" | "more" | "head" | "nl" => Kind::Whole,
                "tail" => Kind::Part,
                "sed" if pattern!(r"[ \t\r\n]-[a-zA-Z]*i(?-u:\b)|--in-place").is_match(&text) => {
                    Kind::Write
                }
                "sed"
                    if pattern!(r"[ \t\r\n]-[a-zA-Z]*n").is_match(&text)
                        && !pattern!(r"[0-9][,p]|,[ \t\r\n]*[/+$]|\$p").is_match(&text) =>
                {
                    Kind::Search
                }
                "sed" if text.contains(" -n") && !pattern!(r"(^|[^0-9,])1,|1p").is_match(&text) => {
                    Kind::Part
                }
                "sed" => Kind::Whole,
                "awk" if text.contains("NR") && !text.contains('~') => {
                    if pattern!(r"NR[ \t\r\n]*<").is_match(&text) && !text.contains('>') {
                        Kind::Whole
                    } else {
                        Kind::Part
                    }
                }
                "awk" if pattern!(r"/[^/]+/[ \t\r\n]*,[ \t\r\n]*/[^/]+/").is_match(&text) => {
                    Kind::Part
                }
                "git"
                    if text.contains(':')
                        && pattern!(r"(?-u:\b)(show|cat-file)(?-u:\b)").is_match(&text) =>
                {
                    Kind::Whole
                }
                "bash" | "sh" | "zsh" | "ssh" => Kind::Shell,
                "xargs" if pattern!(r"(?-u:\b)(cat|head|tail|sed|nl)(?-u:\b)").is_match(&text) => {
                    Kind::Whole
                }
                "find" if pattern!(r"-exec[ \t\r\n]+(cat|head|sed|tail|nl)").is_match(&text) => {
                    Kind::Whole
                }
                p if SCRIPTS.iter().any(|s| p.starts_with(s)) => Kind::Script,
                _ => Kind::Search,
            }
        };
        Self {
            program,
            args,
            text,
            kind,
        }
    }

    fn reads(&self) -> bool {
        matches!(self.kind, Kind::Whole | Kind::Part)
    }

    fn passes(&self) -> bool {
        matches!(
            self.program,
            "head"
                | "tail"
                | "cat"
                | "cut"
                | "nl"
                | "tr"
                | "fold"
                | "less"
                | "more"
                | "expand"
                | "fmt"
                | "tee"
        ) || self.program == "sed" && self.reads()
    }

    fn unknown(&self) -> bool {
        self.kind == Kind::Search
            && identifier(&self.program.replace('-', "_"))
            && !self.program.starts_with('-')
            && !KNOWN.split(' ').any(|known| known == self.program)
    }

    fn quiet(&self) -> bool {
        matches!(
            self.program,
            "" | "cd"
                | "printf"
                | "echo"
                | "date"
                | "pwd"
                | "set"
                | "true"
                | ":"
                | "export"
                | "source"
                | "unset"
                | "title"
        ) || pattern!(r"^git( -C [^ \t\r\n]+)? rev-parse").is_match(&self.text)
    }

    fn edge(&self, last: bool) -> Option<String> {
        if !self.reads() || self.text.contains("$(") || self.text.contains('`') {
            return None;
        }
        let mut files = self
            .args
            .iter()
            .filter(|w| w.contains('/') && !w.starts_with('-') && !w.contains('>'));
        let path = if last {
            files.next_back()?
        } else {
            files.next()?
        };
        let mut only = None;
        let mut count = 0;
        let unknown = references(path, |name, skill| {
            if skill {
                only = Some(name);
                count += 1;
            }
        });
        only.filter(|_| path.ends_with("SKILL.md") && !unknown && count == 1)
    }
}

fn script_read(text: &str) -> bool {
    let any = |words: &[&str]| words.iter().any(|word| text.contains(word));
    any(&["open(", "read_text", "readFile"])
        && !any(&["write_text", "writeFile", "'w'", "\"w\"", "'w\"", "\"w'"])
}

fn verdict(stage: &Stage<'_>, rest: &[Stage<'_>], first: bool) -> Read {
    let context = std::iter::once(stage)
        .chain(rest)
        .any(|s| pattern!(r"[ \t\r\n]-[ABC][ \t\r\n]*([3-9]|[0-9][0-9])").is_match(&s.text));
    if stage.reads() {
        if rest.iter().all(Stage::passes) {
            if stage.kind == Kind::Part || rest.iter().any(|s| matches!(s.program, "tail" | "sed"))
            {
                return Read::Part;
            }
            return Read::Whole;
        }
        let filter = rest.iter().any(|s| {
            matches!(
                s.program,
                "grep" | "rg" | "egrep" | "wc" | "sort" | "uniq" | "shasum" | "md5" | "diff"
            ) || s.program == "sed" && s.kind == Kind::Search
        });
        if (context || !filter) && !rest.iter().any(|s| s.kind == Kind::Write) {
            return Read::Script;
        }
    } else if stage.kind == Kind::Script && script_read(&stage.text)
        || stage.kind == Kind::Search && (stage.program == "SKILL.md" || context)
        || stage.unknown() && first && stage.text.split_whitespace().count() < 7
    {
        return Read::Script;
    }
    Read::Mention
}

/// The longest value of a variable that is written into a path.
const MAX_VALUE: usize = 2048;

const MAX_VARS: usize = 1024;

/// Variables of a shell text, and of the text around it. A variable that is
/// not kept leaves a read without a name.
#[derive(Default)]
struct Scope<'a> {
    vars: BTreeMap<String, String>,
    outer: Option<&'a Scope<'a>>,
}

impl Scope<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        let outer = || self.outer?.get(name);
        self.vars.get(name).map(String::as_str).or_else(outer)
    }

    fn set(&mut self, name: String, value: &str) {
        let value = skill_folder(value);
        if (1..=MAX_VALUE).contains(&value.len())
            && (self.vars.len() < MAX_VARS || self.vars.contains_key(&name))
        {
            self.vars.insert(name, value.to_owned());
        }
    }
}

/// The definition of a scheduled task is a SKILL.md too, and no skill.
const TASKS: &str = "scheduled-tasks/";

/// The part of a folder that names the skill, or tells that it holds none.
fn skill_folder(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    let at = path.find(TASKS).or_else(|| path.rfind("skills/"));
    at.map_or(path, |at| &path[at..])
}

/// Bindings last only for this shell text. A variable holding file names is
/// a mention until a program actually prints those files.
fn classify(script: &str, reads: &mut Reads, dirs: &Scope<'_>, edges: bool, depth: usize) {
    let mut files = BTreeMap::<String, String>::new();
    let mut vars = Scope {
        outer: Some(dirs),
        ..Scope::default()
    };
    let mut folder = None::<String>;
    let mut printed = false;
    if script.contains("<<") {
        for (i, m) in
            pattern!(r#"(?m)^([^\n]*?)<<-?[ \t\r\n]*\\?['"]?([A-Za-z0-9_]+)['"]?[^\n]*\n"#)
                .captures_iter(script)
                .take(MAX_HEREDOCS + 1)
                .enumerate()
        {
            if i == MAX_HEREDOCS {
                reads.unnamed = Some(Read::Whole);
            }
            let rest = &script[m.get(0).unwrap().end()..];
            let body = rest
                .split_once(&format!("\n{}", &m[2]))
                .map_or(rest, |(b, _)| b);
            let read = pattern!(r"python|node|bash|sh(?-u:\b)|ruby|perl").is_match(&m[1])
                && (script_read(body) || pattern!(r"(?-u:\b)cat(?-u:\b)").is_match(body))
                && !body.contains("write_text")
                && !body.contains("writeFile");
            reads.paths(body, if read { Read::Script } else { Read::Mention });
        }
    }

    let expanded = pattern!(r#"\$\{[ \t\r\n]*load\([ \t\r\n]*["'`]([A-Za-z0-9_]+)["'`][ \t\r\n]*\)[ \t\r\n]*\}/SKILL\.md"#).replace_all(
        script,
        |m: &regex::Captures<'_>| {
            dirs.get(&format!("load:{}", &m[1]))
                .filter(|dir| reads.write(dir))
                .map_or_else(|| m[0].to_owned(), |d| format!("{d}/SKILL.md"))
        },
    );
    for mut pipeline in shell_pipelines(&expanded) {
        let nested = pipeline.iter().flatten().any(|word| {
            let program = word.rsplit('/').next().unwrap_or_default();
            matches!(program, "bash" | "sh" | "zsh" | "ssh")
        });
        for word in pipeline.iter_mut().flatten() {
            if let Some(dir) = &folder
                && matches!(word.as_str(), "SKILL.md" | "./SKILL.md")
                && reads.write(dir)
            {
                *word = format!("{dir}/SKILL.md");
            }
            if word.contains('$') {
                let named = pattern!(r"\$\{?([A-Za-z0-9_]+)\}?/SKILL\.md").replace_all(
                    word,
                    |m: &regex::Captures<'_>| {
                        vars.get(&m[1])
                            .filter(|dir| reads.write(dir))
                            .map_or_else(|| m[0].to_owned(), |d| format!("{d}/SKILL.md"))
                    },
                );
                *word = named.into_owned();
            }
            if !nested
                && word.ends_with("/SKILL.md")
                && let Some(start) = word.split(char::is_whitespace).next()
                && start.contains('/')
                && (start.len() < word.len() || word.contains(QUOTES))
            {
                *word = without_spaces(word);
            }
        }
        for word in &pipeline[0] {
            if let Some((var, value)) = word.split_once('=')
                && identifier(var)
            {
                if !value.contains(['(', '`']) {
                    vars.set(var.into(), value);
                }
            } else if !matches!(word.as_str(), "export" | "local") {
                break;
            }
        }
        let stages: Vec<_> = pipeline.iter().map(|w| Stage::new(w)).collect();
        let head = &stages[0];
        if edges && !head.quiet() {
            let passes = stages[1..].iter().all(Stage::passes);
            if !printed && passes {
                reads.first = head.edge(false);
            }
            printed = true;
            reads.last = if passes { head.edge(true) } else { None };
        }
        if head.program == "cd" {
            folder = head
                .args
                .last()
                .map(|dir| skill_folder(dir).to_owned())
                .filter(|dir| dir.contains("skills/"));
        }
        if head.program == "for"
            && let [name, keyword, words @ ..] = head.args
            && keyword == "in"
        {
            let list = words.join(" ");
            if list.contains("SKILL.md") {
                reads.paths(&list, Read::Mention);
                files.insert(name.clone(), list);
            } else if list.len() <= MAX_VALUE && pattern!(r"^[A-Za-z0-9_.: -]+$").is_match(&list) {
                let folders = if words.len() == 1 {
                    list
                } else {
                    format!("{{{}}}", words.join(","))
                };
                vars.set(name.clone(), &folders);
            }
            continue;
        }
        if let Some(word) = pipeline[0].last()
            && let Some((var, path)) = word.split_once('=')
            && path.contains("SKILL.md")
            && !path.starts_with("$(")
            && (head.program.is_empty() || matches!(head.program, "export" | "local"))
        {
            reads.paths(path, Read::Mention);
            files.insert(var.into(), path.into());
            continue;
        }
        for (i, stage) in stages.iter().enumerate() {
            let rest = &stages[i + 1..];
            for var in pattern!(r"\$\{?([A-Za-z0-9_]+)").captures_iter(&stage.text) {
                if let Some(paths) = files.get(&var[1])
                    && reads.write(paths)
                {
                    if stage.reads() && rest.iter().all(Stage::passes) {
                        reads.paths(paths, Read::Part);
                    } else if matches!(stage.kind, Kind::Shell | Kind::Script) || stage.unknown() {
                        reads.paths(paths, Read::Script);
                    }
                }
            }
            if !stage.text.contains("SKILL.md") {
                continue;
            }
            if stage.kind == Kind::Shell && depth < 3 {
                for arg in stage.args {
                    if arg.contains("SKILL.md") && arg.contains(' ') {
                        classify(arg, reads, &vars, false, depth + 1);
                    }
                }
                reads.paths(&stage.text, Read::Mention);
                break;
            }
            let mut read = verdict(stage, rest, i == 0);
            if matches!(
                stage.program,
                "find" | "ls" | "fd" | "rg" | "grep" | "printf" | "echo" | "git"
            ) && rest.iter().any(|s| s.program == "xargs" && s.reads())
            {
                read = Read::Whole;
            }
            reads.paths(&stage.text, read);
            break;
        }
    }
}
