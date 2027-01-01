//! Lexical shell-command parsing shared by the session-start facts and
//! composition kinds: file-like tokens, directory changes and path
//! normalization against the session folder. No `stat`, no IO.

use std::path::Path;

pub(crate) const MAX_SHELL_PATH_TOKENS: usize = 16;
const MAX_PATH_BYTES: usize = 512;

/// `ext` of a path's last segment: 1-8 ASCII alphanumerics after the last dot.
pub(crate) fn extension(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next()?;
    let (_, ext) = name.rsplit_once('.')?;
    ((1..=8).contains(&ext.len()) && ext.bytes().all(|byte| byte.is_ascii_alphanumeric()))
        .then_some(ext)
}

/// File-like tokens of a shell command, taken lexically (no `stat`): not a
/// flag, no URL or shell syntax, and either a path (`/`) or a file extension.
pub(crate) fn shell_path_tokens(command: &str) -> impl Iterator<Item = &str> {
    command
        .split(|ch: char| {
            ch.is_whitespace() || matches!(ch, ';' | '|' | '&' | '(' | ')' | '<' | '>' | '`')
        })
        .map(|token| token.trim_matches(|ch| matches!(ch, '"' | '\'' | ',')))
        .filter(|token| {
            !token.is_empty()
                && !token.starts_with('-')
                && !token.contains("://")
                && !token.contains(['*', '?', '$', '{', '}', '=', '[', ']'])
                && (token.contains('/') || extension(token).is_some())
        })
        .take(MAX_SHELL_PATH_TOKENS)
}

/// A shell's "run this script" flag: `-c` alone or combined (`-lc`, `-ec`).
pub(crate) fn is_script_flag(word: &str) -> bool {
    word.len() > 1
        && word.starts_with('-')
        && word[1..].chars().all(|ch| ch.is_ascii_alphabetic())
        && word.contains('c')
}

/// True when a shell command may change its working directory, so its
/// relative paths cannot be shown to be inside the session's checkout.
pub(crate) fn shell_changes_directory(command: &str) -> bool {
    // Quotes and braces split too, so `bash -lc 'cd x && ...'` is caught.
    command
        .split(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    ';' | '|' | '&' | '(' | ')' | '`' | '\'' | '"' | '{' | '}'
                )
        })
        .any(|word| {
            matches!(word, "cd" | "pushd" | "popd" | "chdir")
                // `-C dir` and attached `-Cdir` (git, make, tar, `env -C`).
                || word.starts_with("-C")
                || [
                    "--chdir",
                    "--directory",
                    "--git-dir",
                    "--work-tree",
                    "-chdir",
                    "--cwd",
                    "--prefix",
                ]
                .iter()
                .any(|flag| word.starts_with(flag))
        })
}

fn is_repo_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.starts_with('~')
        && !path.split('/').any(|segment| segment == "..")
}

/// Admission's forbidden fragments for any plain path (from the server's
/// footprint schema), matched case-insensitively. The two forward-slash home
/// roots are checked through `path_roots` (they are not stored as literals).
const PLAIN_PATH_FORBIDDEN_FRAGMENTS: [&str; 12] = [
    "\\users\\",
    "\\home\\",
    "file://",
    "transcript_path",
    "workspace_path",
    "full_transcript_path",
    "authorization:",
    "bearer ",
    "otdev_",
    "otsi_",
    "otsr_",
    "otrelay_",
];

/// True when admission takes `path` as a plain `repo_path` unchanged (its
/// `_safe_relative_path`): any other path travels hashed or is withheld, so
/// one unsafe path never clears the whole session-start block.
pub(crate) fn is_plain_path(path: &str) -> bool {
    let lowered = path.to_lowercase();
    is_repo_relative(path)
        && path.chars().count() <= MAX_PATH_BYTES
        // No backslash form (`\x`, `a\..\b`, `C:\x`) and no drive or URL form.
        && !path.contains('\\')
        && !path.contains(":/")
        // Admission collapses whitespace runs; only single inner spaces survive it.
        && !path.starts_with(' ')
        && !path.ends_with(' ')
        && !path.contains("  ")
        && !path
            .chars()
            .any(|ch| ch != ' ' && (ch.is_whitespace() || ch.is_control()))
        && !ottto_protocol::path_roots::contains_home_root(&lowered)
        && !PLAIN_PATH_FORBIDDEN_FRAGMENTS
            .iter()
            .any(|fragment| lowered.contains(fragment))
        && !crate::key_shapes::holds_ingest_key_start(&lowered)
}

/// `(key, plain path)`: the key is the repo-relative path when the file is
/// inside the session's working directory (a lexical prefix test), else the
/// path as written. The plain path is set only when admission accepts it and
/// its base is proven: an absolute path under `cwd`, or a relative one when
/// `trust_relative` and the session directory is known. Every other file can
/// only travel hashed.
pub(crate) fn normalize_path(
    raw: &str,
    cwd: Option<&Path>,
    trust_relative: bool,
) -> Option<(String, Option<String>)> {
    let raw = raw.trim();
    let raw = raw.strip_prefix("./").unwrap_or(raw);
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return None;
    }
    if raw.starts_with('/') {
        let inside = cwd
            .and_then(Path::to_str)
            .and_then(|cwd| raw.strip_prefix(cwd.trim_end_matches('/')))
            .and_then(|rest| rest.strip_prefix('/'))
            .filter(|rest| is_repo_relative(rest));
        return Some(match inside {
            Some(rest) => (
                rest.to_string(),
                is_plain_path(rest).then(|| rest.to_string()),
            ),
            None => (raw.to_string(), None),
        });
    }
    let plain = trust_relative && cwd.is_some() && is_plain_path(raw);
    Some((raw.to_string(), plain.then(|| raw.to_string())))
}

// -------------------------------------------------------------------------
// Command classification (kinds_version 2).
//
// A small lexical reading of a shell command: quotes, escapes, heredocs,
// redirections, pipelines and `&&`/`||`/`;` lists. It never runs anything and
// never touches the file system. Each pipeline whose standard output reaches
// the model is one output-producing segment; writes (a redirect to a file,
// `sed -i`, a heredoc fed to `cat > f`) produce none and are never reads.
// -------------------------------------------------------------------------

/// What an output-producing pipeline shows the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellClass {
    /// File contents (`cat`, `sed -n`, `nl`, `head`, `git show rev:path`, ...).
    Read,
    Git,
    /// Searches and listings (`rg`, `grep`, `find`, `ls`, `git grep`, ...).
    Search,
    TestsBuilds,
    Other,
}

/// One output-producing pipeline of a shell command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShellSegment {
    pub(crate) class: ShellClass,
    /// The files a read shows: joined to the folder the pipeline runs in when
    /// relative and that folder is known, else as written. A path git reads
    /// from the checkout root is the folder git runs in (nothing when it is
    /// not known), `FROM_ROOT` and the path. Empty when the read names no file
    /// the text can show (standard input, unknown variables, globs). Only
    /// reads carry paths.
    pub(crate) paths: Vec<String>,
    pub(crate) shown: Shown,
}

/// What a shell command prints, one segment for each pipeline that does.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ShellOutput {
    pub(crate) segments: Vec<ShellSegment>,
    /// A loop, a group or a `$( )` is in it: the line limits do not tell how
    /// much each segment printed.
    pub(crate) uneven: bool,
}

/// Stands between a folder and a path git reads from the root of the checkout
/// that holds the folder. No path on disk can hold it.
pub(crate) const FROM_ROOT: &str = "/\0/";

/// Most output-producing pipelines kept for one command.
const MAX_SEGMENTS: usize = 64;
/// Most tokens read from one command (heredoc bodies are skipped, not counted).
const MAX_TOKENS: usize = 8192;
/// Nesting of `bash -c '...'` scripts followed.
const MAX_NESTING: u8 = 3;
/// Most variables remembered from `NAME=value` within one command.
const MAX_VARS: usize = 32;

/// The output-producing pipelines of a shell command run in `cwd`, in order.
/// A `cd` changes the folder later relative paths join to.
pub(crate) fn shell_output(script: &str, cwd: Option<&Path>) -> ShellOutput {
    let mut state = EvalState::new(cwd);
    let mut segments = Vec::new();
    eval_script(script, &mut state, &mut segments, 0, None);
    ShellOutput {
        segments,
        uneven: state.naming.uneven,
    }
}

/// How the programs of a script are named and limited.
#[derive(Default, Clone)]
struct Naming {
    /// What this stage of a pipe shows, below its wrappers.
    stage: Shown,
    /// `xargs` runs it, possibly many times.
    xargs: bool,
    /// Loops open here: a limit inside one holds for one round of many.
    loops: usize,
    uneven: bool,
}

/// The program that decides what a pipeline shows and the most lines it
/// shows: one for a one-line program, else where the line sets a limit.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shown {
    /// On the closed list. None for text the line itself types.
    pub(super) name: Option<&'static str>,
    pub(super) lines: Option<u64>,
}

impl Naming {
    /// The program of this stage. Behind `xargs` or in a loop it may run many
    /// times, so no limit holds.
    fn runs(&mut self, name: Option<&'static str>, lines: Option<u64>) {
        let lines = lines.filter(|_| !self.xargs && self.loops == 0);
        self.stage = Shown { name, lines };
    }
}

/// Programs that pass on or cut what a pipe brings them.
const TRIMS: [&str; 20] = [
    "head", "tail", "sed", "sort", "uniq", "cut", "tr", "nl", "cat", "tac", "column", "fold",
    "rev", "paste", "comm", "wc", "less", "more", "bat", "tee",
];
/// Programs that choose what they pass on.
const SELECTS: [&str; 7] = ["grep", "rg", "ag", "ack", "awk", "jq", "yq"];
/// Searches: a second one only trims what the first one found.
const FINDS: [&str; 5] = ["grep", "rg", "ag", "ack", "git grep"];

impl Shown {
    /// A later stage of the pipe. The program that decides what comes out
    /// names it; an unknown one never takes the place of a known one. The
    /// program behind `xargs` prints in place of what fed it.
    fn then(&mut self, next: Shown, xargs: bool) {
        let Some(name) = next.name else {
            return;
        };
        let Some(first) = self.name else {
            *self = next;
            return;
        };
        let least = |a: Option<u64>, b: Option<u64>| a.into_iter().chain(b).min();
        let trims = TRIMS.contains(&name) || FINDS.contains(&first) && FINDS.contains(&name);
        if trims && !xargs {
            self.lines = least(self.lines, next.lines);
        } else if SELECTS.contains(&name) && !xargs {
            *self = Shown {
                name: Some(name),
                lines: least(self.lines, next.lines),
            };
        } else {
            *self = Shown {
                name: Some(if name == "other" { first } else { name }),
                lines: next.lines,
            };
        }
    }
}

/// The one line of a count or a checksum, else the limit the arguments set.
fn own_lines(name: &str, program: &str, args: &[Word], piped: bool) -> Option<u64> {
    if super::names::ONE_LINE.contains(&name) {
        return Some(1);
    }
    let flag = |short: &[char], long: &str| {
        args.iter().any(|word| {
            word.text == long
                || word.text.starts_with('-')
                    && !word.text.starts_with("--")
                    && word.text.contains(short)
        })
    };
    let operands = args.iter().filter(|word| !word.text.starts_with('-'));
    let files = operands.clone().count();
    let one = match name {
        "grep" => flag(&['c'], "--count") && files < 3 && !flag(&['r', 'R'], "--recursive"),
        "rg" | "ag" | "ack" => flag(&['c'], "--count") && files < 2 && piped,
        "shasum" | "sha256sum" | "md5" | "md5sum" => files < 2,
        _ => return line_limit(program, args),
    };
    (one && !operands.clone().any(|word| word.glob)).then_some(1)
}

/// The most lines `head`, `tail` or `sed -n 'a,bp'` shows, with its limit
/// as the first argument.
fn line_limit(program: &str, args: &[Word]) -> Option<u64> {
    // `+30` is a first line and no limit.
    let number = |text: &str| text.parse::<u64>().ok().filter(|_| !text.starts_with('+'));
    let (lines, files) = match (program, args) {
        ("sed", [flag, script, ..]) if flag.text == "-n" => {
            let range = script.text.strip_suffix('p')?;
            let (first, last) = range.split_once(',').unwrap_or((range, range));
            return number(last)?.checked_add(1)?.checked_sub(number(first)?);
        }
        ("head" | "tail", [flag, n, files @ ..]) if flag.text == "-n" => (number(&n.text), files),
        ("head" | "tail", [flag, files @ ..]) if flag.text.starts_with('-') => {
            let forms = ["--lines=", "-n", "-"];
            let n = forms.iter().find_map(|form| flag.text.strip_prefix(form))?;
            (number(n), files)
        }
        ("head" | "tail", files) => (Some(10), files),
        _ => return None,
    };
    lines.filter(|_| files.len() < 2 && files.iter().all(|file| !file.glob))
}

#[derive(Clone)]
struct EvalState {
    naming: Naming,
    /// The folder relative paths join to; `None` when unknown.
    base: Option<String>,
    /// The folder git runs in, also below `~`; `None` when unknown or left
    /// open, by a `cd` in a branch or loop or in brackets that ended.
    git_dir: Option<String>,
    /// The folder below `~` the script starts in (`leading_home`), until the
    /// next change of folder. `base` is `None` then, and relative paths a
    /// command reads are below this folder.
    home: Option<String>,
    /// Branches and loops not closed yet.
    blocks: usize,
    vars: Vec<(String, String)>,
}

impl EvalState {
    fn new(cwd: Option<&Path>) -> Self {
        let base = cwd.map(|cwd| normalize_lexically(&cwd.to_string_lossy()));
        Self {
            naming: Naming::default(),
            git_dir: base.clone(),
            base,
            home: None,
            blocks: 0,
            vars: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Word {
    text: String,
    /// Holds an expansion (`$x`, `$(..)`, backticks) the lexer did not resolve.
    dynamic: bool,
    /// Holds an unquoted glob character.
    glob: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Redir {
    /// `>`, `>>`, `>|` on standard output (fd 1 or none) or `&>`.
    StdoutToFile,
    /// Any redirect of another descriptor, or `>&N` duplication.
    Other,
    /// `< file`.
    Input,
    /// `<<WORD` (body skipped) or `<<< word`.
    HereDoc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(Word),
    /// Redirect plus its target word, when it takes one.
    Redirect(Redir, Option<Word>),
    Pipe,
    /// `&&`, `;`, newline.
    Separator,
    /// `&`.
    Background,
    /// `||`.
    Or,
    /// `(`.
    Open,
    /// `)`.
    Close,
}

struct Lexer<'a> {
    src: &'a str,
    pos: usize,
    pending_heredocs: Vec<(String, bool)>,
}

impl<'a> Lexer<'a> {
    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.src[self.pos..].chars().nth(offset)
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn starts_with(&self, text: &str) -> bool {
        self.src[self.pos..].starts_with(text)
    }

    /// Skip heredoc bodies that start after the newline just read.
    fn skip_heredoc_bodies(&mut self) {
        for (delimiter, strip_tabs) in std::mem::take(&mut self.pending_heredocs) {
            loop {
                if self.pos >= self.src.len() {
                    return;
                }
                let rest = &self.src[self.pos..];
                let end = rest.find('\n').map_or(rest.len(), |index| index + 1);
                let line = rest[..end].trim_end_matches(['\n', '\r']);
                self.pos += end;
                let line = if strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                if line.trim_end() == delimiter {
                    break;
                }
            }
        }
    }

    /// One word starting at the current position (quotes and expansions
    /// joined). Returns `None` at an operator or the end.
    fn word(&mut self) -> Option<Word> {
        let mut word = Word {
            text: String::new(),
            dynamic: false,
            glob: false,
        };
        let mut any = false;
        while let Some(ch) = self.peek() {
            match ch {
                ' ' | '\t' | '\n' | '\r' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => break,
                '\'' => {
                    self.bump();
                    while let Some(ch) = self.bump() {
                        if ch == '\'' {
                            break;
                        }
                        word.text.push(ch);
                    }
                }
                '"' => {
                    self.bump();
                    while let Some(ch) = self.bump() {
                        match ch {
                            '"' => break,
                            '\\' => {
                                if let Some(next) = self.bump() {
                                    if !matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                                        word.text.push('\\');
                                    }
                                    if next != '\n' {
                                        word.text.push(next);
                                    }
                                }
                            }
                            '$' | '`' => {
                                self.pos -= 1;
                                self.expansion(&mut word);
                            }
                            _ => word.text.push(ch),
                        }
                    }
                }
                '\\' => {
                    self.bump();
                    match self.bump() {
                        Some('\n') | None => {}
                        Some(next) => word.text.push(next),
                    }
                }
                '$' | '`' => self.expansion(&mut word),
                '*' | '?' | '[' => {
                    self.bump();
                    word.glob = true;
                    word.text.push(ch);
                }
                _ => {
                    self.bump();
                    word.text.push(ch);
                }
            }
            any = true;
        }
        any.then_some(word)
    }

    /// `$name`, `${..}`, `$(..)`, `$'..'`, or a backtick span, kept as text.
    fn expansion(&mut self, word: &mut Word) {
        let start = self.pos;
        let first = self.bump();
        if first == Some('`') {
            while let Some(ch) = self.bump() {
                if ch == '`' {
                    break;
                }
            }
            word.dynamic = true;
            word.text.push_str(&self.src[start..self.pos]);
            return;
        }
        match self.peek() {
            Some('\'') => {
                // ANSI-C quoting: literal text with escapes.
                self.bump();
                while let Some(ch) = self.bump() {
                    match ch {
                        '\'' => break,
                        '\\' => {
                            self.bump();
                        }
                        _ => word.text.push(ch),
                    }
                }
                return;
            }
            Some('(') | Some('{') => {
                let (open, close) = if self.peek() == Some('(') {
                    ('(', ')')
                } else {
                    ('{', '}')
                };
                let mut depth = 0usize;
                while let Some(ch) = self.bump() {
                    if ch == open {
                        depth += 1;
                    } else if ch == close {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
            }
            Some(ch) if ch.is_ascii_alphanumeric() || ch == '_' => {
                while self
                    .peek()
                    .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                {
                    self.bump();
                }
            }
            Some(ch) if "@*#?$!-".contains(ch) => {
                self.bump();
            }
            _ => {
                // A lone `$` is literal.
                word.text.push('$');
                return;
            }
        }
        word.dynamic = true;
        word.text.push_str(&self.src[start..self.pos]);
    }

    fn redirect_target(&mut self) -> Option<Word> {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
        self.word()
    }

    fn tokens(mut self) -> Vec<Tok> {
        let mut tokens = Vec::new();
        while tokens.len() < MAX_TOKENS {
            let Some(ch) = self.peek() else { break };
            match ch {
                ' ' | '\t' | '\r' => {
                    self.bump();
                }
                // The line goes on: no word, and no end of one.
                '\\' if self.starts_with("\\\n") => self.pos += 2,
                '\n' => {
                    self.bump();
                    self.skip_heredoc_bodies();
                    tokens.push(Tok::Separator);
                }
                '#' => {
                    while self.peek().is_some_and(|ch| ch != '\n') {
                        self.bump();
                    }
                }
                ';' | '(' | ')' => {
                    self.bump();
                    tokens.push(match ch {
                        '(' => Tok::Open,
                        ')' => Tok::Close,
                        _ => Tok::Separator,
                    });
                }
                '&' => {
                    if self.starts_with("&>") {
                        self.pos += 2;
                        if self.peek() == Some('>') {
                            self.bump();
                        }
                        let target = self.redirect_target();
                        tokens.push(Tok::Redirect(Redir::StdoutToFile, target));
                    } else {
                        self.bump();
                        if self.peek() == Some('&') {
                            self.bump();
                            tokens.push(Tok::Separator);
                        } else {
                            tokens.push(Tok::Background);
                        }
                    }
                }
                '|' => {
                    self.bump();
                    match self.peek() {
                        Some('|') => {
                            self.bump();
                            tokens.push(Tok::Or);
                        }
                        Some('&') => {
                            self.bump();
                            tokens.push(Tok::Pipe);
                        }
                        _ => tokens.push(Tok::Pipe),
                    }
                }
                '<' | '>' => tokens.push(self.redirect(None)),
                '0'..='9' if self.fd_redirect_ahead() => {
                    let fd = self.bump().and_then(|ch| ch.to_digit(10));
                    tokens.push(self.redirect(fd));
                }
                _ => match self.word() {
                    Some(word) => tokens.push(Tok::Word(word)),
                    None => {
                        self.bump();
                    }
                },
            }
        }
        tokens
    }

    /// A single digit followed by `<` or `>` (`2>`, `1>>`, `0<`).
    fn fd_redirect_ahead(&self) -> bool {
        matches!(self.peek_at(1), Some('<' | '>'))
    }

    fn redirect(&mut self, fd: Option<u32>) -> Tok {
        if self.starts_with("<<<") {
            self.pos += 3;
            let _ = self.redirect_target();
            return Tok::Redirect(Redir::HereDoc, None);
        }
        if self.starts_with("<<") {
            self.pos += 2;
            let strip_tabs = self.peek() == Some('-');
            if strip_tabs {
                self.bump();
            }
            if let Some(delimiter) = self.redirect_target() {
                self.pending_heredocs.push((delimiter.text, strip_tabs));
            }
            return Tok::Redirect(Redir::HereDoc, None);
        }
        if self.starts_with("<>") || self.starts_with("<&") || self.starts_with(">&") {
            let input = self.starts_with("<");
            self.pos += 2;
            let target = self.redirect_target();
            // `>&2`, `2>&1`, `<&0`: duplication; `>&file` is a file redirect.
            let duplicate = target
                .as_ref()
                .is_some_and(|word| word.text == "-" || word.text.parse::<u32>().is_ok());
            let kind = if input || duplicate || fd.is_some_and(|fd| fd != 1) {
                Redir::Other
            } else {
                Redir::StdoutToFile
            };
            return Tok::Redirect(kind, target);
        }
        if self.starts_with("<") {
            self.bump();
            let target = self.redirect_target();
            return Tok::Redirect(
                if fd.map_or(true, |fd| fd == 0) {
                    Redir::Input
                } else {
                    Redir::Other
                },
                target,
            );
        }
        // `>`, `>>`, `>|`.
        self.bump();
        if matches!(self.peek(), Some('>' | '|')) {
            self.bump();
        }
        let target = self.redirect_target();
        let kind = if fd.map_or(true, |fd| fd == 1) {
            Redir::StdoutToFile
        } else {
            Redir::Other
        };
        Tok::Redirect(kind, target)
    }
}

/// The stages before a pipeline is folded, and the paths that pipeline
/// showed. Callers can distinguish a range from a search or count.
pub(crate) struct ShellPipeline {
    pub(crate) stages: Vec<Vec<String>>,
    pub(crate) paths: Vec<String>,
}

pub(crate) fn shell_pipelines(script: &str) -> Vec<ShellPipeline> {
    let mut pipelines = Vec::new();
    eval_script(
        script,
        &mut EvalState::new(None),
        &mut Vec::new(),
        0,
        Some(&mut pipelines),
    );
    pipelines
}

/// One simple command: its words and redirects.
#[derive(Debug, Default)]
struct SimpleCommand {
    words: Vec<Word>,
    stdout_to_file: bool,
    heredoc: bool,
    inputs: Vec<Word>,
}

impl SimpleCommand {
    fn empty(&self) -> bool {
        self.words.is_empty() && !self.heredoc && self.inputs.is_empty()
    }
}

fn eval_script(
    script: &str,
    state: &mut EvalState,
    out: &mut Vec<ShellSegment>,
    depth: u8,
    mut details: Option<&mut Vec<ShellPipeline>>,
) {
    let tokens = Lexer {
        src: script,
        pos: 0,
        pending_heredocs: Vec::new(),
    }
    .tokens();
    let mut pipeline: Vec<SimpleCommand> = vec![SimpleCommand::default()];
    let mut after_or = false;
    let mut groups = Vec::new();
    let mut home = leading_home(script);
    let end = tokens.len();
    for (at, token) in tokens.into_iter().chain([Tok::Separator]).enumerate() {
        match token {
            // A line that ends in a pipe goes on in the next one.
            Tok::Separator
                if at < end && pipeline.len() > 1 && pipeline.last().is_some_and(|c| c.empty()) => {
            }
            Tok::Word(word) => pipeline.last_mut().expect("never empty").words.push(word),
            Tok::Redirect(kind, target) => {
                let command = pipeline.last_mut().expect("never empty");
                match kind {
                    Redir::StdoutToFile => command.stdout_to_file = true,
                    Redir::HereDoc => command.heredoc = true,
                    Redir::Input => command.inputs.extend(target),
                    Redir::Other => {}
                }
            }
            Tok::Pipe => pipeline.push(SimpleCommand::default()),
            Tok::Separator | Tok::Background | Tok::Or | Tok::Open | Tok::Close => {
                let stages = std::mem::replace(&mut pipeline, vec![SimpleCommand::default()]);
                let branch = after_or;
                after_or = token == Tok::Or || after_or && stages[0].words.is_empty();
                let before = state.git_dir.clone();
                let at = out.len();
                let words = details.as_ref().map(|_| {
                    stages
                        .iter()
                        .filter(|s| !s.empty())
                        .map(|stage| {
                            let mut words: Vec<_> = stage
                                .words
                                .iter()
                                .chain(&stage.inputs)
                                .map(|w| w.text.clone())
                                .collect();
                            if stage.stdout_to_file {
                                words.push(">".into());
                            }
                            words
                        })
                        .collect::<Vec<_>>()
                });
                eval_pipeline(stages, state, out, depth);
                if let (Some(pipelines), Some(stages)) = (&mut details, words)
                    && !stages.is_empty()
                {
                    let paths = out[at..]
                        .iter()
                        .flat_map(|s| s.paths.iter().cloned())
                        .collect();
                    pipelines.push(ShellPipeline { stages, paths });
                }
                let mut open = (branch || state.blocks > 0) && state.git_dir != before;
                match token {
                    Tok::Open => {
                        state.naming.uneven = true;
                        groups.push(state.git_dir.clone());
                    }
                    Tok::Close => open |= groups.pop().is_some_and(|dir| dir != state.git_dir),
                    _ => {}
                }
                if open {
                    state.git_dir = None;
                }
                if home.is_some() {
                    state.home = home.take();
                }
                // `cd ~/x && a &` leaves the folder with the job it starts.
                if token == Tok::Background {
                    state.home = None;
                }
            }
        }
        if out.len() >= MAX_SEGMENTS {
            return;
        }
    }
}

/// How one stage of a pipeline counts.
enum Stage {
    /// Produces nothing the model reads (`cd`, assignments, `mkdir`, writes).
    Silent,
    /// Reshapes its input (`head`, `grep x`, `sort` with no file).
    Filter,
    Class(ShellClass, Vec<String>),
    /// A nested `sh -c` script's own segments.
    Nested(Vec<ShellSegment>),
}

fn first_shown(segments: &[ShellSegment]) -> Shown {
    segments
        .first()
        .map_or_else(Shown::default, |segment| segment.shown)
}

fn eval_pipeline(
    stages: Vec<SimpleCommand>,
    state: &mut EvalState,
    out: &mut Vec<ShellSegment>,
    depth: u8,
) {
    // `(a; b) | tail`, `done | tail`: the group before the pipe prints, and
    // what follows only filters.
    let closes = |word: &Word| matches!(word.text.as_str(), "}" | "done" | "fi" | "esac");
    let filters = stages.len() > 1 && stages[0].words.first().is_none_or(closes);
    let stages: Vec<SimpleCommand> = stages.into_iter().filter(|stage| !stage.empty()).collect();
    let Some(last) = stages.last() else {
        return;
    };
    let reaches_model = !last.stdout_to_file;
    let single = stages.len() == 1;
    let mut result: Option<(ShellClass, Vec<String>)> = None;
    let mut extra_reads: Vec<String> = Vec::new();
    let mut prints = false;
    let mut shown = Shown::default();
    for (index, stage) in stages.into_iter().enumerate() {
        state.naming.stage = Shown::default();
        state.naming.xargs = false;
        let stage = eval_command(stage, index, state, depth);
        let printed = !matches!(stage, Stage::Silent);
        if let Stage::Nested(segments) = &stage {
            state.naming.uneven |= !single && segments.len() > 1;
            state.naming.stage = first_shown(segments);
        }
        if printed && prints {
            shown.then(state.naming.stage, state.naming.xargs);
        } else if printed {
            shown = state.naming.stage;
        }
        prints |= printed;
        match stage {
            Stage::Silent | Stage::Filter => {}
            Stage::Nested(segments) => {
                if single {
                    if reaches_model && !filters {
                        out.extend(segments);
                    }
                    return;
                }
                if result.is_none() {
                    result = segments
                        .into_iter()
                        .next()
                        .map(|segment| (segment.class, segment.paths));
                }
            }
            Stage::Class(class, paths) => match &mut result {
                None => result = Some((class, paths)),
                Some((ShellClass::Read, _)) if class == ShellClass::Read => {
                    extra_reads.extend(paths)
                }
                Some(_) => {}
            },
        }
    }
    if !reaches_model || !prints || filters {
        return;
    }
    let (class, mut paths) = result.unwrap_or((ShellClass::Other, Vec::new()));
    if class == ShellClass::Read {
        paths.extend(extra_reads);
        let mut seen = std::collections::BTreeSet::new();
        paths.retain(|path| seen.insert(path.clone()));
        paths.truncate(MAX_SHELL_PATH_TOKENS);
    } else {
        paths.clear();
    }
    out.push(ShellSegment {
        class,
        paths,
        shown,
    });
}

/// Replace `$NAME` and `${NAME}` from the command's own assignments; `None`
/// when any other expansion is left.
fn resolve(word: &Word, state: &EvalState) -> Option<String> {
    if !word.dynamic {
        return Some(word.text.clone());
    }
    let text = word.text.as_str();
    let mut resolved = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        resolved.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let (name, used) = match after.strip_prefix('{') {
            Some(inner) => {
                let end = inner.find('}')?;
                (&inner[..end], end + 2)
            }
            None => {
                let end = after
                    .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    .unwrap_or(after.len());
                (&after[..end], end)
            }
        };
        let (_, value) = state.vars.iter().rev().find(|(known, _)| known == name)?;
        resolved.push_str(value);
        rest = &after[used..];
    }
    resolved.push_str(rest);
    (!resolved.contains('`')).then_some(resolved)
}

fn is_assignment(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once('=')?;
    (!name.is_empty()
        && !name.starts_with(|ch: char| ch.is_ascii_digit())
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_'))
    .then_some((name, value))
}

fn set_var(state: &mut EvalState, name: &str, value: Option<String>) {
    state.vars.retain(|(known, _)| known != name);
    if let Some(value) = value {
        if state.vars.len() < MAX_VARS {
            state.vars.push((name.to_string(), value));
        }
    }
}

/// The basename of a program word (`/usr/bin/git` -> `git`).
fn program_name(text: &str) -> &str {
    text.rsplit('/').next().unwrap_or(text)
}

pub(crate) const SHELLS: [&str; 6] = ["sh", "bash", "zsh", "dash", "ksh", "fish"];
/// Commands that print nothing (tests and `read` only set a status or a
/// variable).
const SILENT: [&str; 35] = [
    "cd", "pushd", "popd", "export", "set", "unset", "source", ".", "alias", "unalias", "true",
    "false", ":", "shopt", "trap", "wait", "sleep", "exit", "return", "umask", "ulimit", "mkdir",
    "touch", "rm", "rmdir", "mv", "cp", "ln", "chmod", "chown", "kill", "test", "[", "[[", "read",
];
const SEARCH: [&str; 16] = [
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "find", "fd", "fdfind", "locate", "mdfind", "ls",
    "tree", "exa", "eza", "lsd",
];
const READERS: [&str; 22] = [
    "cat", "head", "tail", "nl", "bat", "batcat", "less", "more", "tac", "sed", "awk", "gawk",
    "jq", "yq", "cut", "sort", "uniq", "column", "xxd", "od", "hexdump", "strings",
];
/// Programs that only reshape standard input when given no file.
const FILTERS: [&str; 6] = ["wc", "tr", "fold", "fmt", "rev", "paste"];
const BUILD_TOOLS: [&str; 44] = [
    "cargo",
    "rustc",
    "make",
    "gmake",
    "cmake",
    "ctest",
    "ninja",
    "meson",
    "bazel",
    "bazelisk",
    "buck",
    "buck2",
    "gradle",
    "gradlew",
    "mvn",
    "mvnw",
    "ant",
    "sbt",
    "xcodebuild",
    "pytest",
    "py.test",
    "tox",
    "nox",
    "jest",
    "vitest",
    "mocha",
    "ava",
    "tsc",
    "eslint",
    "prettier",
    "ruff",
    "mypy",
    "pyright",
    "black",
    "flake8",
    "pylint",
    "isort",
    "swiftlint",
    "swiftformat",
    "ktlint",
    "rubocop",
    "rspec",
    "phpunit",
    "clippy-driver",
];
/// Package runners whose subcommands build, test or install.
const PACKAGE_RUNNERS: [&str; 5] = ["npm", "pnpm", "yarn", "bun", "deno"];
const PACKAGE_BUILD_SUBCOMMANDS: [&str; 15] = [
    "test",
    "t",
    "run",
    "run-script",
    "build",
    "lint",
    "typecheck",
    "check",
    "ci",
    "install",
    "i",
    "add",
    "compile",
    "fmt",
    "format",
];
const PYTHON_BUILD_MODULES: [&str; 12] = [
    "pytest",
    "unittest",
    "mypy",
    "ruff",
    "black",
    "build",
    "pip",
    "tox",
    "nox",
    "compileall",
    "pyright",
    "flake8",
];

fn eval_command(command: SimpleCommand, index: usize, state: &mut EvalState, depth: u8) -> Stage {
    let SimpleCommand {
        words,
        stdout_to_file: _,
        heredoc,
        inputs,
    } = command;
    // Leading assignments, keywords and grouping words.
    let mut start = 0;
    let mut assignments = Vec::new();
    while let Some(word) = words.get(start) {
        if let Some((name, value)) = is_assignment(&word.text) {
            let value = resolve(
                &Word {
                    text: value.to_string(),
                    ..word.clone()
                },
                state,
            );
            assignments.push((name.to_string(), value));
            start += 1;
        } else if matches!(
            word.text.as_str(),
            "{" | "}" | "!" | "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "time"
        ) && !word.dynamic
        {
            start += 1;
        } else {
            break;
        }
    }
    for word in words.iter().take(start + 1) {
        let naming = &mut state.naming;
        match word.text.as_str() {
            "if" | "for" | "while" | "until" | "case" => {
                state.blocks += 1;
                naming.uneven = true;
            }
            "fi" | "done" | "esac" => state.blocks = state.blocks.saturating_sub(1),
            "{" => naming.uneven = true,
            _ => {}
        }
        match word.text.as_str() {
            "for" | "while" | "until" => naming.loops += 1,
            "done" => naming.loops = naming.loops.saturating_sub(1),
            _ => {}
        }
    }
    let runs = |word: &Word| {
        // `$((1 + 2))` runs nothing.
        word.dynamic && (word.text.replace("$((", "").contains("$(") || word.text.contains('`'))
    };
    state.naming.uneven |= words.iter().chain(&inputs).any(runs);
    let words = &words[start..];
    let Some(first) = words.first() else {
        // An assignment-only command sets shell variables.
        for (name, value) in assignments {
            set_var(state, &name, value);
        }
        return if heredoc {
            Stage::Class(ShellClass::Other, Vec::new())
        } else {
            Stage::Silent
        };
    };
    if matches!(
        first.text.as_str(),
        "fi" | "done" | "esac" | "for" | "case" | "in"
    ) {
        return Stage::Silent;
    }
    eval_words(words, heredoc, &inputs, index, state, depth)
}

/// The folder `env -C dir` or `sudo -D dir` runs its command in, and how many
/// words the flag takes. `words` begins at the flag.
fn folder_flag(program: &str, words: &[Word]) -> Option<(Word, usize)> {
    let short = match program {
        "env" => "-C",
        "sudo" => "-D",
        _ => return None,
    };
    let word = &words[0];
    if word.text == short || word.text == "--chdir" {
        return Some((words.get(1)?.clone(), 2));
    }
    let text = word.text.strip_prefix("--chdir=");
    let text = text.or_else(|| word.text.strip_prefix(short))?.to_string();
    let word = Word {
        text,
        ..word.clone()
    };
    Some((word, 1))
}

fn eval_words(
    words: &[Word],
    heredoc: bool,
    inputs: &[Word],
    index: usize,
    state: &mut EvalState,
    depth: u8,
) -> Stage {
    let Some(first) = words.first() else {
        return Stage::Silent;
    };
    let program = program_name(&first.text);
    let args = &words[1..];
    if program == "rtk" && !args.is_empty() {
        // Classified by its own name, and named by the program it runs.
        let mut inner = state.clone();
        match eval_words(args, heredoc, inputs, index, &mut inner, depth) {
            Stage::Nested(segments) => inner.naming.stage = first_shown(&segments),
            Stage::Silent => inner.naming.stage = Shown::default(),
            _ => {}
        }
        state.naming = inner.naming;
        return Stage::Class(class_by_name(program), Vec::new());
    }
    {
        let name = match args {
            // `python -m X` is `X` when the closed list has it.
            [flag, module, ..] if program.starts_with("python") && flag.text == "-m" => {
                match super::names::fixed_command(&module.text, None) {
                    "other" => "python3",
                    module => module,
                }
            }
            _ => super::names::fixed_command(program, None),
        };
        // What the line itself types is not a program's output.
        let here = heredoc && program == "cat" && !state.naming.xargs;
        let lines = if matches!(program, "echo" | "printf") {
            let breaks = args.iter().map(|word| word.text.matches('\n').count());
            Some(1 + breaks.sum::<usize>() as u64)
        } else {
            own_lines(name, program, args, index > 0)
        };
        let typed = here || matches!(program, "echo" | "printf");
        state.naming.runs((!typed).then_some(name), lines);
        state.naming.xargs |= program == "xargs";
    }
    let rest_after = |skip: usize| &words[skip.min(words.len())..];
    match program {
        "cd" | "pushd" => {
            let target = args
                .iter()
                .find(|word| !word.text.starts_with('-') || word.text == "-");
            let target = target.and_then(|word| resolve(word, state));
            state.git_dir = target
                .as_deref()
                .filter(|dir| *dir != "-")
                .and_then(|dir| join(state.git_dir.as_deref(), dir));
            state.base = match target {
                Some(dir) if dir != "-" && !dir.starts_with('~') => {
                    join(state.base.as_deref(), &dir)
                }
                _ => None,
            };
            state.home = None;
            return Stage::Silent;
        }
        "popd" => {
            state.home = None;
            state.base = None;
            state.git_dir = None;
            return Stage::Silent;
        }
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            for word in args {
                if let Some((name, value)) = is_assignment(&word.text) {
                    let value = resolve(
                        &Word {
                            text: value.to_string(),
                            ..word.clone()
                        },
                        state,
                    );
                    set_var(state, name, value);
                }
            }
            return Stage::Silent;
        }
        // Wrappers: classify the command they run.
        "sudo" | "doas" | "nohup" | "command" | "builtin" | "exec" | "unbuffer" | "caffeinate"
        | "stdbuf" | "nice" | "ionice" | "timeout" | "gtimeout" | "xargs" | "env" | "time" => {
            let mut skip = 1;
            let mut folder = None;
            while let Some(word) = words.get(skip) {
                let text = word.text.as_str();
                if program == "env" && is_assignment(text).is_some() {
                    skip += 1;
                } else if let Some((dir, taken)) = folder_flag(program, &words[skip..]) {
                    folder.get_or_insert_with(|| state.clone());
                    let dir = resolve(&dir, state);
                    state.home = None;
                    state.git_dir = None;
                    state.base = dir.and_then(|dir| join(state.base.as_deref(), &dir));
                    skip += taken;
                } else if text.starts_with('-') {
                    let takes_value = matches!(
                        (program, text),
                        ("sudo", "-u" | "-g" | "-C" | "-h" | "-p")
                            | ("nice", "-n")
                            | ("ionice", "-c" | "-n")
                            | (
                                "timeout" | "gtimeout",
                                "-s" | "-k" | "--signal" | "--kill-after"
                            )
                            | (
                                "xargs",
                                "-n" | "-I" | "-P" | "-L" | "-d" | "-s" | "-E" | "-a"
                            )
                            | ("stdbuf", "-i" | "-o" | "-e")
                            | ("env", "-u" | "-S")
                            | ("caffeinate", "-t" | "-w")
                    );
                    skip += if takes_value { 2 } else { 1 };
                } else if matches!(program, "timeout" | "gtimeout")
                    && text.starts_with(|ch: char| ch.is_ascii_digit())
                {
                    skip += 1;
                    break;
                } else {
                    break;
                }
            }
            let stage = eval_words(rest_after(skip), heredoc, inputs, index, state, depth);
            // Only the command it runs starts there.
            if let Some(EvalState {
                base,
                git_dir,
                home,
                ..
            }) = folder
            {
                (state.base, state.git_dir, state.home) = (base, git_dir, home);
            }
            return stage;
        }
        "uv" | "poetry" | "pipenv" | "pdm" | "rye" | "hatch" | "bundle" | "pixi"
            if args
                .first()
                .is_some_and(|word| matches!(word.text.as_str(), "run" | "exec")) =>
        {
            let mut skip = 2;
            while let Some(word) = words.get(skip) {
                let text = word.text.as_str();
                if !text.starts_with('-') {
                    break;
                }
                let takes_value = matches!(
                    text,
                    "--with"
                        | "--project"
                        | "--directory"
                        | "--python"
                        | "-p"
                        | "--package"
                        | "--group"
                        | "--extra"
                        | "--env-file"
                        | "-e"
                        | "--index"
                        | "--from"
                );
                skip += if takes_value { 2 } else { 1 };
            }
            if words.get(skip).is_none() {
                return Stage::Class(ShellClass::TestsBuilds, Vec::new());
            }
            return eval_words(rest_after(skip), heredoc, inputs, index, state, depth);
        }
        "npx" | "bunx" | "pnpx" => {
            let skip = 1 + args
                .iter()
                .take_while(|word| word.text.starts_with('-'))
                .count();
            return eval_words(rest_after(skip), heredoc, inputs, index, state, depth);
        }
        "pnpm" | "yarn"
            if args
                .first()
                .is_some_and(|word| matches!(word.text.as_str(), "exec" | "dlx")) =>
        {
            return eval_words(rest_after(2), heredoc, inputs, index, state, depth);
        }
        _ => {}
    }
    if SHELLS.contains(&program) {
        // `bash -lc 'script'`: classify the script itself.
        let flag = args.iter().position(|word| is_script_flag(&word.text));
        if let Some(flag) = flag {
            if depth >= MAX_NESTING {
                return Stage::Class(ShellClass::Other, Vec::new());
            }
            // A quoted script is one word; a command array joined by spaces
            // (`zsh -lc cat a.md`) leaves the script as the remaining words.
            let script = match &args[flag + 1..] {
                [] => return Stage::Class(ShellClass::Other, Vec::new()),
                [script] => script.text.clone(),
                [script, ..] if script.text.contains(' ') => script.text.clone(),
                words => words
                    .iter()
                    .map(|word| word.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            };
            let mut nested = state.clone();
            nested.naming = Naming {
                loops: state.naming.loops + usize::from(state.naming.xargs),
                ..Naming::default()
            };
            let mut segments = Vec::new();
            eval_script(&script, &mut nested, &mut segments, depth + 1, None);
            state.naming.uneven |= nested.naming.uneven;
            return Stage::Nested(segments);
        }
        return Stage::Class(class_by_name(program), Vec::new());
    }
    if SILENT.contains(&program) {
        return Stage::Silent;
    }
    if program == "git" {
        return eval_git(args, state);
    }
    if program == "gh" {
        let sub = args.iter().find(|word| !word.text.starts_with('-'));
        let name = super::names::fixed_command("gh", sub.map(|w| w.text.as_str()));
        state.naming.runs(Some(name), None);
        return Stage::Class(ShellClass::Git, Vec::new());
    }
    if SEARCH.contains(&program) {
        // `... | grep x` filters the stage before it.
        if index > 0 && matches!(program, "grep" | "egrep" | "fgrep" | "rg" | "ag" | "ack") {
            return Stage::Filter;
        }
        return Stage::Class(ShellClass::Search, Vec::new());
    }
    if program == "tee" {
        return Stage::Class(ShellClass::Other, Vec::new());
    }
    if READERS.contains(&program) {
        return eval_reader(program, args, heredoc, inputs, index, state);
    }
    if FILTERS.contains(&program) {
        return if index > 0 {
            Stage::Filter
        } else {
            Stage::Class(ShellClass::Other, Vec::new())
        };
    }
    if program == "perl"
        && args
            .iter()
            .any(|word| word.text.starts_with("-i") || word.text.starts_with("-pi"))
    {
        return Stage::Silent;
    }
    Stage::Class(class_of_program(program, args), Vec::new())
}

fn class_by_name(program: &str) -> ShellClass {
    if program.contains("test") {
        ShellClass::TestsBuilds
    } else {
        ShellClass::Other
    }
}

fn class_of_program(program: &str, args: &[Word]) -> ShellClass {
    let sub = args
        .iter()
        .find(|word| !word.text.starts_with('-'))
        .map(|word| word.text.as_str());
    let builds = BUILD_TOOLS.contains(&program)
        || program.starts_with("cargo-")
        || (PACKAGE_RUNNERS.contains(&program)
            && sub.is_some_and(|sub| PACKAGE_BUILD_SUBCOMMANDS.contains(&sub)))
        || (matches!(program, "go" | "swift" | "dotnet")
            && sub.is_some_and(|sub| {
                matches!(
                    sub,
                    "build" | "test" | "vet" | "install" | "generate" | "package"
                )
            }))
        || (matches!(program, "pip" | "pip3") && sub == Some("install"))
        || (program == "uv"
            && sub.is_some_and(|sub| matches!(sub, "sync" | "pip" | "lock" | "build")))
        || (program == "poetry"
            && sub.is_some_and(|sub| matches!(sub, "install" | "build" | "lock")))
        || (program.starts_with("python")
            && args
                .windows(2)
                .find(|pair| pair[0].text == "-m")
                .is_some_and(|pair| PYTHON_BUILD_MODULES.contains(&pair[1].text.as_str())))
        || (program == "playwright" && sub == Some("test"));
    if builds {
        ShellClass::TestsBuilds
    } else {
        class_by_name(program)
    }
}

/// `git [-C dir] [global flags] <subcommand> ...`.
fn eval_git(args: &[Word], state: &mut EvalState) -> Stage {
    let mut dir = state.git_dir.clone();
    let mut elsewhere = false;
    let mut index = 0;
    while let Some(word) = args.get(index) {
        let text = word.text.as_str();
        if text == "-C" {
            dir = args
                .get(index + 1)
                .and_then(|word| resolve(word, state))
                .and_then(|path| join(dir.as_deref(), &path));
            index += 2;
        } else if text.starts_with("--git-dir") || text.starts_with("--work-tree") {
            // Another checkout than the folder's.
            elsewhere = true;
            index += if text.contains('=') { 1 } else { 2 };
        } else if matches!(text, "-c" | "--namespace") {
            index += 2;
        } else if text.starts_with('-') {
            index += 1;
        } else {
            break;
        }
    }
    let Some(subcommand) = args.get(index).map(|word| word.text.as_str()) else {
        return Stage::Class(ShellClass::Git, Vec::new());
    };
    let short = super::names::ONE_LINE_GIT.contains(&subcommand);
    let name = super::names::fixed_command("git", Some(subcommand));
    // `git add` shows nothing.
    let one = short || subcommand == "add";
    state
        .naming
        .runs((subcommand != "add").then_some(name), one.then_some(1));
    let rest = &args[index + 1..];
    match subcommand {
        "grep" | "ls-files" | "ls-tree" => Stage::Class(ShellClass::Search, Vec::new()),
        "show" | "cat-file" => {
            // `git show rev:path` prints the file at `rev`. git reads `path`
            // from the checkout root, which this parser does not know, so the
            // folder stays apart; only `rev:./path` and `rev:../path` are
            // relative to the folder git runs in. With a flag, git may show
            // something else, or the word may be the flag's.
            let shows = |word: &Word| {
                resolve(word, state).is_some_and(|text| !text.starts_with('-') || text == "-p")
            };
            let dir = dir.filter(|_| !elsewhere && rest.iter().all(shows));
            let paths: Vec<String> = rest
                .iter()
                .filter(|word| !word.text.starts_with('-'))
                .filter_map(|word| resolve(word, state))
                .filter(|text| !text.contains("://"))
                .filter_map(|text| {
                    let (_, path) = text.split_once(':')?;
                    if path.is_empty() || path.starts_with('/') {
                        return None;
                    }
                    let from_dir = path.starts_with("./") || path.starts_with("../");
                    match &dir {
                        Some(dir) if from_dir => join(Some(dir), path),
                        _ => {
                            let dir = dir.as_deref().unwrap_or_default();
                            Some(format!("{dir}{FROM_ROOT}{}", join(None, path)?))
                        }
                    }
                })
                .take(MAX_SHELL_PATH_TOKENS)
                .collect();
            if paths.is_empty() {
                Stage::Class(ShellClass::Git, Vec::new())
            } else {
                Stage::Class(ShellClass::Read, paths)
            }
        }
        _ => Stage::Class(ShellClass::Git, Vec::new()),
    }
}

/// Flags of reader programs that take a separate value.
fn reader_flag_takes_value(program: &str, flag: &str) -> bool {
    match program {
        "head" | "tail" => matches!(flag, "-n" | "-c" | "--lines" | "--bytes" | "-s"),
        "sed" => matches!(flag, "-e" | "-f" | "-l" | "--expression" | "--file"),
        "awk" | "gawk" => matches!(flag, "-f" | "-F" | "-v" | "-i" | "--file" | "--assign"),
        "jq" | "yq" => matches!(flag, "--indent" | "-L" | "--tab" | "-f" | "--from-file"),
        "cut" => matches!(flag, "-d" | "-f" | "-c" | "-b"),
        "sort" => matches!(flag, "-k" | "-t" | "-o" | "-S" | "-T" | "--key"),
        "uniq" => matches!(flag, "-f" | "-s" | "-w"),
        "column" => matches!(flag, "-s" | "-c" | "-o"),
        "xxd" | "od" | "hexdump" => {
            matches!(flag, "-l" | "-s" | "-c" | "-n" | "-g" | "-t" | "-j" | "-N")
        }
        "strings" => matches!(flag, "-n" | "-t"),
        "nl" => matches!(flag, "-w" | "-s" | "-v" | "-i" | "-b" | "-n"),
        "bat" | "batcat" => matches!(
            flag,
            "-l" | "--language"
                | "-r"
                | "--line-range"
                | "--style"
                | "--theme"
                | "-H"
                | "--highlight-line"
        ),
        _ => false,
    }
}

fn eval_reader(
    program: &str,
    args: &[Word],
    heredoc: bool,
    inputs: &[Word],
    index: usize,
    state: &EvalState,
) -> Stage {
    if program == "sed"
        && args
            .iter()
            .any(|word| word.text.starts_with("-i") || word.text == "--in-place")
    {
        // In-place edit: a write.
        return Stage::Silent;
    }
    if heredoc {
        // `cat <<EOF` prints the heredoc, not a file.
        return Stage::Class(ShellClass::Other, Vec::new());
    }
    // The first operand of these is a script or filter, not a file.
    let mut script_pending = match program {
        "sed" => !args.iter().any(|word| {
            matches!(word.text.as_str(), "-e" | "-f" | "--expression" | "--file")
                || word.text.starts_with("--expression=")
        }),
        "awk" | "gawk" => !args
            .iter()
            .any(|word| word.text == "-f" || word.text == "--file"),
        "jq" | "yq" => !args
            .iter()
            .any(|word| word.text == "-f" || word.text == "--from-file"),
        _ => false,
    };
    let mut operands: Vec<&Word> = Vec::new();
    let mut skip_next = 0usize;
    for word in args {
        if skip_next > 0 {
            skip_next -= 1;
            continue;
        }
        let text = word.text.as_str();
        if program.starts_with("jq") || program == "yq" {
            if matches!(text, "--arg" | "--argjson" | "--slurpfile" | "--rawfile") {
                skip_next = 2;
                continue;
            }
            if matches!(text, "--args" | "--jsonargs") {
                break;
            }
        }
        if text == "--" {
            continue;
        }
        if text.starts_with('-') && text.len() > 1 {
            if reader_flag_takes_value(program, text) {
                skip_next = 1;
            }
            continue;
        }
        if matches!(program, "head" | "tail") && text.starts_with('+') {
            continue;
        }
        if script_pending {
            script_pending = false;
            continue;
        }
        if matches!(program, "awk" | "gawk") && is_assignment(text).is_some() {
            continue;
        }
        operands.push(word);
    }
    operands.extend(inputs.iter());
    if operands.is_empty() {
        return if index > 0 {
            Stage::Filter
        } else {
            Stage::Class(ShellClass::Other, Vec::new())
        };
    }
    let paths = operands
        .into_iter()
        .filter(|word| !word.glob)
        .filter_map(|word| resolve(word, state))
        // `{}` is `xargs -I{}`'s placeholder, not a file.
        .filter(|text| text != "-" && text != "{}" && !text.contains("://"))
        .filter_map(|text| join(state.base.as_deref(), &text))
        .map(|path| match &state.home {
            Some(home) => below_home(home, path),
            None => path,
        })
        .take(MAX_SHELL_PATH_TOKENS)
        .collect();
    Stage::Class(ShellClass::Read, paths)
}

/// The folder of a script that starts with a plain `cd ~/folder` and `&&`, `;`
/// or a new line.
fn leading_home(script: &str) -> Option<String> {
    let rest = script.trim_start_matches(' ').strip_prefix("cd ")?;
    let rest = rest.trim_start_matches(' ');
    let plain = |ch: char| ch.is_alphanumeric() || "~/._-+@".contains(ch);
    let (folder, next) = rest.split_at(rest.find(|ch| !plain(ch))?);
    let next = next.trim_start_matches(' ');
    let below = folder.strip_prefix('~')?;
    ((below.is_empty() || below.starts_with('/'))
        && !below.split('/').any(|part| part == "..")
        && ["&&", ";", "\n"].iter().any(|end| next.starts_with(end)))
    .then(|| folder.trim_end_matches('/').to_string())
}

/// A relative path below `home`. One with `..` stays as written: where it
/// leads depends on links. So does one too long to be written out.
fn below_home(home: &str, path: String) -> String {
    if path.starts_with(['/', '~'])
        || path.split('/').any(|part| part == "..")
        || home.len() + path.len() >= MAX_PATH_BYTES
    {
        return path;
    }
    format!("{home}{}", normalize_lexically(&format!("/{path}")))
}

/// `raw` joined to `base` when relative and `base` is known, normalized
/// lexically; `~` paths and relative paths without a base stay as written.
fn join(base: Option<&str>, raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return None;
    }
    if raw.starts_with('/') {
        return Some(normalize_lexically(raw));
    }
    if raw.starts_with('~') {
        return Some(raw.to_string());
    }
    match base {
        Some(base) => Some(normalize_lexically(&format!(
            "{}/{raw}",
            base.trim_end_matches('/')
        ))),
        None => Some(raw.strip_prefix("./").unwrap_or(raw).to_string()),
    }
}

/// Resolve `.` and `..` in an absolute path without touching the disk.
pub(crate) fn normalize_lexically(path: &str) -> String {
    if !path.starts_with('/') {
        return path.to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// `raw` joined to `base` (see `join`), for callers holding a `Path`.
pub(crate) fn join_to(base: Option<&Path>, raw: &str) -> Option<String> {
    let base = base.map(|base| normalize_lexically(&base.to_string_lossy()));
    join(base.as_deref(), raw)
}
