//! Reading one transcript from its checkpoint: the line loop, the sink the
//! line handlers write to, and the head scan that fixes a new checkpoint's
//! identity.

use super::super::image_size::Images;
use super::aggregate::{stable_hash, Day, Entered, Sink, Slot};
use super::checkpoint::ParseState;
use super::connectors::{self, Connectors};
use super::decode::{decode_view, tokens_for_chars, Raw, ToolView};
use super::reader::{LineEvent, LineReader};
use super::replay::ReplayWatch;
use super::upload::{safe_file_name, safe_repository_label};
use super::window_start::claude::At;
use super::{claude, codex};
use crate::composition_kinds::{
    self as kinds, Author, CallClass, CellShare, GitRootCache, Kind, LineCtx, Part, Request1,
};
use crate::context_counter::files::{count, Limit, Name, Place as FilePlace};
use crate::context_counter::{Key, Window};
use std::borrow::Cow;
use std::fs::File;
use std::path::Path;
use std::time::Instant;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(super) enum Source {
    Claude,
    Codex,
}

impl Source {
    pub(super) fn label(self) -> &'static str {
        match self {
            Source::Claude => "claude-code",
            Source::Codex => "codex",
        }
    }
}

/// Line counters for one run.
#[derive(Debug, Default, Clone, Copy)]
#[cfg_attr(test, derive(serde::Serialize, serde::Deserialize))]
pub(super) struct LineStats {
    pub(super) lines: u64,
    pub(super) prefix_skipped: u64,
    pub(super) bad_lines: u64,
    pub(super) classifier_skipped: u64,
    /// Calls closed with no result: their turn ended or the history was
    /// compacted.
    pub(super) unanswered_calls: u64,
    /// Codex items with no open call to belong to.
    pub(super) dropped_items: u64,
    /// File names left out of the totals: not display-safe (the tokens
    /// still count, under no file).
    pub(super) unnamed_files: u64,
    /// Codex `web_search_end` events inside an open call: the call's output
    /// holds the search, so it counts once, there.
    pub(super) web_search_in_call: u64,
    /// Claude requests an hour or more older than the newest time read in
    /// their file: history written into it again (`replay`). Counted only.
    pub(super) replay_suspect_requests: u64,
    #[cfg_attr(test, serde(default, skip))]
    pub(super) cache_ignored_late_numbers: usize,
    #[cfg_attr(test, serde(skip))]
    pub(super) replies_before_birth: usize,
    /// Claude reply lines dated before their file was created (beyond the
    /// slack `replies_before_birth` covers): read as copies. Counted only.
    #[cfg_attr(test, serde(skip))]
    pub(super) reply_lines_older_than_file: usize,
}

/// How the file paths a transcript names become the names kept in state: the
/// path of a real file in the scope's repository (any checkout of it), the
/// bare name of any other real file, else no name. Checked when the line is
/// read, so a file removed before then has none. No list keeps an absolute
/// path.
pub(super) enum Names<'a> {
    /// The shared scope keeps tokens without file names.
    Withheld,
    Resolve {
        /// One per scan, shared by every scope.
        cache: &'a mut GitRootCache,
        repository_hash: Option<&'a str>,
    },
    /// Paths as written, for the fixture tests.
    #[cfg(test)]
    Raw,
}

impl Names<'_> {
    /// `GitRootCache::full_path`.
    fn full_path<'a>(&self, raw: &'a str) -> Option<Cow<'a, str>> {
        match self {
            Names::Withheld => None,
            Names::Resolve { cache, .. } => cache.full_path(raw),
            #[cfg(test)]
            Names::Raw => Some(raw.into()),
        }
    }

    pub(super) fn name(&mut self, raw: &str) -> Option<String> {
        match self {
            Names::Withheld => None,
            Names::Resolve {
                cache,
                repository_hash,
            } => repository_hash
                .and_then(|hash| cache.path_in_repository(raw, hash))
                .or_else(|| bare_name(raw))
                .and_then(|name| safe_file_name(&name)),
            #[cfg(test)]
            Names::Raw => Some(raw.to_string()),
        }
    }

    /// The path of a file inside the scope's repository, in the form the
    /// server takes; anything else has no name.
    pub(super) fn repository_path(&mut self, raw: &str) -> Option<Box<str>> {
        let path = self.relative_path(raw)?;
        plain_name(&path).or_else(kinds::names::refused)
    }

    fn relative_path(&mut self, raw: &str) -> Option<String> {
        Some(match self {
            Names::Withheld => return None,
            Names::Resolve {
                cache,
                repository_hash,
            } => cache.path_in_repository(raw, (*repository_hash)?)?,
            #[cfg(test)]
            Names::Raw => raw.strip_prefix("/work/repo/")?.to_string(),
        })
    }

    /// A file of the scope's repository has its path, wherever the repository
    /// lies. Outside the agent and temporary folders, a file of another one has
    /// that repository's name and its path there, and a file of none its path
    /// below the home folder. Any other file goes by the group it is in. A
    /// missing one can only be told from its folder: outside the agent and
    /// temporary ones it has none.
    pub(super) fn file_name(&mut self, raw: &str, labels: bool) -> Name {
        let mut name = Name(None, None, Some(file_type(Some(raw))));
        if !labels {
            return name;
        }
        let Some(full) = self.full_path(raw) else {
            return name;
        };
        if let Some(relative) = self.relative_path(&full) {
            name.1 = checked_file_path(&relative).or_else(kinds::names::refused);
            return name;
        }
        let path = Path::new(full.as_ref());
        let home = match self {
            Self::Resolve { cache, .. } => cache.home.as_deref(),
            _ => None,
        };
        let folder = home.and_then(|h| path.strip_prefix(h).ok());
        // As the disk does, a folder's name is compared without regard to case.
        let agent = |path: &Path| {
            let first = path.iter().next().unwrap_or_default();
            first.eq_ignore_ascii_case(".claude") || first.eq_ignore_ascii_case(".codex")
        };
        name.0 = if !path.is_absolute() {
            None
        } else if folder.is_some_and(agent) {
            Some(FilePlace::Agent)
        } else if folder.is_none() && temporary(path) {
            Some(FilePlace::Temporary)
        } else if let Some(found) = self.in_another_repository(&full) {
            name.1 = Some(found);
            Some(FilePlace::Outside)
        } else if let Some(path) = folder.and_then(|path| self.in_home(&full, path)) {
            name.1 = Some(path);
            Some(FilePlace::Outside)
        } else {
            let there = match self {
                Self::Resolve { cache, .. } => cache.is_present(&full),
                _ => false,
            };
            if !there {
                count(Limit::Gone);
            }
            there.then_some(FilePlace::Outside)
        };
        name
    }

    /// `Name::elsewhere` for a file of another repository than the scope's.
    /// `None` when its place or its name may not go out: it is then a file
    /// outside, like one of no repository.
    fn in_another_repository(&mut self, full: &str) -> Option<Box<str>> {
        let Self::Resolve {
            cache,
            repository_hash: Some(own),
        } = self
        else {
            return None;
        };
        let (repository, path) = cache.file_in_checkout(full)?;
        let folder = repository.name.as_deref()?;
        let sent = repository.hash != *own
            && kinds::names::label(folder).as_deref() == Some(folder)
            && safe_repository_label(folder).as_deref() == Some(folder)
            && checked_file_path(folder).is_some()
            && checked_file_path(path).is_some();
        sent.then(|| format!("{}:{folder}:{path}", repository.hash).into())
    }

    /// `Name::in_home` for a file of no repository.
    fn in_home(&mut self, full: &str, below_home: &Path) -> Option<Box<str>> {
        let Self::Resolve { cache, .. } = self else {
            return None;
        };
        let path = checked_home_path(below_home.to_str()?)?;
        cache.is_home_file(full).then(|| format!(":{path}").into())
    }
}

/// The path below the home folder of a file in no repository, when it may go
/// out. `Library` holds the data of apps, and cloud folders there are named by
/// an account. The name of the home folder and of the account may stand nowhere
/// in it, also not inside a longer word. No path goes out while one of the two
/// is not known.
pub(super) fn checked_home_path(path: &str) -> Option<Box<str>> {
    let home = crate::snapshot_sync::home_dir().ok()?;
    let own = shows_owner(path, [home.file_name()?.to_str()?, account()?]);
    let library = path.split('/').next()?.eq_ignore_ascii_case("library");
    (!own && !library)
        .then(|| checked_file_path(path))
        .flatten()
}

/// The name of the account this process runs under. By the system and not by
/// `USER`, which can be missing or another one's. An answer is kept while the
/// process runs. Without one the system, which can be slow, is asked again
/// after a while.
fn account() -> Option<&'static str> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    static NAME: OnceLock<String> = OnceLock::new();
    static ASKED: Mutex<Option<Instant>> = Mutex::new(None);
    const ASK_AGAIN: Duration = Duration::from_secs(60);
    if NAME.get().is_none() {
        let mut asked = ASKED.lock().ok()?;
        if NAME.get().is_none() && asked.is_none_or(|at| at.elapsed() >= ASK_AGAIN) {
            if let Some(user) = ottto_core::session_launch::launch_user() {
                let _ = NAME.set(user.name);
            }
            *asked = Some(Instant::now());
        }
    }
    NAME.get().map(String::as_str)
}

/// Whether one of the names stands anywhere in the path.
pub(super) fn shows_owner(path: &str, names: [&str; 2]) -> bool {
    let lower = path.to_lowercase();
    (names.iter()).any(|name| lower.contains(&name.to_lowercase()))
}

/// A temporary folder of the system, also by its real path under `/private`.
fn temporary(path: &Path) -> bool {
    let inside = path
        .strip_prefix("/private")
        .or_else(|_| path.strip_prefix("/"))
        .unwrap_or(path);
    let folders = ottto_protocol::path_roots::var_folders().trim_start_matches('/');
    ["tmp", "var/tmp", folders]
        .iter()
        .any(|dir| inside.starts_with(dir))
}

/// Apply the same check to newly resolved names and to saved names.
pub(super) fn checked_file_path(path: &str) -> Option<Box<str>> {
    if crate::key_shapes::holds_key(path) {
        return None;
    }
    if let Ok(home) = crate::snapshot_sync::home_dir() {
        let lower = path.to_lowercase();
        let user = home
            .file_name()
            .and_then(|v| v.to_str())
            .map(str::to_lowercase);
        if user.is_some_and(|user| lower.split('/').any(|part| part == user)) {
            return None;
        }
        if let Some(home) = home.to_str().filter(|v| v.len() > 1) {
            let home = home.to_lowercase();
            if lower.contains(&home) || lower.contains(&home.replace('/', "-")) {
                return None;
            }
        }
    }
    plain_name(path)
}

/// The last part of a full path, when a file is there.
fn bare_name(raw: &str) -> Option<String> {
    let path = Path::new(raw);
    (path.is_absolute() && path.is_file()).then_some(())?;
    Some(path.file_name()?.to_str()?.to_string())
}

/// The path of a file as the server takes it, unchanged, or
/// `None`. The server wants every character printable; `is_plain_path` has
/// refused control characters and odd spaces, `unprintable` refuses the rest.
pub(super) fn plain_name(path: &str) -> Option<Box<str>> {
    let parts = || path.split('/').all(|part| !matches!(part, "" | "." | ".."));
    (kinds::shell::is_plain_path(path)
        && !path.contains(|ch: char| ch == ':' || unprintable(ch))
        && parts())
    .then(|| path.into())
}

/// Unicode's format characters (Cf) and private use areas (Co). Letters,
/// accents, vowel signs, emoji and dashes are none of these. A character no
/// Unicode version has assigned passes here and is refused by the server.
fn unprintable(ch: char) -> bool {
    matches!(
        ch,
        '\u{AD}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
            | '\u{E000}'..='\u{F8FF}'
            | '\u{F0000}'..='\u{FFFFD}'
            | '\u{100000}'..='\u{10FFFD}'
    )
}

/// What line handlers write to: the scope's totals and the counters.
pub(super) struct LineSink<'a> {
    pub(super) sink: Sink<'a>,
    /// Claude records dated before this (unix seconds) are copied history.
    pub(super) copied_before: Option<i64>,
    /// Day for lines without a timestamp: the day they are read.
    pub(super) fallback_day: Day,
    pub(super) stats: &'a mut LineStats,
    pub(super) names: Names<'a>,
    /// The newest time read in this file (Claude only).
    pub(super) replay: ReplayWatch,
    /// Defer the overlap read until a complete new Claude line exists.
    pub(super) replay_seed: Option<(&'a File, &'a mut u64)>,
    /// The file and the current line's place in it (Claude only).
    pub(super) place: Option<Place>,
}

/// Lets a window start read its earlier lines again, without moving the
/// reader. A line is held only while it is weighed.
pub(super) struct Place {
    pub(super) file: File,
    pub(super) at: At,
    pub(super) bytes: u64,
}

impl Place {
    pub(super) fn read(&mut self, at: At) -> Option<String> {
        use std::os::unix::fs::FileExt;
        let mut line = vec![0; usize::try_from(at.len).ok()?];
        self.file.read_exact_at(&mut line, at.offset).ok()?;
        self.bytes += at.len;
        String::from_utf8(line).ok()
    }
}

/// A standalone tool list or all the lists installed by a compaction.
pub(super) fn tool_list<'a>(
    w: &mut Window,
    records: impl IntoIterator<Item = Raw<'a>>,
    labels: bool,
    source: Source,
    known: &Connectors,
) {
    let mut list = Vec::new();
    for record in records {
        let Some(text) = record.text() else { continue };
        if source == Source::Claude
            && let Some(tools) = shape_tools(text)
        {
            for entry in tools {
                definition(Raw(Some(entry)), None, &mut list, source);
            }
            continue;
        }
        let _ = tool_entries(text, source, |entries| {
            for entry in entries {
                definition(entry, None, &mut list, source);
            }
            Some(())
        });
    }
    for (raw, size) in list {
        let named = labels.then(|| connectors::tool(&[known], &raw)).flatten();
        w.listed(
            stable_hash(raw.as_bytes()),
            loaded_name(&raw, labels),
            named.map(|named| loaded_name(&named, true)),
            size,
        );
    }
}

/// The name a loaded definition shares with the rows of its calls.
pub(super) fn loaded_name(raw: &str, labels: bool) -> Box<str> {
    match kinds::split_mcp_name(raw) {
        Some((s, t)) if kinds::names::named_by_id(s) => {
            kinds::names::visible(&kinds::names::connector_name(t, t), labels)
        }
        _ => kinds::names::visible(raw, labels),
    }
}

/// Visit one list in logged order before deduplication or size estimation.
pub(super) fn tool_entries(
    text: &str,
    source: Source,
    visit: impl FnOnce(Vec<Raw<'_>>) -> Option<()>,
) -> Option<()> {
    let owned;
    let view = decode_view!(text, owned, ToolView)?;
    if source == Source::Codex && view.kind.str().as_deref() != Some("additional_tools") {
        return None;
    }
    visit(view.tools.elements()?)
}

/// A Claude request shape's fields as `ToolView` has them, in its order,
/// with the definitions split out while the line is read.
#[derive(Default, serde::Deserialize)]
#[serde(default, bound(deserialize = "'de: 'a"))]
struct ShapeTools<'a> {
    #[serde(rename = "type")]
    _kind: Raw<'a>,
    #[serde(rename = "name")]
    _name: Raw<'a>,
    tools: Option<Vec<&'a serde_json::value::RawValue>>,
    #[serde(rename = "defer_loading")]
    _defer_loading: Raw<'a>,
}

/// The definitions of a Claude shape in one pass, the same ones `ToolView`
/// then `elements` give. `None` when the shape needs that path: a repeated
/// field, or `tools` that is not a list.
fn shape_tools(text: &str) -> Option<Vec<&serde_json::value::RawValue>> {
    let shape: ShapeTools = serde_json::from_str(text).ok()?;
    Some(shape.tools.unwrap_or_default())
}

/// Groups nest one level. Measure each loaded definition in its original bytes.
fn definition(entry: Raw, parent: Option<&str>, list: &mut Vec<(Box<str>, u64)>, source: Source) {
    let owned;
    let Some(text) = entry.text() else { return };
    let Some(view) = decode_view!(text, owned, ToolView) else {
        return;
    };
    if view.defer_loading.bool() == Some(true) {
        return;
    }
    let Some(name) = view.name.str() else { return };
    if source == Source::Codex
        && parent.is_none()
        && let Some(tools) = view.tools.elements()
    {
        for tool in tools {
            definition(tool, Some(&name), list, source);
        }
    } else {
        let size = if source == Source::Claude {
            text.chars().count()
        } else {
            entry.raw_len()
        };
        let name: Box<str> = match parent.filter(|s| s.starts_with("mcp__")) {
            Some(group) => format!("{group}/{name}").into(),
            None => name.as_ref().into(),
        };
        if list.iter().any(|(known, _)| *known == name) {
            return;
        }
        list.push((name, tokens_for_chars(size)));
    }
}

pub(super) const FILE_TYPES: &str = "rs py ts tsx js jsx mjs json md mdx yml yaml toml go java kt swift sh zsh sql html css scss txt csv xml lock cfg ini env rb php c h cc cpp hpp m mm proto graphql tf ipynb log";

pub(super) fn file_type(path: Option<&str>) -> Box<str> {
    let Some(ext) = path
        .and_then(|p| Path::new(p).extension()?.to_str())
        .filter(|s| !s.is_empty())
    else {
        return "none".into();
    };
    FILE_TYPES
        .split_ascii_whitespace()
        .find(|e| e.eq_ignore_ascii_case(ext))
        .unwrap_or("other")
        .into()
}

pub(super) fn result_key(
    class: &CallClass,
    labels: bool,
    command: Option<Box<str>>,
    images: u64,
) -> Key {
    let tool = class.tool.as_str();
    let mut key = Key::part(class.part.as_str());
    if let Some((server, name)) = tool.split_once('/')
        && kinds::names::named_by_id(server)
    {
        key.0 = "connector".into();
        key.1 = Some(kinds::names::visible(
            &kinds::names::connector_name(name, name),
            labels,
        ));
    } else if !tool.is_empty() {
        key.1 = Some(kinds::names::visible(tool, labels));
    }
    // Only a call an earlier build saved has shares without their programs.
    if command.is_some() && class.shares.iter().any(|s| s.command.is_none()) {
        key.0 = kinds::names::combined(
            class.shares.iter().map(|s| s.part.as_str()),
            "several kinds",
        );
    } else if images > 0 && class.kind == Kind::ComputerUse {
        key.0 = "screenshots".into();
    } else if class.part == kinds::Part::FileTool {
        key.3 = Some(file_type(class.file.as_deref()));
    }
    // Command names already come from the closed list, independent of labels.
    key.2 = command;
    key
}

/// One row of a call's result: its share of the length, of the split weight
/// and of the estimated tokens.
pub(super) struct ResultRow {
    pub(super) key: Key,
    pub(super) length: u64,
    pub(super) weight: u64,
    pub(super) tokens: u64,
    pub(super) main: bool,
    /// Its program ran beside the main one, and no row before says so.
    pub(super) beside: bool,
    pub(super) files: Vec<(Name, u64, u64)>,
}

/// A file a share of the result shows: which row it is in, its name, its
/// tokens and whether the result has not shown it before.
pub(super) type SharedFile = (kinds::Part, Option<Box<str>>, (Name, u64, u64));

/// Whether a call's result has a row for each kind of work and program.
pub(super) fn divides(class: &CallClass) -> bool {
    let row = |share: &kinds::CallShare| (share.part, share.command.clone());
    let first = class.shares.first().map(row);
    (class.shares.iter()).all(|share| share.command.is_some())
        && (class.shares.iter()).any(|share| Some(row(share)) != first)
}

/// The rows of one call's result, the call's own first: one for each kind of
/// work and program of a shell command, else one.
pub(super) fn result_rows(
    class: &CallClass,
    key: Key,
    lines: Option<u64>,
    [length, weight, tokens]: [u64; 3],
    files: Vec<SharedFile>,
) -> Vec<ResultRow> {
    if key.2.is_none() || !divides(class) {
        return vec![ResultRow {
            key,
            length,
            weight,
            tokens,
            main: true,
            beside: false,
            files: files.into_iter().map(|(.., file)| file).collect(),
        }];
    }
    let mut rows: Vec<ResultRow> = Vec::new();
    let place = |rows: &[ResultRow], part: kinds::Part, command: &Option<Box<str>>| {
        (rows.iter()).position(|row| *row.key.0 == *part.as_str() && row.key.2 == *command)
    };
    let weights = kinds::line_weights(&class.shares, lines);
    let [lengths, sizes, large] =
        [length, weight, tokens].map(|total| kinds::split_tokens(total, &weights));
    for (i, share) in class.shares.iter().enumerate() {
        let at = place(&rows, share.part, &share.command).unwrap_or_else(|| {
            let main = rows.is_empty();
            let Key(_, tool, _, file_type) = key.clone();
            let part = share.part.as_str().into();
            rows.push(ResultRow {
                key: Key(part, tool, share.command.clone(), file_type),
                length: 0,
                weight: 0,
                tokens: 0,
                main,
                beside: !main && rows.iter().all(|row| row.key.2 != share.command),
                files: Vec::new(),
            });
            rows.len() - 1
        });
        rows[at].length += lengths[i];
        rows[at].weight += sizes[i];
        rows[at].tokens += large[i];
    }
    for (part, command, file) in files {
        let at = place(&rows, part, &command).unwrap_or(0);
        rows[at].files.push(file);
    }
    rows
}

impl LineSink<'_> {
    pub(super) fn bad_line(&mut self, state: &mut ParseState) {
        self.stats.bad_lines += 1;
        if let Some(w) = self.counter(state, false) {
            w.lost_interval();
        }
    }

    /// Whether the file's first line names a parent session (Claude only).
    pub(super) fn names_parent(&mut self) -> bool {
        let kind = r#"{"type":"fork-context-ref""#;
        let at = At {
            len: kind.len() as u64,
            ..At::default()
        };
        self.place
            .as_mut()
            .and_then(|place| place.read(at))
            .is_some_and(|start| start == kind)
    }

    /// The classifier's context for one line.
    pub(super) fn ctx<'p>(
        &self,
        state: &ParseState,
        cwd: Option<&'p Path>,
        file_has_rendered: bool,
        author: Author,
    ) -> LineCtx<'p> {
        LineCtx::v2(
            if state.request1_closed {
                Request1::No
            } else if state.start_measured {
                Request1::StartMeasured
            } else {
                Request1::StartNotMeasured
            },
            cwd,
            file_has_rendered,
            author,
        )
    }

    /// Preserve the origin even when this share cannot have a name.
    pub(super) fn file_share(
        &mut self,
        part: Part,
        raw: Option<&str>,
        labels: bool,
    ) -> Option<Name> {
        matches!(part, Part::FileTool | Part::ShellRead).then(|| {
            raw.map_or(Name(None, None, None), |raw| {
                self.names.file_name(raw, labels)
            })
        })
    }

    /// One tool call's result, split into the call's shares (`cells`, from
    /// `codex_cell`). Each share counts under its own kind, part and file;
    /// the tool totals count it under the add-on tool behind it, else the
    /// call's own tool, once per call for each tool. Names go only on the day
    /// `called` that the call is from, by the times on both lines.
    #[expect(
        clippy::too_many_arguments,
        reason = "call and image shares of the same result"
    )]
    pub(super) fn result(
        &mut self,
        state: &mut ParseState,
        day: Day,
        called: Option<Day>,
        call: &CallClass,
        cells: Vec<CellShare>,
        ts: Option<i64>,
        copied: bool,
        ctx: &LineCtx<'_>,
        images: Images,
    ) {
        let named = ts.is_some() && called == Some(day);
        let own_tool = if named { call.tool.as_str() } else { "" };
        // (tool, tokens, the kind of its largest share and that share's tokens)
        let mut tools: Vec<(&str, u64, Kind, u64)> = Vec::new();
        for cell in &cells {
            let tool = cell
                .tool
                .as_ref()
                .filter(|_| named)
                .map_or(own_tool, |tool| tool.as_str());
            let slot = Slot::new(cell.kind, cell.part, tool);
            self.composition(
                state,
                day,
                slot,
                cell.tokens,
                0,
                cell.file.as_deref().filter(|_| named),
                ts,
                copied,
            );
            match tools.iter_mut().find(|(known, ..)| *known == tool) {
                Some((_, tokens, kind, largest)) => {
                    *tokens += cell.tokens;
                    if cell.tokens > *largest {
                        *kind = cell.kind;
                        *largest = cell.tokens;
                    }
                }
                None => tools.push((tool, cell.tokens, cell.kind, cell.tokens)),
            }
        }
        let mut image_tokens = 0;
        let count = images.count;
        if count > 0
            && let kinds::Verdict::Count { kind, part } = kinds::image(ctx, Some(call))
        {
            image_tokens = images.tokens;
            let slot = Slot::new(kind, part, own_tool);
            self.composition(state, day, slot, image_tokens, count, None, ts, copied);
        }
        if copied {
            return;
        }
        for (tool, tokens, kind, _) in tools {
            self.tool(day, tool, kind, &state.session, tokens, true);
        }
        if image_tokens > 0 {
            self.tool(
                day,
                own_tool,
                call.kind,
                &state.session,
                image_tokens,
                false,
            );
        }
    }

    /// A counted request: every open line stays in context for it.
    pub(super) fn request(&mut self, state: &ParseState) {
        for (day, slot, tokens) in &state.open {
            self.sink.residency(*day, slot, *tokens);
        }
    }

    /// One entered item. A copied line only stays resident for this
    /// session's own requests: it adds residency, nothing else.
    #[expect(clippy::too_many_arguments, reason = "9 args; no options struct yet")]
    pub(super) fn record(
        &mut self,
        state: &mut ParseState,
        day: Day,
        slot: Slot,
        tokens: u64,
        images: u64,
        file: Option<&str>,
        ts: Option<i64>,
        copied: bool,
    ) {
        if let Some(w) = self.counter(state, copied) {
            w.entered(Key::part(slot.part.as_str()), tokens);
        }
        self.composition(state, day, slot, tokens, images, file, ts, copied);
    }

    /// Results and their images have already entered the counter together.
    #[expect(clippy::too_many_arguments, reason = "9 args; no options struct yet")]
    pub(super) fn composition(
        &mut self,
        state: &mut ParseState,
        day: Day,
        slot: Slot,
        tokens: u64,
        images: u64,
        file: Option<&str>,
        ts: Option<i64>,
        copied: bool,
    ) {
        if !self.sink.window.contains(day) {
            return;
        }
        debug_assert!(
            Kind::V2.contains(&slot.kind),
            "a kinds_version 2 line counted under {:?}",
            slot.kind
        );
        if !copied {
            let name = file.and_then(|raw| {
                let full = self.names.full_path(raw);
                let name = full.and_then(|raw| self.names.name(&raw));
                self.stats.unnamed_files += u64::from(name.is_none());
                name
            });
            self.sink.entered(&Entered {
                day,
                slot: slot.clone(),
                tokens,
                images,
                file: name.as_deref(),
                session: &state.session,
                ts,
            });
        }
        state.add_open(day, &slot, tokens);
    }

    pub(super) fn tool(
        &mut self,
        day: Day,
        tool: &str,
        kind: Kind,
        session: &str,
        tokens: u64,
        call: bool,
    ) {
        self.sink.tool(day, tool, kind, session, tokens, call);
    }
}

/// Where a read stopped.
#[derive(Debug, Clone, Copy)]
pub(super) struct ReadEnd {
    pub(super) offset: u64,
    pub(super) bytes: u64,
    /// Stopped by the run's wall cap before the length at open.
    pub(super) cut: bool,
    pub(super) buffer_bytes: usize,
}

/// A read that failed part way, and the bytes it read before failing.
#[derive(Debug)]
pub(super) struct ReadError {
    pub(super) bytes: u64,
    pub(super) error: std::io::Error,
}

#[cfg(test)]
thread_local! {
    pub(super) static CUT_AFTER_LINES: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Read complete lines from `offset` to `end` (the length at open).
#[cfg(test)]
pub(super) fn read_lines(
    file: File,
    offset: u64,
    end: u64,
    source: Source,
    state: &mut ParseState,
    out: &mut LineSink,
    deadline: Instant,
) -> Result<ReadEnd, ReadError> {
    let mut reader = LineReader::open(file.try_clone().unwrap(), offset, end).unwrap();
    read_from(&file, &mut reader, end, source, state, out, deadline)
}

pub(super) fn read_from(
    file: &File,
    reader: &mut LineReader,
    end: u64,
    source: Source,
    state: &mut ParseState,
    out: &mut LineSink,
    deadline: Instant,
) -> Result<ReadEnd, ReadError> {
    let offset = reader.position();
    let again = (source == Source::Claude && !state.counts.is_empty())
        .then(|| file.try_clone().ok())
        .flatten();
    out.place = again.map(|file| Place {
        file,
        at: At::default(),
        bytes: 0,
    });
    // A compaction can activate the window partway through this page.
    let _meter = if state.counts.is_empty() {
        None
    } else {
        crate::start_token_meter::Lend::for_composition()
    };
    let mut cut = false;
    let mut count = 0u64;
    let mut buffer_bytes = 0usize;
    loop {
        #[cfg(test)]
        if CUT_AFTER_LINES.get() == Some(count) {
            CUT_AFTER_LINES.set(None);
            cut = true;
            break;
        }
        if count % 512 == 0 && Instant::now() >= deadline {
            cut = true;
            break;
        }
        count += 1;
        let from = reader.position();
        let event = match reader.next_event() {
            Ok(event) => event,
            Err(error) => {
                out.settle_text(state);
                return Err(ReadError {
                    error,
                    bytes: reader.position() - offset,
                });
            }
        };
        match event {
            None => break,
            Some(LineEvent::Line(line)) => match source {
                Source::Claude => {
                    if let Some((file, bytes)) = out.replay_seed.take() {
                        let (watch, read) = ReplayWatch::before(file, offset);
                        out.replay = watch;
                        *bytes += read;
                    }
                    if let Some(place) = &mut out.place {
                        place.at = At {
                            offset: from,
                            len: line.len() as u64,
                            digest: 0,
                        };
                    }
                    claude::handle_line(out, state, line);
                }
                Source::Codex => codex::handle_line(out, state, line),
            },
        }
        buffer_bytes = buffer_bytes.max(reader.buffer_bytes());
    }
    // Text is never saved, and the counter is lent only until here.
    out.settle_text(state);
    let again = out.place.take().map_or(0, |place| place.bytes);
    Ok(ReadEnd {
        offset: reader.position(),
        bytes: reader.position() - offset + again,
        cut: cut && (reader.position() < end || reader.samples().is_some()),
        buffer_bytes,
    })
}

fn probe(path: &Path, mut limit: u64) -> std::io::Result<LineReader> {
    let file = File::open(path)?;
    let compressed = path.extension().is_some_and(|e| e == "zst");
    if !compressed {
        limit = limit.min(file.metadata()?.len());
    }
    LineReader::with_buffer(file, 0, limit, compressed, true)
}

pub(super) fn first_time(path: &Path) -> std::io::Result<Option<time::OffsetDateTime>> {
    let mut reader = probe(path, HEAD_BYTES)?;
    let Some(LineEvent::Line(line)) = reader.next_event()? else {
        return Ok(None);
    };
    Ok(serde_json::from_slice::<super::decode::CodexLine>(line)
        .ok()
        .and_then(|row| super::decode::line_timestamp(row.timestamp, row.ts)))
}

const HEAD_LINES: usize = 64;
pub(super) const HEAD_BYTES: u64 = 8 * 1024 * 1024;
const HEAD_LINE_GUARD: usize = 4 * 1024 * 1024;

/// The first complete lines of a transcript (at most `HEAD_LINES` within
/// `HEAD_BYTES`), each handed to `each` until it returns false, and the bytes
/// read.
fn head_scan(
    path: &Path,
    deadline: Option<Instant>,
    byte_limit: u64,
    mut each: impl FnMut(&str) -> bool,
) -> std::io::Result<u64> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "run wall cap reached",
        ));
    }
    let mut reader = probe(path, HEAD_BYTES.min(byte_limit))?;
    let mut lines = 0usize;
    while lines < HEAD_LINES {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "run wall cap reached",
            ));
        }
        match reader.next_event()? {
            None => break,
            Some(LineEvent::Line(line)) => {
                // Preserve the existing display-only head-probe policy.
                if line.len() > HEAD_LINE_GUARD {
                    continue;
                }
                if let Ok(text) = std::str::from_utf8(line) {
                    let text = text.trim();
                    if !text.is_empty() {
                        lines += 1;
                        if !each(text) {
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(reader.position())
}

/// The first complete lines of a transcript (bounded), for its identity,
/// and the bytes read.
pub(super) fn head_lines(source: Source, path: &Path) -> std::io::Result<(Vec<String>, u64)> {
    head_lines_before(source, path, None, HEAD_BYTES)
}

fn head_lines_before(
    source: Source,
    path: &Path,
    deadline: Option<Instant>,
    byte_limit: u64,
) -> std::io::Result<(Vec<String>, u64)> {
    let mut lines = Vec::new();
    let bytes = head_scan(path, deadline, byte_limit, |text| {
        lines.push(text.to_string());
        // Stop once the first-sight identity is complete. Large outputs
        // following a metadata row are never needed for identity.
        let Ok(row) = serde_json::from_str::<serde_json::Value>(text) else {
            return true;
        };
        match source {
            Source::Codex => row["type"] != "session_meta",
            Source::Claude => {
                !(row["sessionId"].is_string()
                    && row["isSidechain"].is_boolean()
                    && (row["isSidechain"] == false || row["agentId"].is_string()))
            }
        }
    })?;
    Ok((lines, bytes))
}

/// The folders a transcript's first lines name (bounded like
/// `head_lines`), in order and without repeats, and the bytes read.
pub(super) fn head_cwds(path: &Path, deadline: Instant) -> std::io::Result<(Vec<String>, u64)> {
    head_folders(path, deadline, false)
}

/// With `first`, the scan stops at the first folder named, there or not.
pub(super) fn head_folders(
    path: &Path,
    deadline: Instant,
    first: bool,
) -> std::io::Result<(Vec<String>, u64)> {
    let mut cwds: Vec<String> = Vec::new();
    let bytes = head_scan(path, Some(deadline), HEAD_BYTES, |text| {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
            return true;
        };
        let cwd = value
            .get("cwd")
            .or_else(|| value.get("payload").and_then(|payload| payload.get("cwd")))
            .or_else(|| {
                value
                    .get("turn_context")
                    .and_then(|context| context.get("payload"))
                    .and_then(|payload| payload.get("cwd"))
            })
            .and_then(serde_json::Value::as_str);
        if let Some(cwd) = cwd.filter(|cwd| !cwd.is_empty()) {
            if !cwds.iter().any(|seen| seen == cwd) {
                cwds.push(cwd.to_string());
            }
            if first || Path::new(cwd).is_dir() {
                return false;
            }
        }
        true
    })?;
    Ok((cwds, bytes))
}

/// A fresh parse state for a transcript first read at `offset` (0 for a
/// full read), and the head bytes read to build it.
pub(super) fn new_parse_state(source: Source, path: &Path, offset: u64) -> (ParseState, u64) {
    let (lines, bytes) = head_lines(source, path).unwrap_or_default();
    (parse_head(source, path, offset, &lines), bytes)
}

/// The same identity probe, with the run's cooperative I/O deadline.
pub(super) fn new_parse_state_before(
    source: Source,
    path: &Path,
    deadline: Instant,
) -> std::io::Result<(ParseState, u64)> {
    let (lines, bytes) = head_lines_before(source, path, Some(deadline), HEAD_BYTES)?;
    Ok((parse_head(source, path, 0, &lines), bytes))
}

fn parse_head(source: Source, path: &Path, offset: u64, lines: &[String]) -> ParseState {
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    // The skipped prefix may already contain the first response. Treat new
    // bytes as later work rather than suppressing them under a start verdict.
    let mut state = ParseState {
        request1_closed: offset > 0,
        ..Default::default()
    };
    match source {
        Source::Claude => {
            let (session, sidechain) = claude::head_identity(&refs, path);
            state.session = session.into();
            state.agent_author = sidechain;
        }
        Source::Codex => {
            let identity = codex::head_identity(&refs, path);
            state.session = identity.session.into();
            state.agent_author = identity.agent_author;
            state.cwd = identity.cwd.map(Into::into);
            state.agent_path = identity.agent_path.map(Into::into);
            state.copied = identity.copied;
            if offset > 0 && state.copied == super::checkpoint::CopiedMode::UntilTrigger {
                // Read from the middle: the trigger turn is behind us.
                state.copied = super::checkpoint::CopiedMode::Own;
            }
        }
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The definitions as the shape's view then its list give them.
    fn by_view(text: &str) -> Option<Vec<&str>> {
        let view: ToolView = serde_json::from_str(text).ok()?;
        let tools = view.tools.elements().unwrap_or_default();
        Some(tools.into_iter().filter_map(Raw::text).collect())
    }

    #[test]
    fn one_pass_gives_the_definitions_the_view_gives() {
        let system = format!("\"{}\\\"✓\"", "s".repeat(50_000));
        let shapes = [
            r#"{"type":"api-request-shape","tools":[{"name":"Read","input_schema":{"a":[1,2]}},{"name":"mcp__x__y","defer_loading":true}]}"#.to_owned(),
            format!(r#"{{"system":{system},"tools":[ {{"name":"Bash"}} ,
 {{"name":"é\u00e9","description":"q\"t"}}],"messages":[]}}"#),
            r#"{"tools":[]}"#.to_owned(),
            r#"{"tools":null,"name":"x"}"#.to_owned(),
            r#"{"other":{"tools":[1]}}"#.to_owned(),
            r#"["a","b",[{"name":"Read"}],false]"#.to_owned(),
            r#"{"tools":[{"name":"A"},"text",3,null,[{"name":"B"}]]}"#.to_owned(),
        ];
        for shape in &shapes {
            let fast = shape_tools(shape).expect(shape);
            let fast: Vec<&str> = fast.iter().map(|raw| raw.get().trim_start()).collect();
            assert_eq!(Some(fast), by_view(shape), "{shape}");
        }
        // Left to the view and its repeated-key reading.
        for shape in [
            r#"{"tools":[{"name":"A"}],"tools":[{"name":"B"}]}"#,
            r#"{"name":"a","name":"b","tools":[{"name":"A"}]}"#,
            r#"{"type":"a","tools":[],"type":"b"}"#,
            r#"{"tools":{"name":"A"}}"#,
            r#"{"tools":"[]"}"#,
            r#"{"tools":[{"name":"A"}"#,
        ] {
            assert!(shape_tools(shape).is_none(), "{shape}");
        }
    }
}
