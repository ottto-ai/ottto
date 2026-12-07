//! Reads Claude Code auto memory folders (`<config folder>/projects/*/memory`)
//! under each registered config folder. Two steps: [`scan`] lists folders and
//! sizes and reads `MEMORY.md` counts (no note is opened); [`for_each_note`]
//! then lists one store's notes, while names are on, reading a bounded head of
//! each note for its frontmatter only while the caller still takes rows. No
//! network; note text is never kept.
//!
//! A memory folder reached through a symbolic link is read only when its real
//! folder is inside the config folder or home, and one outside the config
//! folder must be on a local volume. Note files and `MEMORY.md` are never
//! read through a link; every file is opened non-blocking and must be a
//! regular, downloaded file.

use super::wire::{
    AutoMemory, AutoMemorySource, IndexRow, NoteRow, NoteType, RootKind, SkipReason, LIMIT_RULE,
    MAX_NOTE_ROWS_PER_STORE,
};
use crate::context_file_counts::{measure_bytes, MAX_FILE_BYTES};
use crate::context_footprint::safe_text;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use time::OffsetDateTime;

pub(super) struct Limits {
    /// Entries listed per folder (`projects/` and each `memory/`).
    pub(super) entries_per_folder: usize,
    /// Populated stores per machine.
    pub(super) stores: usize,
    /// Bytes read from the start of each note for its frontmatter.
    pub(super) head_bytes: usize,
}

pub(super) const LIMITS: Limits = Limits {
    entries_per_folder: 20_000,
    stores: 200,
    head_bytes: 4 * 1024,
};
const NAME_CHARS: usize = 128;
const DESCRIPTION_CHARS: usize = 200;
const FILE_NAME_BYTES: usize = 255;
const PATH_CHARS: usize = 512;
const SETTINGS_MAX_BYTES: u64 = 256 * 1024;
const INDEX_FILE: &str = "MEMORY.md";

/// One registered Claude Code config folder.
pub(super) struct RootSpec {
    pub(super) root_id: String,
    pub(super) kind: RootKind,
    pub(super) dir: PathBuf,
    pub(super) account_identifier_hash: Option<String>,
    pub(super) organization_identifier_hash: Option<String>,
}

pub(super) struct ScannedRoot {
    /// Home-relative path of the real folder; None outside home, when the
    /// folder could not be resolved, or when the path fails the text check.
    pub(super) home_relative: Option<String>,
    pub(super) outside_home: bool,
    pub(super) auto_memory: AutoMemory,
    /// None when every populated store of the root was read.
    pub(super) skipped: Option<SkipReason>,
}

/// One populated memory folder: counts only, no note names.
pub(super) struct ScannedStore {
    pub(super) canonical_dir: PathBuf,
    pub(super) root_ids: Vec<String>,
    pub(super) note_count: u64,
    pub(super) total_bytes: u64,
    pub(super) index: IndexRow,
    /// Index modification day, sent only with names on.
    pub(super) index_day: Option<String>,
}

pub(super) struct Scan {
    /// One per spec, in spec order.
    pub(super) roots: Vec<ScannedRoot>,
    pub(super) stores: Vec<ScannedStore>,
}

/// Scans `specs` in order. A root whose new stores would pass the store cap
/// is skipped whole (`too_many_stores`); folders are read in name order, so
/// which stores are sent does not depend on listing order. `managed_settings`
/// is Claude Code's managed settings file (a parameter so tests need no
/// system path).
pub(super) fn scan(
    specs: &[RootSpec],
    home: &Path,
    limits: &Limits,
    managed_settings: &Path,
) -> Scan {
    let managed = auto_memory_setting(managed_settings);
    let home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    let mut stores: Vec<ScannedStore> = Vec::new();
    let mut known: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let mut roots = Vec::with_capacity(specs.len());
    for spec in specs {
        let mut root = ScannedRoot {
            home_relative: None,
            outside_home: false,
            auto_memory: AutoMemory::default(),
            skipped: None,
        };
        match open_root(&spec.dir, &home) {
            Ok(opened) => {
                root.home_relative = opened.home_relative;
                root.outside_home = opened.outside_home;
                root.auto_memory = auto_memory(&opened.canonical, managed);
                let room = limits.stores.saturating_sub(stores.len());
                match read_root(&opened.canonical, &home, &known, room, limits) {
                    Ok(found) => {
                        for store in found {
                            match store {
                                Found::Known(position) => {
                                    let ids = &mut stores[position].root_ids;
                                    if !ids.contains(&spec.root_id) {
                                        ids.push(spec.root_id.clone());
                                    }
                                }
                                Found::New(mut store) => {
                                    store.root_ids = vec![spec.root_id.clone()];
                                    known.insert(store.canonical_dir.clone(), stores.len());
                                    stores.push(store);
                                }
                            }
                        }
                    }
                    Err(reason) => root.skipped = Some(reason),
                }
            }
            Err((reason, outside_home)) => {
                root.outside_home = outside_home;
                root.skipped = Some(reason);
            }
        }
        roots.push(root);
    }
    Scan { roots, stores }
}

struct OpenedRoot {
    canonical: PathBuf,
    home_relative: Option<String>,
    outside_home: bool,
}

/// The real folder and its home-relative path, or why it is skipped (and
/// whether it is outside home). A folder that cannot be resolved sends no
/// path: its containment is unproven.
fn open_root(dir: &Path, home: &Path) -> Result<OpenedRoot, (SkipReason, bool)> {
    let canonical = dir
        .canonicalize()
        .map_err(|error| (io_reason(&error), !dir.starts_with(home)))?;
    let outside_home = !canonical.starts_with(home);
    let Ok(home_relative) = home_relative(&canonical, home) else {
        return Err((SkipReason::UnsupportedPath, outside_home));
    };
    let directory = File::open(&canonical).map_err(|error| (io_reason(&error), outside_home))?;
    if !directory.metadata().is_ok_and(|metadata| metadata.is_dir()) {
        return Err((SkipReason::UnsupportedPath, outside_home));
    }
    if !volume_is_local(&directory) {
        return Err((SkipReason::NotLocal, outside_home));
    }
    Ok(OpenedRoot {
        canonical,
        home_relative,
        outside_home,
    })
}

/// `~` or `~/...` for a path inside `home`; None outside it or when a part
/// of the path looks like an email address or a credential; Err for a path
/// the receiver cannot take (not UTF-8, not printable, too long).
fn home_relative(path: &Path, home: &Path) -> Result<Option<String>, ()> {
    let Ok(relative) = path.strip_prefix(home) else {
        return Ok(None);
    };
    let text = relative.to_str().ok_or(())?;
    let path = if text.is_empty() {
        "~".to_string()
    } else {
        format!("~/{text}")
    };
    if !plain_text(&path) || path.chars().count() > PATH_CHARS {
        return Err(());
    }
    let named = path
        .split(['/', ' '])
        .any(|part| email_shaped(part) || credential_prefix(part));
    Ok((!named).then_some(path))
}

fn io_reason(error: &std::io::Error) -> SkipReason {
    match error.kind() {
        std::io::ErrorKind::NotFound => SkipReason::Missing,
        std::io::ErrorKind::PermissionDenied => SkipReason::NotPermitted,
        _ => SkipReason::Unreadable,
    }
}

/// Gone between listing and reading, or a file where a folder was expected:
/// not part of the inventory, not a read failure.
fn vanished(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ENOTDIR)
}

fn volume_is_local(directory: &File) -> bool {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `stat` is a valid out pointer for one `statfs` and the
    // descriptor is open for the call.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `fstatfs` returned 0, so it filled `stat`.
    let stat = unsafe { stat.assume_init() };
    #[cfg(target_os = "macos")]
    let local = stat.f_flags & libc::MNT_LOCAL as u32 != 0;
    #[cfg(target_os = "linux")]
    let local = !matches!(
        stat.f_type as u64,
        0x6969 | 0xff534d42 | 0xfe534d42 | 0x65735546 | 0x517b
    );
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let local = false;
    local
}

enum Found {
    Known(usize),
    New(ScannedStore),
}

/// Lists `projects/*/memory` under one root, in name order. A listing or
/// read error, a listing bound, a store outside both the root and home, a
/// store on a non-local volume, or more than `room` new stores skips the
/// root whole, so its counts are never partial.
fn read_root(
    root: &Path,
    home: &Path,
    known: &BTreeMap<PathBuf, usize>,
    room: usize,
    limits: &Limits,
) -> Result<Vec<Found>, SkipReason> {
    let projects = root.join("projects");
    let entries = match fs::read_dir(&projects) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_reason(&error)),
    };
    let mut names: Vec<OsString> = Vec::new();
    for entry in entries {
        if names.len() >= limits.entries_per_folder {
            return Err(SkipReason::TooManyEntries);
        }
        names.push(entry.map_err(|error| io_reason(&error))?.file_name());
    }
    names.sort();
    let mut found = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut new_stores = 0usize;
    for name in names {
        let memory = projects.join(name).join("memory");
        match fs::metadata(&memory) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => continue,
            Err(error) if vanished(&error) => continue,
            Err(error) => return Err(io_reason(&error)),
        }
        let canonical = match memory.canonicalize() {
            Ok(canonical) => canonical,
            Err(error) if vanished(&error) => continue,
            Err(error) => return Err(io_reason(&error)),
        };
        if !seen.insert(canonical.clone()) {
            continue;
        }
        if let Some(&position) = known.get(&canonical) {
            found.push(Found::Known(position));
            continue;
        }
        if !canonical.starts_with(root) {
            if !canonical.starts_with(home) {
                return Err(SkipReason::UnsupportedPath);
            }
            let directory = File::open(&canonical).map_err(|error| io_reason(&error))?;
            if !volume_is_local(&directory) {
                return Err(SkipReason::NotLocal);
            }
        }
        let Some(store) = read_store(&canonical, limits)? else {
            continue;
        };
        new_stores += 1;
        if new_stores > room {
            return Err(SkipReason::TooManyStores);
        }
        found.push(Found::New(store));
    }
    Ok(found)
}

/// One store's counts: regular `*.md` files only (a linked note is neither
/// counted nor opened) and `MEMORY.md` counts; no note name is kept.
fn read_store(memory: &Path, limits: &Limits) -> Result<Option<ScannedStore>, SkipReason> {
    let entries = match fs::read_dir(memory) {
        Ok(entries) => entries,
        Err(error) if vanished(&error) => return Ok(None),
        Err(error) => return Err(io_reason(&error)),
    };
    let mut index: Option<(u64, Option<SystemTime>)> = None;
    let mut note_count = 0u64;
    let mut total_bytes = 0u64;
    let mut listed = 0usize;
    for entry in entries {
        listed += 1;
        if listed > limits.entries_per_folder {
            return Err(SkipReason::TooManyEntries);
        }
        let entry = entry.map_err(|error| io_reason(&error))?;
        let file_name = entry.file_name();
        let raw = file_name.as_encoded_bytes();
        if !raw.ends_with(b".md") {
            continue;
        }
        // `DirEntry::metadata` does not follow a link.
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if vanished(&error) => continue,
            Err(error) => return Err(io_reason(&error)),
        };
        if !metadata.is_file() {
            continue;
        }
        total_bytes += metadata.len();
        if raw == INDEX_FILE.as_bytes() {
            index = Some((metadata.len(), metadata.modified().ok()));
        } else {
            note_count += 1;
        }
    }
    if note_count == 0 && index.is_none() {
        return Ok(None);
    }
    let (index_row, _) = read_index(memory, index.map(|(bytes, _)| bytes), false);
    Ok(Some(ScannedStore {
        canonical_dir: memory.to_path_buf(),
        root_ids: Vec::new(),
        note_count,
        total_bytes,
        index_day: index.and_then(|(_, modified)| modified).map(utc_day),
        index: index_row,
    }))
}

struct Listed {
    name: String,
    bytes: u64,
    modified: Option<SystemTime>,
}

/// Names on: offers `take` one row per listable note of the store at
/// `memory`, in file name order, at most [`MAX_NOTE_ROWS_PER_STORE`]; a
/// note's head is read only when its row is offered, and the walk stops when
/// `take` returns false. Returns true when a counted note was left out for
/// its file name or the row cap (the store is then `notes_truncated`).
pub(super) fn for_each_note(
    memory: &Path,
    limits: &Limits,
    take: &mut dyn FnMut(NoteRow) -> bool,
) -> bool {
    let Ok(entries) = fs::read_dir(memory) else {
        return true;
    };
    let mut index_bytes = None;
    let mut notes: Vec<Listed> = Vec::new();
    let mut dropped = false;
    for (listed, entry) in entries.enumerate() {
        if listed >= limits.entries_per_folder {
            return true;
        }
        let Ok(entry) = entry else {
            return true;
        };
        let file_name = entry.file_name();
        let raw = file_name.as_encoded_bytes();
        if !raw.ends_with(b".md") {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        if raw == INDEX_FILE.as_bytes() {
            index_bytes = Some(metadata.len());
            continue;
        }
        match file_name.to_str().filter(|name| safe_file_name(name)) {
            Some(name) => notes.push(Listed {
                name: name.to_string(),
                bytes: metadata.len(),
                modified: metadata.modified().ok(),
            }),
            None => dropped = true,
        }
    }
    notes.sort_by(|left, right| left.name.cmp(&right.name));
    if notes.len() > MAX_NOTE_ROWS_PER_STORE {
        notes.truncate(MAX_NOTE_ROWS_PER_STORE);
        dropped = true;
    }
    let (_, linked) = read_index(memory, index_bytes, true);
    let mut head = vec![0u8; limits.head_bytes];
    for note in notes {
        let frontmatter = read_head(&memory.join(&note.name), &mut head)
            .map(|(len, whole)| parse_frontmatter(&head[..len], whole))
            .unwrap_or_default();
        let row = NoteRow {
            linked_from_index: linked.contains(note.name.as_str()),
            file: note.name,
            name: frontmatter.name,
            description: frontmatter.description,
            note_type: frontmatter.note_type,
            bytes: note.bytes,
            modified_day: note.modified.map(utc_day),
        };
        if !take(row) {
            break;
        }
    }
    dropped
}

/// `MEMORY.md` counts, and with `names` the `*.md` names it mentions. A cloud
/// placeholder, a link or a file over the measure's size is counted by size
/// only and never opened.
fn read_index(memory: &Path, bytes: Option<u64>, names: bool) -> (IndexRow, BTreeSet<String>) {
    let mut linked = BTreeSet::new();
    let Some(size) = bytes else {
        return (IndexRow::default(), linked);
    };
    let mut row = IndexRow {
        present: true,
        bytes: Some(size),
        ..IndexRow::default()
    };
    if size > MAX_FILE_BYTES as u64 {
        return (row, linked);
    }
    let Some(file) = open_regular(&memory.join(INDEX_FILE), false) else {
        return (row, linked);
    };
    let mut text = Vec::new();
    if file
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut text)
        .is_err()
    {
        return (row, linked);
    }
    if let Some(counts) = measure_bytes(&text, true, None) {
        row.bytes = counts.file_bytes;
        row.lines = counts.file_lines;
        row.chars_utf16 = counts.file_chars;
        row.loaded_lines = counts.loaded_lines;
        row.truncated_by_limit = counts.truncated_by_limit;
        row.limit_rule = Some(LIMIT_RULE);
    }
    if names {
        linked = mentioned_markdown_files(&String::from_utf8_lossy(&text));
    }
    (row, linked)
}

/// Opens a regular, downloaded file without blocking: the type and cloud
/// placeholder flag are checked before the open (opening a placeholder can
/// download it) and again on the open file (a FIFO or device swapped in is
/// refused). `follow` false refuses a link.
fn open_regular(path: &Path, follow: bool) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let before = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
    .ok()?;
    if !before.is_file() || dataless(&before) {
        return None;
    }
    let no_follow = if follow { 0 } else { libc::O_NOFOLLOW };
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | no_follow)
        .open(path)
        .ok()?;
    let opened = file.metadata().ok()?;
    (opened.is_file() && !dataless(&opened)).then_some(file)
}

/// Every `*.md` file name the index text mentions (link targets included).
fn mentioned_markdown_files(text: &str) -> BTreeSet<String> {
    let is_name_char = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
    text.split(|c: char| !is_name_char(c))
        .filter(|token| token.len() > 3 && token.ends_with(".md"))
        .map(|token| token.trim_start_matches('.').to_string())
        .collect()
}

/// The head's length, and whether it holds the whole file.
fn read_head(path: &Path, buffer: &mut [u8]) -> Option<(usize, bool)> {
    let mut file = open_regular(path, false)?;
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => return Some((filled, true)),
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some((filled, false))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Frontmatter {
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) note_type: Option<NoteType>,
}

/// Frontmatter that opens on the first line and closes on a complete `---`
/// line within `head` (`whole`: the head is the whole file, so its last line
/// needs no line ending). Every line in between must be blank, a comment, a
/// top-level `key: value` or `key:`, or an indented line after a top-level
/// key; anything else drops the whole block. Sent: top-level single-line
/// `name` and `description`, and `type` at top level or under `metadata:`.
pub(super) fn parse_frontmatter(head: &[u8], whole: bool) -> Frontmatter {
    let text = String::from_utf8_lossy(head);
    let mut lines: Vec<&str> = text.split('\n').collect();
    // The last piece has no line ending: only the end of the file closes it.
    if !whole {
        lines.pop();
    }
    let lines: Vec<&str> = lines
        .into_iter()
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    if lines.first() != Some(&"---") {
        return Frontmatter::default();
    }
    let Some(close) = lines.iter().skip(1).position(|line| *line == "---") else {
        return Frontmatter::default();
    };
    let block = &lines[1..=close];
    let indented = |line: &str| line.starts_with(' ') || line.starts_with('\t');
    let mut parent: Option<&str> = None;
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for (position, line) in block.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if indented(line) {
            let Some(key) = parent else {
                return Frontmatter::default();
            };
            if key == "metadata" {
                if let Some(("type", value)) = trimmed.split_once(':') {
                    fields.push(("metadata.type", value));
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Frontmatter::default();
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Frontmatter::default();
        }
        parent = Some(key);
        // A value continued on the next line is not a single-line value.
        let continued = block.get(position + 1).is_some_and(|next| indented(next));
        if !value.trim().is_empty() && continued {
            continue;
        }
        fields.push((key, value));
    }
    let mut frontmatter = Frontmatter::default();
    for (key, value) in fields {
        match key {
            "name" => frontmatter.name = scalar(value).and_then(|v| checked(&v, NAME_CHARS)),
            "description" => {
                frontmatter.description =
                    scalar(value).and_then(|v| checked(&v, DESCRIPTION_CHARS));
            }
            "type" => frontmatter.note_type = scalar(value).and_then(|v| NoteType::parse(&v)),
            "metadata.type" if frontmatter.note_type.is_none() => {
                frontmatter.note_type = scalar(value).and_then(|v| NoteType::parse(&v));
            }
            _ => {}
        }
    }
    frontmatter
}

/// A complete single-line YAML scalar without its quotes or trailing
/// comment. None for an empty value, a block scalar, a flow collection, an
/// anchor, alias or tag, an unterminated quote, or a double-quoted escape
/// other than `\"` and `\\`.
fn scalar(raw: &str) -> Option<String> {
    let value = raw.trim();
    let first = value.chars().next()?;
    if matches!(
        first,
        '|' | '>' | '[' | '{' | '&' | '*' | '!' | '%' | '@' | '`'
    ) {
        return None;
    }
    if first == '"' {
        let inner = value.strip_prefix('"')?.strip_suffix('"')?;
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next()? {
                    escaped @ ('"' | '\\') => out.push(escaped),
                    _ => return None,
                },
                '"' => return None,
                c => out.push(c),
            }
        }
        return Some(out);
    }
    if first == '\'' {
        let inner = value.strip_prefix('\'')?.strip_suffix('\'')?;
        if inner.replace("''", "").contains('\'') {
            return None;
        }
        return Some(inner.replace("''", "'"));
    }
    let value = match value.find(" #") {
        Some(comment) => value[..comment].trim_end(),
        None => value,
    };
    (!value.is_empty()).then(|| value.to_string())
}

/// The value cut to `max_chars`, or None when it holds a control or bidi
/// character, a path, a URL, an email address or a credential, or fails
/// `safe_text`. Checked before the cut.
pub(super) fn checked(value: &str, max_chars: usize) -> Option<String> {
    if !plain_text(value) || sensitive_text(value) {
        return None;
    }
    safe_text(value, max_chars)
}

/// A plain base name (no separator, not hidden) that passes the free-text
/// checks unchanged.
fn safe_file_name(name: &str) -> bool {
    name.len() <= FILE_NAME_BYTES
        && !name.contains(['/', '\\'])
        && !name.starts_with('.')
        && checked(name, FILE_NAME_BYTES).as_deref() == Some(name)
}

/// Whether a word of `value` looks like a path (`~/`, `/a/b`, `C:\`), a URL,
/// an email address or a credential.
pub(super) fn sensitive_text(value: &str) -> bool {
    value
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '<' | '>'))
        .map(|word| {
            word.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '[' | ']' | '.' | ':'))
        })
        .filter(|word| !word.is_empty())
        .any(|word| {
            path_shaped(word) || email_shaped(word) || credential_prefix(word) || opaque_token(word)
        })
}

fn path_shaped(word: &str) -> bool {
    let bytes = word.as_bytes();
    let drive = bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\');
    let rooted = word
        .strip_prefix('/')
        .is_some_and(|rest| rest.split('/').filter(|part| !part.is_empty()).count() >= 2);
    drive
        || rooted
        || word.starts_with("~/")
        || word.starts_with("~\\")
        || word.starts_with("\\\\")
        || word.contains("://")
}

fn email_shaped(word: &str) -> bool {
    let Some((local, domain)) = word.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain
            .split_once('.')
            .is_some_and(|(host, top)| !host.is_empty() && !top.is_empty())
}

/// Known credential shapes: provider key prefixes, AWS access key ids, JWTs
/// and PEM headers.
fn credential_prefix(word: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxa-",
        "xoxb-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "AIza",
        "ya29.",
        "npm_",
        "hf_",
    ];
    let aws = word.len() == 20
        && (word.starts_with("AKIA") || word.starts_with("ASIA"))
        && word
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    let jwt = word.starts_with("eyJ") && word.matches('.').count() >= 2 && word.len() >= 30;
    aws || jwt
        || word.starts_with("-----BEGIN")
        || (word.len() >= 20 && PREFIXES.iter().any(|prefix| word.starts_with(prefix)))
}

/// A long letters-and-digits run, as session titles check them: no word of
/// three or more letters, or a digit-bearing part over 16 characters.
fn opaque_token(word: &str) -> bool {
    let token = word
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='));
    if !token || word.len() < 24 || !word.bytes().any(|b| b.is_ascii_digit()) {
        return false;
    }
    let parts: Vec<&str> = word.split(['-', '_', '+', '/', '=']).collect();
    !parts
        .iter()
        .any(|part| part.len() >= 3 && part.bytes().all(|b| b.is_ascii_alphabetic()))
        || parts
            .iter()
            .any(|part| part.len() > 16 && part.bytes().any(|b| b.is_ascii_digit()))
}

pub(super) fn plain_text(value: &str) -> bool {
    !value.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    })
}

fn utc_day(time: SystemTime) -> String {
    let date = OffsetDateTime::from(time).date();
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

#[cfg(target_os = "macos")]
fn dataless(metadata: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_DATALESS: u32 = 0x4000_0000;
    metadata.st_flags() & SF_DATALESS != 0
}

#[cfg(not(target_os = "macos"))]
fn dataless(_metadata: &fs::Metadata) -> bool {
    false
}

/// `autoMemoryEnabled` from a settings file: Some(value) when it is a bool,
/// None when absent, Err when the file exists but cannot be read as JSON. A
/// settings file may be a link (dotfile managers link it): it is followed,
/// with the same file checks.
fn auto_memory_setting(path: &Path) -> Result<Option<bool>, ()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    }
    let file = open_regular(path, true).ok_or(())?;
    let mut bytes = Vec::new();
    file.take(SETTINGS_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > SETTINGS_MAX_BYTES {
        return Err(());
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    Ok(value.get("autoMemoryEnabled").and_then(|v| v.as_bool()))
}

/// Managed settings win over the folder's own `settings.json`; neither set
/// means Claude Code's default (on). An unreadable file means unknown.
fn auto_memory(root: &Path, managed: Result<Option<bool>, ()>) -> AutoMemory {
    let known = |enabled, source| AutoMemory {
        enabled: Some(enabled),
        source: Some(source),
    };
    match managed {
        Ok(Some(enabled)) => return known(enabled, AutoMemorySource::Managed),
        Ok(None) => {}
        Err(()) => return AutoMemory::default(),
    }
    match auto_memory_setting(&root.join("settings.json")) {
        Ok(Some(enabled)) => known(enabled, AutoMemorySource::UserSettings),
        Ok(None) => known(true, AutoMemorySource::Default),
        Err(()) => AutoMemory::default(),
    }
}

/// Claude Code's project folder name for `project` (every character other
/// than an ASCII letter or digit becomes `-`). None past Claude Code's
/// 200-character direct form, whose hashed suffix is not reproduced here.
pub(super) fn claude_project_folder(project: &Path) -> Option<String> {
    let text = project.to_str()?;
    let folder: String = text
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    (folder.len() <= 200).then_some(folder)
}

/// Stores of a scan keyed by canonical folder, for binding.
pub(super) fn store_positions(scan: &Scan) -> BTreeMap<&Path, usize> {
    scan.stores
        .iter()
        .enumerate()
        .map(|(position, store)| (store.canonical_dir.as_path(), position))
        .collect()
}
