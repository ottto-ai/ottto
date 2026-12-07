//! Reads Claude Code auto memory folders (`<config folder>/projects/*/memory`)
//! under each registered config folder: directory listings, file sizes and
//! times, `MEMORY.md` counts and, while names are on, a bounded head of each
//! note for its frontmatter. No network; note text is never kept.

use super::wire::{
    AutoMemory, AutoMemorySource, IndexRow, NoteRow, NoteType, RootKind, SkipReason, LIMIT_RULE,
    MAX_NOTE_ROWS_PER_STORE,
};
use crate::context_file_counts::{measure_bytes, MAX_FILE_BYTES};
use crate::context_footprint::safe_text;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use time::OffsetDateTime;

/// Bounds approved by Ron on 2026-12-05.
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
    /// Home-relative path, or None outside home.
    pub(super) home_relative: Option<String>,
    pub(super) auto_memory: AutoMemory,
    /// None when every populated store of the root was read.
    pub(super) skipped: Option<SkipReason>,
}

pub(super) struct ScannedStore {
    pub(super) canonical_dir: PathBuf,
    pub(super) root_ids: Vec<String>,
    pub(super) note_count: u64,
    pub(super) total_bytes: u64,
    pub(super) index: IndexRow,
    /// Index modification day, sent only with names on.
    pub(super) index_day: Option<String>,
    /// Names on only: sorted by file, at most [`MAX_NOTE_ROWS_PER_STORE`].
    pub(super) notes: Vec<NoteRow>,
    /// Some notes are not listed (unsafe file name or the row cap).
    pub(super) rows_dropped: bool,
}

pub(super) struct Scan {
    /// One per spec, in spec order.
    pub(super) roots: Vec<ScannedRoot>,
    pub(super) stores: Vec<ScannedStore>,
}

/// Scans `specs` in order. `managed_settings` is Claude Code's managed
/// settings file (a parameter so tests need no system path).
pub(super) fn scan(
    specs: &[RootSpec],
    home: &Path,
    names_on: bool,
    limits: &Limits,
    managed_settings: &Path,
) -> Scan {
    let managed = auto_memory_setting(managed_settings);
    let home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    let mut stores: Vec<ScannedStore> = Vec::new();
    let mut roots = Vec::with_capacity(specs.len());
    for spec in specs {
        let mut root = ScannedRoot {
            home_relative: None,
            auto_memory: AutoMemory::default(),
            skipped: None,
        };
        match open_root(spec, &home) {
            Ok(home_relative) => {
                root.home_relative = home_relative;
                root.auto_memory = auto_memory(&spec.dir, managed);
                let mut found = Vec::new();
                match read_root(spec, names_on, limits, &mut found) {
                    Ok(()) => {
                        for store in found {
                            if let Some(existing) = stores
                                .iter_mut()
                                .find(|existing| existing.canonical_dir == store.canonical_dir)
                            {
                                existing.root_ids.push(spec.root_id.clone());
                            } else if stores.len() < limits.stores {
                                stores.push(store);
                            } else {
                                root.skipped = Some(SkipReason::TooManyStores);
                            }
                        }
                    }
                    Err(reason) => root.skipped = Some(reason),
                }
            }
            Err((home_relative, reason)) => {
                root.home_relative = home_relative;
                root.skipped = Some(reason);
            }
        }
        roots.push(root);
    }
    Scan { roots, stores }
}

/// The root's home-relative path (None outside home), or why it is skipped.
fn open_root(spec: &RootSpec, home: &Path) -> Result<Option<String>, (Option<String>, SkipReason)> {
    let lexical = home_relative(&spec.dir, home);
    let canonical = match spec.dir.canonicalize() {
        Ok(canonical) => canonical,
        Err(error) => return Err((lexical.unwrap_or(None), io_reason(&error))),
    };
    let home_relative = match home_relative(&canonical, home) {
        Ok(path) => path,
        Err(()) => return Err((None, SkipReason::UnsupportedPath)),
    };
    let directory = match File::open(&canonical) {
        Ok(directory) => directory,
        Err(error) => return Err((home_relative, io_reason(&error))),
    };
    if !volume_is_local(&directory) {
        return Err((home_relative, SkipReason::NotLocal));
    }
    Ok(home_relative)
}

/// `~` or `~/...` for a path inside `home`, None outside it, Err for a path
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
    Ok(Some(path))
}

fn io_reason(error: &std::io::Error) -> SkipReason {
    match error.kind() {
        std::io::ErrorKind::NotFound => SkipReason::Missing,
        std::io::ErrorKind::PermissionDenied => SkipReason::NotPermitted,
        _ => SkipReason::Unreadable,
    }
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

/// Lists `projects/*/memory` under one root. A root over a listing bound is
/// skipped whole, so its counts are never partial.
fn read_root(
    spec: &RootSpec,
    names_on: bool,
    limits: &Limits,
    found: &mut Vec<ScannedStore>,
) -> Result<(), SkipReason> {
    let projects = spec.dir.join("projects");
    let entries = match fs::read_dir(&projects) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_reason(&error)),
    };
    let mut listed = 0usize;
    for entry in entries {
        listed += 1;
        if listed > limits.entries_per_folder {
            return Err(SkipReason::TooManyEntries);
        }
        let entry = entry.map_err(|error| io_reason(&error))?;
        let memory = entry.path().join("memory");
        if !fs::metadata(&memory).is_ok_and(|metadata| metadata.is_dir()) {
            continue;
        }
        if let Some(store) = read_store(&memory, spec, names_on, limits)? {
            found.push(store);
        }
    }
    Ok(())
}

struct Listed {
    name: String,
    bytes: u64,
    modified: Option<SystemTime>,
    dataless: bool,
}

fn read_store(
    memory: &Path,
    spec: &RootSpec,
    names_on: bool,
    limits: &Limits,
) -> Result<Option<ScannedStore>, SkipReason> {
    let entries = fs::read_dir(memory).map_err(|error| io_reason(&error))?;
    let mut index: Option<Listed> = None;
    let mut notes: Vec<Listed> = Vec::new();
    let mut note_count = 0u64;
    let mut total_bytes = 0u64;
    let mut rows_dropped = false;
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
        let Ok(metadata) = fs::metadata(entry.path()) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        total_bytes += metadata.len();
        let item = |name: String| Listed {
            name,
            bytes: metadata.len(),
            modified: metadata.modified().ok(),
            dataless: dataless(&metadata),
        };
        if raw == INDEX_FILE.as_bytes() {
            index = Some(item(String::new()));
            continue;
        }
        note_count += 1;
        if !names_on {
            continue;
        }
        match file_name.to_str().filter(|name| safe_file_name(name)) {
            Some(name) => notes.push(item(name.to_string())),
            None => rows_dropped = true,
        }
    }
    if note_count == 0 && index.is_none() {
        return Ok(None);
    }
    let Ok(canonical_dir) = memory.canonicalize() else {
        return Ok(None);
    };
    let (index_row, linked) = read_index(memory, index.as_ref(), names_on);
    notes.sort_by(|left, right| left.name.cmp(&right.name));
    if notes.len() > MAX_NOTE_ROWS_PER_STORE {
        notes.truncate(MAX_NOTE_ROWS_PER_STORE);
        rows_dropped = true;
    }
    let mut head = vec![0u8; limits.head_bytes];
    let rows = notes
        .into_iter()
        .map(|note| {
            let frontmatter = if note.dataless {
                Frontmatter::default()
            } else {
                read_head(&memory.join(&note.name), &mut head)
                    .map(|len| parse_frontmatter(&head[..len]))
                    .unwrap_or_default()
            };
            NoteRow {
                linked_from_index: linked.contains(note.name.as_str()),
                file: note.name,
                name: frontmatter.name,
                description: frontmatter.description,
                note_type: frontmatter.note_type,
                bytes: note.bytes,
                modified_day: note.modified.map(utc_day),
            }
        })
        .collect();
    Ok(Some(ScannedStore {
        canonical_dir,
        root_ids: vec![spec.root_id.clone()],
        note_count,
        total_bytes,
        index_day: index.as_ref().and_then(|index| index.modified).map(utc_day),
        index: index_row,
        notes: rows,
        rows_dropped,
    }))
}

/// `MEMORY.md` counts, and with names on the `*.md` names it mentions. A
/// cloud placeholder is counted by size only and never opened.
fn read_index(
    memory: &Path,
    index: Option<&Listed>,
    names_on: bool,
) -> (IndexRow, BTreeSet<String>) {
    let mut linked = BTreeSet::new();
    let Some(index) = index else {
        return (IndexRow::default(), linked);
    };
    let mut row = IndexRow {
        present: true,
        bytes: Some(index.bytes),
        ..IndexRow::default()
    };
    if index.dataless || index.bytes > MAX_FILE_BYTES as u64 {
        return (row, linked);
    }
    let mut bytes = Vec::new();
    let read = File::open(memory.join(INDEX_FILE))
        .and_then(|file| file.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes));
    if read.is_err() {
        return (row, linked);
    }
    if let Some(counts) = measure_bytes(&bytes, true, None) {
        row.bytes = counts.file_bytes;
        row.lines = counts.file_lines;
        row.chars_utf16 = counts.file_chars;
        row.loaded_lines = counts.loaded_lines;
        row.truncated_by_limit = counts.truncated_by_limit;
        row.limit_rule = Some(LIMIT_RULE);
    }
    if names_on {
        linked = mentioned_markdown_files(&String::from_utf8_lossy(&bytes));
    }
    (row, linked)
}

/// Every `*.md` file name the index text mentions (link targets included).
fn mentioned_markdown_files(text: &str) -> BTreeSet<String> {
    let is_name_char = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
    text.split(|c: char| !is_name_char(c))
        .filter(|token| token.len() > 3 && token.ends_with(".md"))
        .map(|token| token.trim_start_matches('.').to_string())
        .collect()
}

fn read_head(path: &Path, buffer: &mut [u8]) -> Option<usize> {
    let mut file = File::open(path).ok()?;
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    Some(filled)
}

#[derive(Default)]
struct Frontmatter {
    name: Option<String>,
    description: Option<String>,
    note_type: Option<NoteType>,
}

/// Frontmatter closed within `head`: top-level single-line `name` and
/// `description`, and `type` at top level or under `metadata:`. A value that
/// continues on the next line, a block scalar or text failing the safety
/// check is not sent; the check runs before the cut.
fn parse_frontmatter(head: &[u8]) -> Frontmatter {
    let mut frontmatter = Frontmatter::default();
    let text = String::from_utf8_lossy(head);
    let mut lines = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    if lines.next() != Some("---") {
        return frontmatter;
    }
    let mut body: Vec<&str> = Vec::new();
    let mut closed = false;
    for line in lines {
        if line == "---" {
            closed = true;
            break;
        }
        body.push(line);
    }
    if !closed {
        return frontmatter;
    }
    let mut in_metadata = false;
    for (position, line) in body.iter().enumerate() {
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !indented {
            in_metadata = false;
        }
        let Some((key, value)) = line.trim_start().split_once(':') else {
            continue;
        };
        let continued = body
            .get(position + 1)
            .is_some_and(|next| next.starts_with(' ') || next.starts_with('\t'));
        if !indented {
            match key {
                "metadata" if value.trim().is_empty() => in_metadata = true,
                "name" if !continued => {
                    frontmatter.name = scalar(value).and_then(|v| checked(&v, NAME_CHARS));
                }
                "description" if !continued => {
                    frontmatter.description =
                        scalar(value).and_then(|v| checked(&v, DESCRIPTION_CHARS));
                }
                "type" if !continued => {
                    frontmatter.note_type = scalar(value).and_then(|v| NoteType::parse(&v));
                }
                _ => {}
            }
        } else if in_metadata && key.trim() == "type" && frontmatter.note_type.is_none() {
            frontmatter.note_type = scalar(value).and_then(|v| NoteType::parse(&v));
        }
    }
    frontmatter
}

/// A single-line YAML scalar without its quotes; None for a block scalar.
fn scalar(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() || value.starts_with('|') || value.starts_with('>') {
        return None;
    }
    if let Some(inner) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    {
        return Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"));
    }
    if let Some(inner) = value
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        return Some(inner.replace("''", "'"));
    }
    Some(value.to_string())
}

/// The value cut to `max_chars`, or None when it holds a control or bidi
/// character or fails `safe_text` (paths, auth headers, Ottto tokens).
fn checked(value: &str, max_chars: usize) -> Option<String> {
    if !plain_text(value) {
        return None;
    }
    safe_text(value, max_chars)
}

fn safe_file_name(name: &str) -> bool {
    name.len() <= FILE_NAME_BYTES
        && plain_text(name)
        && safe_text(name, FILE_NAME_BYTES).as_deref() == Some(name)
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
/// None when absent, Err when the file exists but cannot be read as JSON.
fn auto_memory_setting(path: &Path) -> Result<Option<bool>, ()> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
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
