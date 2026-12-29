//! Reads Claude Code auto memory folders (`<config folder>/projects/*/memory`)
//! under each registered config folder. Two steps: [`scan`] lists folders and
//! sizes and reads `MEMORY.md` counts (no note is opened); [`for_each_note`]
//! then lists one store's notes, while names are on, reading a bounded head of
//! each note for its frontmatter only while the caller still takes rows. No
//! network; note text is never kept.
//!
//! A memory folder reached through a symbolic link is read only when its real
//! folder is inside the config folder or home, and every folder must be on a
//! local volume (checked on the opened folder before its path is resolved).
//! Each admitted folder is remembered by device and inode: a later listing
//! or read finds the same folder there or skips the root as unreadable. Note
//! files and `MEMORY.md` are never read through a link; every file is opened
//! non-blocking and must be a regular, downloaded file.

use super::load_rule::{loaded_text, LOAD_RULE};
use super::wire::{
    AutoCompactRow, AutoMemory, AutoMemorySource, FolderFacts, IndexRow, NoteRow, NoteType,
    RootKind, RuntimeDefaultsRow, SkipReason, LIMIT_RULE, MAX_NOTE_ROWS_PER_STORE,
};
use crate::context_file_counts::{measure_bytes, MAX_FILE_BYTES};
use crate::context_footprint::safe_text;
use crate::snapshots::{
    claude_settings_chain, claude_settings_defaults_from_documents, ClaudeConfigDefaultsOutcome,
    ClaudeDefaultsView,
};
use crate::upload_policy::owner_names::in_path;
use ottto_protocol::is_safe_backend_text;
use serde_json::Value;
use std::cell::OnceCell;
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
pub(super) const NAME_CHARS: usize = 128;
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
    /// Claude Code's default folder keeps its config file in home
    /// (`~/.claude.json`); any other keeps it inside the folder.
    pub(super) config_in_home: bool,
    pub(super) unavailable: Option<SkipReason>,
}

/// A folder's device and inode, as admitted.
pub(super) type DirId = (u64, u64);

pub(super) struct ScannedRoot {
    /// The admitted real folder; None when it was not admitted.
    pub(super) canonical: Option<PathBuf>,
    /// Home-relative path of the real folder; None outside home, when the
    /// folder could not be resolved, or when the path fails the text check.
    pub(super) home_relative: Option<String>,
    pub(super) outside_home: bool,
    pub(super) auto_memory: AutoMemory,
    /// Only for a read root, with `auto_compact_on`.
    pub(super) auto_compact: Option<AutoCompactRow>,
    pub(super) runtime_defaults: Option<RuntimeDefaultsRow>,
    pub(super) last_session_day: Option<String>,
    pub(super) facts: FolderFacts,
    /// None when every populated store of the root was read.
    pub(super) skipped: Option<SkipReason>,
}

/// One populated memory folder: counts only, no note names.
pub(super) struct ScannedStore {
    pub(super) canonical_dir: PathBuf,
    /// The folder as admitted; the note listing reads it only while the
    /// path still holds this folder.
    pub(super) dir_id: DirId,
    pub(super) root_ids: Vec<String>,
    pub(super) note_count: u64,
    pub(super) total_bytes: u64,
    pub(super) index: IndexRow,
    /// Index modification day, sent only with names on.
    pub(super) index_day: Option<String>,
    /// When the store's count began: the note listing leaves out files
    /// created after it, so a note added between the count and the listing
    /// changes nothing.
    pub(super) counted_at: SystemTime,
}

pub(super) struct Scan {
    pub(super) t3_idle_compaction: Option<BTreeSet<&'static str>>,
    /// The real home folder, which note names and descriptions show as `~`.
    pub(super) home: PathBuf,
    /// One per spec, in spec order.
    pub(super) roots: Vec<ScannedRoot>,
    pub(super) stores: Vec<ScannedStore>,
}

/// Scans `specs` in order. A root whose new stores would pass the store cap
/// is skipped whole (`too_many_stores`); folders are read in name order, so
/// which stores are sent does not depend on listing order. `managed_settings`
/// is Claude Code's managed settings file (a parameter so tests need no
/// system path). With names on, a root inside home whose path cannot be sent
/// (unrenderable, or a part names the user) is skipped (`unsupported_path`):
/// its stores are absent, the rest of the Mac's inventory is sent.
/// `settings.local.json` and project folder times are read only with
/// `auto_compact_on`; each settings file is read at most once a scan.
pub(super) fn scan(
    specs: &[RootSpec],
    home: &Path,
    limits: &Limits,
    managed_settings: &Path,
    names_on: bool,
    auto_compact_on: bool,
    folders_on: bool,
) -> Scan {
    let managed = settings_document(managed_settings);
    let home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    let mut stores: Vec<ScannedStore> = Vec::new();
    let mut known: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let mut roots = Vec::with_capacity(specs.len());
    for spec in specs {
        let mut root = ScannedRoot {
            canonical: None,
            home_relative: None,
            outside_home: false,
            auto_memory: AutoMemory::default(),
            auto_compact: None,
            runtime_defaults: None,
            last_session_day: None,
            facts: FolderFacts::default(),
            skipped: None,
        };
        let opened = match spec.unavailable {
            Some(reason) => Err((reason, !spec.dir.starts_with(&home))),
            None => open_root(&spec.dir, &home),
        };
        match opened {
            Ok(opened) if names_on && !opened.outside_home && opened.home_relative.is_none() => {
                root.skipped = Some(SkipReason::UnsupportedPath);
            }
            Ok(opened) => {
                root.home_relative = opened.home_relative;
                root.outside_home = opened.outside_home;
                let settings_path = opened.canonical.join("settings.json");
                let read_settings = OnceCell::new();
                let settings = || read_settings.get_or_init(|| settings_document(&settings_path));
                root.auto_memory = auto_memory(settings, &managed);
                let room = limits.stores.saturating_sub(stores.len());
                // The root must still be the folder admitted once it is read.
                let read = read_root(
                    &opened.canonical,
                    &home,
                    &known,
                    room,
                    limits,
                    auto_compact_on,
                )
                .and_then(|found| {
                    same_dir(&opened.canonical, opened.id)
                        .then_some(found)
                        .ok_or(SkipReason::Unreadable)
                });
                match read {
                    Ok((found, modified)) => {
                        root.canonical = Some(opened.canonical.clone());
                        root.last_session_day = modified.and_then(utc_day);
                        if auto_compact_on {
                            (root.auto_compact, root.runtime_defaults) = folder_settings(
                                &opened.canonical,
                                settings(),
                                &managed,
                                managed_settings,
                            )
                            .unzip();
                        }
                        if folders_on {
                            let dir = &opened.canonical;
                            root.facts = FolderFacts {
                                claude_mode: read_settings.get().map(|user| {
                                    let docs = [&managed, user].map(|doc| {
                                        doc.as_ref().map(Option::as_ref).map_err(|_| ())
                                    });
                                    crate::instruction_inventory::mode_from_documents(docs)
                                }),
                                personal_skills: personal_count(
                                    &dir.join("skills"),
                                    limits,
                                    |entry| Some(entry.path().join("SKILL.md")),
                                ),
                                personal_agents: personal_count(
                                    &dir.join("agents"),
                                    limits,
                                    |entry| {
                                        entry
                                            .file_name()
                                            .as_encoded_bytes()
                                            .ends_with(b".md")
                                            .then(|| entry.path())
                                    },
                                ),
                            };
                        }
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
                                    stores.push(*store);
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
    Scan {
        t3_idle_compaction: crate::agent_configs::t3_settings::idle_compaction_modes(&home),
        home,
        roots,
        stores,
    }
}

struct OpenedRoot {
    canonical: PathBuf,
    id: DirId,
    home_relative: Option<String>,
    outside_home: bool,
}

/// The real folder and its home-relative path (None outside home or when it
/// cannot be sent), or why it is skipped (and whether it is outside home). A
/// folder that cannot be resolved sends no path: its containment is unproven.
fn open_root(dir: &Path, home: &Path) -> Result<OpenedRoot, (SkipReason, bool)> {
    // The volume first, on the opened folder; only then is the path resolved
    // (for a refused folder, only to tell whether it is outside home, and
    // never for one on another volume).
    let id = local_dir(dir).map_err(|reason| {
        let outside_home = match reason {
            SkipReason::NotLocal => !dir.starts_with(home),
            _ => dir
                .canonicalize()
                .map_or(!dir.starts_with(home), |real| !real.starts_with(home)),
        };
        (reason, outside_home)
    })?;
    let canonical = dir
        .canonicalize()
        .map_err(|error| (io_reason(&error), !dir.starts_with(home)))?;
    let outside_home = !canonical.starts_with(home);
    if !same_dir(&canonical, id) {
        return Err((SkipReason::Unreadable, outside_home));
    }
    let home_relative = home_relative(&canonical, home).ok().flatten();
    Ok(OpenedRoot {
        canonical,
        id,
        home_relative,
        outside_home,
    })
}

/// `~` or `~/...` for a path inside `home`; None outside it or when a part
/// of the path looks like an email address or a credential; Err for a path
/// the receiver cannot take (not UTF-8, not printable, too long).
fn home_relative(path: &Path, home: &Path) -> Result<Option<String>, ()> {
    checked_home_label(path, home, slot_folder)
}

pub(crate) fn checked_home_label(
    path: &Path,
    home: &Path,
    is_slot: impl Fn(&str) -> bool,
) -> Result<Option<String>, ()> {
    let Ok(relative) = path.strip_prefix(home) else {
        return Ok(None);
    };
    let text = relative.to_str().ok_or(())?;
    let path = if text.is_empty() {
        "~".to_string()
    } else {
        format!("~/{text}")
    };
    // The receiver's rule: no `..` segment, `\` counting as a separator.
    if !plain_text(&path)
        || path.chars().count() > PATH_CHARS
        || path.split(['/', '\\']).any(|segment| segment == "..")
    {
        return Err(());
    }
    let named = relative.components().any(|part| {
        let part = part.as_os_str().to_str().unwrap_or_default();
        part.split(' ').any(|word| {
            email_shaped(word)
                || credential_prefix(word)
                || crate::key_shapes::holds_key(word)
                || (opaque_token(word) && !is_slot(word))
        })
    }) || safe_text(&path, PATH_CHARS).as_deref() != Some(path.as_str());
    Ok((!named).then_some(path))
}

/// An Ottto account slot folder name (`claude_slot_` and 32 hex), which the
/// opaque-token check would otherwise withhold.
fn slot_folder(word: &str) -> bool {
    word.strip_prefix("claude_slot_").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The guard counts every directory entry, including ignored ones. Never
/// open a child or return the count of a prefix.
fn personal_count(
    path: &Path,
    limits: &Limits,
    candidate: impl Fn(fs::DirEntry) -> Option<PathBuf>,
) -> Option<usize> {
    if !fs::symlink_metadata(path).ok()?.is_dir() {
        return None;
    }
    let id = local_dir(path).ok()?;
    let mut count = 0;
    for (index, entry) in fs::read_dir(path).ok()?.enumerate() {
        if index >= limits.entries_per_folder {
            return None;
        }
        let Some(file) = candidate(entry.ok()?) else {
            continue;
        };
        // Follow linked entries, including linked skill folders, without
        // opening the target or retaining its name.
        match fs::metadata(file) {
            Ok(meta) => count += usize::from(meta.is_file()),
            Err(error) if vanished(&error) => continue,
            Err(_) => return None,
        }
    }
    same_dir(path, id).then_some(count)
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

/// Opens `dir` as a folder without blocking (a non-folder fails the open),
/// checks it is on a local volume and returns its device and inode.
fn local_dir(dir: &Path) -> Result<DirId, SkipReason> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(dir)
        .map_err(|error| match error.raw_os_error() {
            Some(libc::ENOTDIR) => SkipReason::UnsupportedPath,
            _ => io_reason(&error),
        })?;
    if !volume_is_local(&directory) {
        return Err(SkipReason::NotLocal);
    }
    let metadata = directory.metadata().map_err(|error| io_reason(&error))?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Whether `dir` still opens as the admitted folder (same device and inode,
/// still local). A folder swapped in after admission fails.
pub(super) fn same_dir(dir: &Path, admitted: DirId) -> bool {
    local_dir(dir).is_ok_and(|id| id == admitted)
}

pub(crate) fn volume_is_local(file: &File) -> bool {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `stat` is a valid out pointer for one `statfs` and the
    // descriptor is open for the call.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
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
    New(Box<ScannedStore>),
}

/// Lists `projects/*/memory` under one root, in name order. A listing or
/// read error, a listing bound, a store outside both the root and home, a
/// folder on a non-local volume, or more than `room` new stores skips the
/// root whole, so its counts are never partial. `MEMORY.md` is read only
/// for an admitted store. With `newest`, also the latest modification time of
/// a listed project folder (one stat per entry, none opened; a failed stat
/// leaves that entry out).
fn read_root(
    root: &Path,
    home: &Path,
    known: &BTreeMap<PathBuf, usize>,
    room: usize,
    limits: &Limits,
    newest: bool,
) -> Result<(Vec<Found>, Option<SystemTime>), SkipReason> {
    let projects = root.join("projects");
    let projects_id = match local_dir(&projects) {
        Ok(id) => id,
        Err(SkipReason::Missing) => return Ok((Vec::new(), None)),
        Err(reason) => return Err(reason),
    };
    let entries = fs::read_dir(&projects).map_err(|error| io_reason(&error))?;
    let mut names: Vec<OsString> = Vec::new();
    let mut modified: Option<SystemTime> = None;
    for entry in entries {
        if names.len() >= limits.entries_per_folder {
            return Err(SkipReason::TooManyEntries);
        }
        let entry = entry.map_err(|error| io_reason(&error))?;
        if newest {
            let metadata = entry.metadata().ok().filter(fs::Metadata::is_dir);
            modified = modified.max(metadata.and_then(|metadata| metadata.modified().ok()));
        }
        names.push(entry.file_name());
    }
    if !same_dir(&projects, projects_id) {
        return Err(SkipReason::Unreadable);
    }
    names.sort();
    let mut found = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut new_stores = 0usize;
    for name in names {
        let memory = projects.join(name).join("memory");
        // The volume first, on the opened folder (a file or nothing there is
        // not a store); only then is the path resolved.
        let id = match local_dir(&memory) {
            Ok(id) => id,
            Err(SkipReason::Missing | SkipReason::UnsupportedPath) => continue,
            Err(reason) => return Err(reason),
        };
        let canonical = match memory.canonicalize() {
            Ok(canonical) => canonical,
            Err(error) if vanished(&error) => continue,
            Err(error) => return Err(io_reason(&error)),
        };
        if !seen.insert(canonical.clone()) {
            continue;
        }
        // Containment is this root's own rule, also for a store another
        // root already admitted.
        if !canonical.starts_with(root) && !canonical.starts_with(home) {
            return Err(SkipReason::UnsupportedPath);
        }
        // The resolved path must hold the folder checked above.
        if !same_dir(&canonical, id) {
            return Err(SkipReason::Unreadable);
        }
        if let Some(&position) = known.get(&canonical) {
            found.push(Found::Known(position));
            continue;
        }
        let Some((mut store, index)) = read_store(&canonical, id, limits)? else {
            continue;
        };
        new_stores += 1;
        if new_stores > room {
            return Err(SkipReason::TooManyStores);
        }
        if let Some((bytes, modified)) = index {
            store.index = index_counts(&canonical, bytes)?;
            store.index_day = modified.and_then(utc_day);
        }
        if !same_dir(&canonical, id) {
            return Err(SkipReason::Unreadable);
        }
        found.push(Found::New(Box::new(store)));
    }
    // The listed names were read through this folder: it must still be the
    // one listed, or the stores may come from another tree.
    if !same_dir(&projects, projects_id) {
        return Err(SkipReason::Unreadable);
    }
    Ok((found, modified))
}

/// `MEMORY.md`'s size and modification time.
type IndexFile = (u64, Option<SystemTime>);

/// One store's counts: regular `*.md` files only (a linked note is neither
/// counted nor opened); no note name is kept. Also `MEMORY.md`'s size and
/// time, if it is a regular file.
fn read_store(
    memory: &Path,
    dir_id: DirId,
    limits: &Limits,
) -> Result<Option<(ScannedStore, Option<IndexFile>)>, SkipReason> {
    let counted_at = SystemTime::now();
    let entries = match fs::read_dir(memory) {
        Ok(entries) => entries,
        Err(error) if vanished(&error) => return Ok(None),
        Err(error) => return Err(io_reason(&error)),
    };
    let mut index: Option<IndexFile> = None;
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
    let store = ScannedStore {
        canonical_dir: memory.to_path_buf(),
        dir_id,
        root_ids: Vec::new(),
        note_count,
        total_bytes,
        index: IndexRow::default(),
        index_day: None,
        counted_at,
    };
    Ok(Some((store, index)))
}

/// `MEMORY.md` counts, as Claude Code loads the file where its load rule can
/// be followed ([`LOAD_RULE`]), else of the whole file. A cloud placeholder or a file over the measure's size
/// is counted by size only and never opened; a read refused or failed skips
/// the root.
fn index_counts(memory: &Path, size: u64) -> Result<IndexRow, SkipReason> {
    let mut row = IndexRow {
        present: true,
        bytes: Some(size),
        ..IndexRow::default()
    };
    if size > MAX_FILE_BYTES as u64 {
        return Ok(row);
    }
    let file = match open_regular(&memory.join(INDEX_FILE), false) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(row),
        Err(error) if vanished(&error) => return Ok(row),
        Err(error) => return Err(io_reason(&error)),
    };
    let mut text = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|error| io_reason(&error))?;
    let whole = (text.as_slice(), LIMIT_RULE);
    let loaded = (text.len() <= MAX_FILE_BYTES)
        .then(|| std::str::from_utf8(&text).ok().and_then(loaded_text))
        .flatten();
    let (counted, rule) = loaded
        .as_ref()
        .map_or(whole, |loaded| (loaded.as_bytes(), LOAD_RULE));
    if let Some(counts) = measure_bytes(counted, true, None) {
        row.bytes = Some(text.len() as u64);
        row.lines = counts.file_lines;
        row.chars_utf16 = counts.file_chars;
        row.loaded_lines = counts.loaded_lines;
        row.truncated_by_limit = counts.truncated_by_limit;
        row.limit_rule = Some(rule);
    }
    Ok(row)
}

/// One listed note; ordered by name so a bounded heap keeps the first ones.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Listed {
    name: String,
    bytes: u64,
    modified: Option<SystemTime>,
}

/// Names on: offers `take` one row per listable note of the admitted store
/// at `memory`, in file name order, at most [`MAX_NOTE_ROWS_PER_STORE`]; a
/// note's head is read only when its row is offered, and the walk stops when
/// `take` returns false. The path must still hold the admitted folder
/// (`dir_id`), before the listing, after it and before each note is read;
/// otherwise no further row is offered. Only the first names in order are
/// kept while listing. Returns true when a counted note was left out for its
/// file name, the row cap or a listing problem (the store is then
/// `notes_truncated`).
pub(super) fn for_each_note(
    memory: &Path,
    dir_id: DirId,
    limits: &Limits,
    counted_from: SystemTime,
    home: &Path,
    take: &mut dyn FnMut(NoteRow) -> bool,
) -> bool {
    if !same_dir(memory, dir_id) {
        return true;
    }
    let listed_at = SystemTime::now();
    let Ok(entries) = fs::read_dir(memory) else {
        return true;
    };
    let mut index_bytes = None;
    let mut first: std::collections::BinaryHeap<Listed> = std::collections::BinaryHeap::new();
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
        // Created after the count began: not one of the counted notes. A
        // birth time past the listing (a clock change) is not evidence.
        if metadata
            .created()
            .is_ok_and(|born| born > counted_from && born <= listed_at)
        {
            continue;
        }
        let Some(name) = file_name
            .to_str()
            .filter(|name| safe_file_name(name) && !in_path(name))
        else {
            dropped = true;
            continue;
        };
        if first.len() == MAX_NOTE_ROWS_PER_STORE {
            dropped = true;
            if first.peek().is_some_and(|last| last.name.as_str() < name) {
                continue;
            }
            first.pop();
        }
        first.push(Listed {
            name: name.to_string(),
            bytes: metadata.len(),
            modified: metadata.modified().ok(),
        });
    }
    let notes = first.into_sorted_vec();
    let linked = linked_names(memory, index_bytes, &notes);
    let mut head = vec![0u8; limits.head_bytes];
    for note in notes {
        if !same_dir(memory, dir_id) {
            return true;
        }
        let frontmatter = read_head(&memory.join(&note.name), &mut head)
            .map(|(len, whole)| parse_frontmatter(&head[..len], whole, home))
            .unwrap_or_default();
        let row = NoteRow {
            linked_from_index: linked.contains(note.name.as_str()),
            file: note.name,
            name: frontmatter.name,
            description: frontmatter.description,
            note_type: frontmatter.note_type,
            bytes: note.bytes,
            modified_day: note.modified.and_then(utc_day),
        };
        if !take(row) {
            break;
        }
    }
    dropped
}

/// The listed notes whose names `MEMORY.md` mentions (link targets
/// included); only those names are kept.
fn linked_names(memory: &Path, index_bytes: Option<u64>, notes: &[Listed]) -> BTreeSet<String> {
    let mut linked = BTreeSet::new();
    if index_bytes.is_none_or(|size| size > MAX_FILE_BYTES as u64) {
        return linked;
    }
    let Ok(Some(file)) = open_regular(&memory.join(INDEX_FILE), false) else {
        return linked;
    };
    let mut text = Vec::new();
    if file
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut text)
        .is_err()
    {
        return linked;
    }
    let listed: BTreeSet<&str> = notes.iter().map(|note| note.name.as_str()).collect();
    let is_name_char = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
    for token in String::from_utf8_lossy(&text).split(|c: char| !is_name_char(c)) {
        let token = token.trim_start_matches('.');
        if token.ends_with(".md") && listed.contains(token) {
            linked.insert(token.to_string());
        }
    }
    linked
}

/// Opens a regular, downloaded file on a local volume without blocking: the
/// type and cloud placeholder flag are checked before the open (opening a
/// placeholder can download it) and again on the open file (a FIFO or device
/// swapped in is refused). `follow` false refuses a link. Ok(None) for a file
/// left out on purpose; Err for a failed or refused read.
pub(crate) fn open_regular(path: &Path, follow: bool) -> std::io::Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let before = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }?;
    if !before.is_file() || dataless(&before) {
        return Ok(None);
    }
    let no_follow = if follow { 0 } else { libc::O_NOFOLLOW };
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | no_follow)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(error) => return Err(error),
    };
    let opened = file.metadata()?;
    Ok((opened.is_file() && !dataless(&opened) && volume_is_local(&file)).then_some(file))
}

/// The head's length, and whether it holds the whole file.
pub(super) fn read_head(path: &Path, buffer: &mut [u8]) -> Option<(usize, bool)> {
    let mut file = open_regular(path, false).ok().flatten()?;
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
/// An unquoted `description` may contain `: ` or end in a colon. Both texts
/// pass [`written_text`].
pub(super) fn parse_frontmatter(head: &[u8], whole: bool, home: &Path) -> Frontmatter {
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
        if !(value.is_empty() || value.starts_with([' ', '\t'])) {
            return Frontmatter::default();
        }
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
            "name" => {
                frontmatter.name =
                    scalar(value, false).and_then(|v| written_text(&v, NAME_CHARS, home));
            }
            "description" => {
                frontmatter.description =
                    scalar(value, true).and_then(|v| written_text(&v, DESCRIPTION_CHARS, home));
            }
            "type" => {
                frontmatter.note_type = scalar(value, false).and_then(|v| NoteType::parse(&v))
            }
            "metadata.type" if frontmatter.note_type.is_none() => {
                frontmatter.note_type = scalar(value, false).and_then(|v| NoteType::parse(&v));
            }
            _ => {}
        }
    }
    frontmatter
}

/// A complete single-line YAML scalar without its quotes or trailing
/// comment. None for an empty or comment-only value, a block scalar, a flow
/// collection, an anchor, alias or tag, an unterminated quote, text after a
/// closing quote other than a comment, or a double-quoted escape other than
/// `\"` and `\\`. Plain values reject `: ` and trailing colons unless allowed.
fn scalar(raw: &str, allow_plain_colons: bool) -> Option<String> {
    let value = raw.trim();
    let first = value.chars().next()?;
    if matches!(
        first,
        '#' | '|' | '>' | '[' | '{' | '&' | '*' | '!' | '%' | '@' | '`'
    ) {
        return None;
    }
    let after_quote = |rest: &str| {
        let rest = rest.trim_start();
        rest.is_empty() || rest.starts_with('#')
    };
    if first == '"' {
        let mut out = String::new();
        let mut chars = value[1..].char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '\\' => match chars.next()? {
                    (_, escaped @ ('"' | '\\')) => out.push(escaped),
                    _ => return None,
                },
                '"' => return after_quote(&value[1 + at + 1..]).then_some(out),
                c => out.push(c),
            }
        }
        return None;
    }
    if first == '\'' {
        let mut out = String::new();
        let mut chars = value[1..].char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            if c != '\'' {
                out.push(c);
            } else if chars.peek().is_some_and(|(_, next)| *next == '\'') {
                chars.next();
                out.push('\'');
            } else {
                return after_quote(&value[1 + at + 1..]).then_some(out);
            }
        }
        return None;
    }
    let value = match value.find(" #") {
        Some(comment) => value[..comment].trim_end(),
        None => value,
    };
    if !allow_plain_colons && (value.contains(": ") || value.ends_with(':')) {
        return None;
    }
    (!value.is_empty()).then(|| value.to_string())
}

/// A name or description a person wrote, cut to `max_chars`. Links, paths and
/// email addresses stay as written and this Mac's home folder reads `~`. None
/// when it holds a control or bidi character, a key or password, another home
/// folder, or fails `safe_text`. The key check runs before and after the cut.
pub(super) fn written_text(value: &str, max_chars: usize, home: &Path) -> Option<String> {
    if !plain_text(value) || secret_text(value) {
        return None;
    }
    // `safe_text` refuses the home folder of anyone else.
    safe_text(&home_as_tilde(value, home)?, max_chars).filter(|cut| !secret_text(cut))
}

/// `value` with every `home` written as `~`; None when one stands inside a
/// longer path, link or folder name.
fn home_as_tilde(value: &str, home: &Path) -> Option<String> {
    let home = home.to_str().filter(|home| home.len() > 1)?;
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find(home) {
        let (before, after) = (&rest[..at], &rest[at + home.len()..]);
        // A longer path or link before it.
        let inside = before
            .chars()
            .next_back()
            .or_else(|| out.chars().next_back())
            .is_some_and(|c| c.is_alphanumeric() || "/\\._-~%".contains(c));
        // A longer folder name, or the end of a sentence.
        let mut next = after.chars();
        let ends = match next.next() {
            None => true,
            Some('.') => next.next().is_none_or(char::is_whitespace),
            Some(c) => c.is_whitespace() || "/,;:)]}>\"'`".contains(c),
        };
        if inside || !ends {
            return None;
        }
        out.push_str(before);
        out.push('~');
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

/// Whether `value` holds a key or password, or a Claude Code project folder
/// name, which spells a home folder. In doubt it does.
fn secret_text(value: &str) -> bool {
    crate::key_shapes::holds_key(value)
        || encoded_sign(value)
        || value.split_whitespace().any(names_secret)
        || words(value).any(|word| {
            credential_prefix(word)
                || opaque_token(word)
                || word
                    .split(|c: char| !(c.is_ascii_alphanumeric() || "-_+.".contains(c)))
                    .any(|part| {
                        credential_prefix(part)
                            || part
                                .split('.')
                                .any(|run| project_folder(run) || opaque_token(run))
                    })
        })
}

/// A sign-in before an `@` (`scheme://name:password@host`,
/// `name:password@host`), or a value under a name used for keys.
fn names_secret(word: &str) -> bool {
    const KEY_NAMES: &[&str] = &[
        "token=",
        "sig=",
        "signature=",
        "key=",
        "secret=",
        "password=",
        "passwd=",
        "pwd=",
    ];
    let lowered = word.to_ascii_lowercase();
    word.split_once(':')
        .is_some_and(|(_, rest)| rest.contains(['@', '\u{FF20}', '\u{FE6B}']))
        || KEY_NAMES.iter().any(|name| lowered.contains(name))
}

/// A visible ASCII sign written as `%xx`, which would pass the other checks
/// unread. An encoded space or a letter of another script is not one.
fn encoded_sign(text: &str) -> bool {
    text.as_bytes().windows(3).any(|sign| {
        sign[0] == b'%'
            && std::str::from_utf8(&sign[1..])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .is_some_and(|byte| byte.is_ascii_graphic())
    })
}

/// The value cut to `max_chars`, or None when it holds a control or bidi
/// character, a path, a URL, an email address or a credential, or fails
/// `safe_text`. The sensitive-text check runs before and after the cut.
pub(super) fn checked(value: &str, max_chars: usize) -> Option<String> {
    if !plain_text(value) || sensitive_text(value) {
        return None;
    }
    safe_text(value, max_chars).filter(|cut| !sensitive_text(cut))
}

/// A plain base name (no separator, not hidden) that passes the free-text
/// checks unchanged.
fn safe_file_name(name: &str) -> bool {
    name.len() <= FILE_NAME_BYTES
        && !name.contains(['/', '\\'])
        && !name.starts_with('.')
        && checked(name, FILE_NAME_BYTES).as_deref() == Some(name)
}

/// Whether a word of `value` looks like a path (`~/`, `/a/b`, `C:\`, a
/// Claude Code `projects/<folder>` reference), a URL, an email address (also
/// with non-ASCII parts or a full-width `＠`) or a credential.
pub(super) fn sensitive_text(value: &str) -> bool {
    // Addresses are found in the whole value: a local part may end in a
    // sign the word split below cuts at (`jane=@example.com`).
    email_shaped(value)
        || crate::key_shapes::holds_key(value)
        || words(value).any(|word| {
            word.contains("://")
                || std::iter::once(word)
                    .chain(word.split(':').skip(1))
                    .any(path_shaped)
                || project_reference(word)
                || email_shaped(word)
                || credential_prefix(word)
                || opaque_token(word)
        })
}

/// The words of `value`, split on spaces and on punctuation that commonly
/// joins a key to a value.
fn words(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ',' | ';' | '(' | ')' | '<' | '>' | '=' | '|' | '{' | '}' | '*' | '`'
                )
        })
        .map(|word| word.trim_matches(|c: char| matches!(c, '"' | '\'' | '[' | ']' | '.' | ':')))
        .filter(|word| !word.is_empty())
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
    drive || rooted || word.starts_with("~/") || word.starts_with("~\\") || word.starts_with("\\\\")
}

/// A reference to Claude Code's project folders: `projects/<folder>` (any
/// separator, also after a `key:`), or a project folder name.
fn project_reference(word: &str) -> bool {
    let parts: Vec<&str> = word.split(['/', '\\', ':']).collect();
    parts.iter().any(|part| project_folder(part))
        || parts
            .windows(2)
            .any(|pair| pair[0].eq_ignore_ascii_case("projects") && !pair[1].is_empty())
}

/// A project folder name of Claude Code (`-Users-<name>-...`,
/// `-home-<name>-...`), which spells a project's full path.
fn project_folder(part: &str) -> bool {
    let mut segments = part.strip_prefix('-').unwrap_or_default().split('-');
    segments.next().is_some_and(|top| {
        ["Users", "home", "Volumes", "private", "root"]
            .iter()
            .any(|known| top.eq_ignore_ascii_case(known))
    }) && segments.next().is_some_and(|next| !next.is_empty())
}

/// An address anywhere in `text`, whatever surrounds it (`[a@b.com]`,
/// `a@b.com/notes`): an `@` (or a full-width or small `＠`) right after a
/// character an address can hold, then a domain. Any non-ASCII character
/// counts as an address character (letters of any script, combining marks);
/// the domain may also end at any non-ASCII sign (`“a@b.de”—`), and an
/// address under any such end counts. Ideographic and full-width dots count
/// as dots, so internationalized addresses
/// (`ü@exämple.de`, `用户@例子.中国`) are addresses too. A top-level part
/// with an ASCII digit or sign (`lodash@1.2.3`) is not an address, unless it
/// is an ASCII-encoded (`xn--`) one.
fn email_shaped(text: &str) -> bool {
    let at_sign = |c: char| matches!(c, '@' | '\u{FF20}' | '\u{FE6B}');
    let dot = |c: char| matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}');
    let wide = |c: char| !c.is_ascii() && !c.is_whitespace();
    let chars: Vec<char> = text.chars().collect();
    chars.iter().enumerate().any(|(at, &c)| {
        if !at_sign(c) {
            return false;
        }
        // RFC 5322 allows these signs in the local part.
        let local = chars[..at].last().is_some_and(|&c| {
            c.is_alphanumeric() || dot(c) || wide(c) || "!#$%&'*+-/=?^_`{|}~".contains(c)
        });
        let run: Vec<char> = chars[at + 1..]
            .iter()
            .copied()
            .take_while(|&c| c.is_alphanumeric() || dot(c) || wide(c) || c == '-')
            .collect();
        let address = |domain: &[char]| {
            let mut domain = domain;
            while domain.last().is_some_and(|&c| dot(c)) {
                domain = &domain[..domain.len() - 1];
            }
            let Some(last_dot) = domain.iter().rposition(|&c| dot(c)) else {
                return false;
            };
            let top: String = domain[last_dot + 1..].iter().collect();
            let encoded = top.len() > 4
                && top
                    .get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
                && top.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            let letters =
                top.chars().count() >= 2 && top.chars().all(|c| c.is_alphabetic() || wide(c));
            last_dot > 0 && (letters || encoded)
        };
        // The domain may end at the run's end or at any non-ASCII sign in it
        // (a closing `”`, a `—`, or a sign a label may hold, such as `·`):
        // an address under any of those ends is an address.
        let sign = |c: char| wide(c) && !c.is_alphanumeric();
        local
            && (0..=run.len())
                .filter(|&end| end == run.len() || sign(run[end]))
                .any(|end| address(&run[..end]))
    })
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

/// No control (Unicode Cc) or bidi control character, the receiver's rule.
/// Other format characters (the zero-width joiner inside an emoji) pass.
pub(crate) fn plain_text(value: &str) -> bool {
    !value.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    })
}

/// None for a time the calendar cannot hold (a corrupt timestamp).
fn utc_day(time: SystemTime) -> Option<String> {
    let date = match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => OffsetDateTime::UNIX_EPOCH.checked_add(after.try_into().ok()?),
        Err(before) => OffsetDateTime::UNIX_EPOCH.checked_sub(before.duration().try_into().ok()?),
    }?
    .date();
    Some(format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    ))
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

/// A settings file: None when nothing is at the path, Err when it cannot be
/// read as JSON (a dangling link included). A link (dotfile managers link it)
/// is followed, with the same file checks.
type Settings = Result<Option<Value>, ()>;

fn settings_document(path: &Path) -> Settings {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    }
    let file = open_regular(path, true).ok().flatten().ok_or(())?;
    let mut bytes = Vec::new();
    file.take(SETTINGS_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > SETTINGS_MAX_BYTES {
        return Err(());
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|_| ())
}

/// Managed settings win over the folder's own `settings.json`, which is read
/// only when they leave it open; neither set means Claude Code's default
/// (on). An unreadable file means unknown.
fn auto_memory<'a>(settings: impl FnOnce() -> &'a Settings, managed: &Settings) -> AutoMemory {
    let known = |enabled, source| AutoMemory {
        enabled: Some(enabled),
        source: Some(source),
    };
    let setting = |settings: &Settings| -> Result<Option<bool>, ()> {
        let document = settings.as_ref().map_err(|_| ())?.as_ref();
        Ok(document.and_then(|document| document.get("autoMemoryEnabled")?.as_bool()))
    };
    match setting(managed) {
        Ok(Some(enabled)) => return known(enabled, AutoMemorySource::Managed),
        Ok(None) => {}
        Err(()) => return AutoMemory::default(),
    }
    match setting(settings()) {
        Ok(Some(enabled)) => known(enabled, AutoMemorySource::UserSettings),
        Ok(None) => known(true, AutoMemorySource::Default),
        Err(()) => AutoMemory::default(),
    }
}

/// Resolve both rows from one settings chain, applying the status upload's
/// text check. Missing files leave nulls. A read error omits both rows.
fn folder_settings(
    root: &Path,
    settings: &Settings,
    managed: &Settings,
    managed_path: &Path,
) -> Option<(AutoCompactRow, RuntimeDefaultsRow)> {
    let [(user, _), (local, local_path), (managed_label, _)] =
        claude_settings_chain(root, managed_path);
    let local_settings = settings_document(&local_path);
    let documents = [
        (user, settings),
        (local, &local_settings),
        (managed_label, managed),
    ]
    .into_iter()
    .map(|(label, document)| Some((label, document.as_ref().ok()?.as_ref())))
    .collect::<Option<Vec<_>>>()?;
    let mut defaults =
        match claude_settings_defaults_from_documents(&documents, ClaudeDefaultsView::Inventory) {
            ClaudeConfigDefaultsOutcome::Configured(defaults) => *defaults,
            ClaudeConfigDefaultsOutcome::Unreadable => return Some(Default::default()),
        };
    let auto_compact = AutoCompactRow {
        window_tokens: defaults.auto_compact_tokens,
        window_tokens_by_model: defaults
            .auto_compact_tokens_by_model
            .into_iter()
            .filter(|(model, _)| is_safe_backend_text(model))
            .collect(),
        enabled: defaults.auto_compact_enabled,
        source: defaults
            .auto_compact_tokens
            .and(defaults.selector_sources.remove("auto_compact_tokens")),
    };
    defaults
        .reasoning_effort_by_model
        .retain(|model, effort| is_safe_backend_text(model) && is_safe_backend_text(effort));
    let runtime_defaults = RuntimeDefaultsRow {
        model: defaults.model.filter(|text| is_safe_backend_text(text)),
        reasoning_effort: defaults
            .reasoning_effort
            .filter(|text| is_safe_backend_text(text)),
        reasoning_effort_by_model: defaults.reasoning_effort_by_model,
        fast_mode_enabled: defaults.fast_mode_enabled,
        idle_compaction_enabled: defaults.idle_compaction_enabled,
        precompute_compaction_enabled: defaults.precompute_compaction_enabled,
    };
    Some((auto_compact, runtime_defaults))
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
