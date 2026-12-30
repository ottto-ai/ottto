//! Lightweight, privacy-safe external scheduler correlation.
//!
//! Inventory is local-only and cached, with LaunchAgent membership checked on use.
//! Definitions are reduced to opaque ids, schedule constraints, provider hints, short prompt signatures,
//! and privacy-safe repository hashes. Raw plist/crontab/script text and paths
//! never enter a session fact.

#[cfg(any(target_os = "macos", test))]
mod detached;
#[cfg(any(target_os = "macos", test))]
mod live_owner;

use crate::context_footprint::resolve_repository_identity;
use crate::hex::sha256_lower as sha256_hex;
use crate::session_attribution::{normalize_template_material, opaque_hmac_id};
use crate::snapshots::SnapshotSource;
use plist::{Dictionary, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", test))]
use std::process::Command;
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

const INVENTORY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_LAUNCHD_FILES: usize = 256;
const MAX_LAUNCHD_FILE_BYTES: u64 = 128 * 1_024;
const MAX_WRAPPER_FILES_PER_REFRESH: usize = 32;
const MAX_WRAPPER_FILE_BYTES: u64 = 128 * 1_024;
const MAX_PROMPT_SIGNATURE_CHARS: usize = 96;
const MIN_PROMPT_SIGNATURE_CHARS: usize = 24;
#[cfg(target_os = "macos")]
const MAX_CRONTAB_BYTES: usize = 256 * 1_024;
#[cfg(any(target_os = "macos", all(test, unix)))]
const LOCAL_COMMAND_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg_attr(
    not(target_os = "macos"),
    allow(dead_code, reason = "only macOS builds read it")
)]
const LIVE_OWNER_WRITE_WINDOW: Duration = Duration::from_secs(10 * 60);

#[derive(Default)]
pub(crate) struct ExternalSchedulerInventory {
    definitions: Vec<ExternalSchedulerDefinition>,
    /// Process facts for live-owner proof, gathered at most once per scan.
    /// Each scan gets a fresh inventory value and so a fresh `live`.
    #[cfg(any(target_os = "macos", test))]
    live: Mutex<live_owner::LiveScan>,
    #[cfg(any(target_os = "macos", test))]
    listing: live_owner::JobListing,
}

#[derive(Clone)]
struct ExternalSchedulerDefinition {
    scheduler_kind: ExternalSchedulerKind,
    opaque_id: String,
    launchd_label: Option<String>,
    provider_source: Option<SnapshotSource>,
    prompt_signature: Option<String>,
    repository_hash: Option<String>,
    schedule: ScheduleConstraint,
}

/// Platform adapter discriminator. Future systemd, Windows Task Scheduler, and
/// CI adapters add a variant and inventory loader while reusing the same
/// evidence threshold and privacy-safe match output.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExternalSchedulerKind {
    Launchd,
    #[cfg(any(target_os = "macos", test))]
    Cron,
}

impl ExternalSchedulerKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Launchd => "launchd",
            #[cfg(any(target_os = "macos", test))]
            Self::Cron => "cron",
        }
    }
}

#[derive(Clone, Default)]
struct ScheduleConstraint {
    calendar: Vec<CalendarConstraint>,
    direct_prompt: Option<String>,
}

#[derive(Clone, Default)]
struct CalendarConstraint {
    minute: Option<u8>,
    hour: Option<u8>,
    weekday: Option<u8>,
    day: Option<u8>,
    month: Option<u8>,
}

#[derive(Clone)]
struct CachedDefinitionFile {
    size_bytes: u64,
    modified_unix_nanos: u128,
    definition: Option<ExternalSchedulerDefinition>,
}

struct CachedInventory {
    loaded_at: Instant,
    home: PathBuf,
    key_fingerprint: String,
    definitions: Vec<ExternalSchedulerDefinition>,
    launchd_stamp: LaunchdStamp,
    launchd_files: BTreeMap<PathBuf, CachedDefinitionFile>,
    crontab_digest: Option<String>,
    crontab_definitions: Vec<ExternalSchedulerDefinition>,
}

#[derive(PartialEq, Eq)]
struct LaunchdStamp {
    modified: [Option<SystemTime>; 2],
    paths: Box<[PathBuf]>,
}

impl LaunchdStamp {
    fn read(dirs: [&Path; 2]) -> Self {
        let modified = dirs.map(|dir| fs::metadata(dir).and_then(|data| data.modified()).ok());
        let mut paths = Vec::new();
        for dir in dirs {
            collect_plists(dir, &mut paths);
        }
        paths.sort();
        paths.dedup();
        paths.truncate(MAX_LAUNCHD_FILES);
        Self {
            modified,
            paths: paths.into_boxed_slice(),
        }
    }
}

pub(crate) struct ExternalSchedulerMatch<'a> {
    pub(crate) scheduler_kind: &'static str,
    pub(crate) schedule_definition_id: String,
    pub(crate) launchd_label: Option<&'a str>,
    pub(crate) evidence_kind: &'static str,
    pub(crate) evidence_strength: &'static str,
}

#[derive(Clone, Copy)]
pub(crate) struct ExternalSchedulerSession<'a> {
    pub(crate) source: SnapshotSource,
    pub(crate) normalized_template: Option<&'a str>,
    pub(crate) repository_hash: Option<&'a str>,
    pub(crate) source_started_at: Option<&'a str>,
    #[cfg(any(target_os = "macos", test))]
    pub(crate) source_session_id: &'a str,
    #[cfg(any(target_os = "macos", test))]
    pub(crate) transcript_path: &'a Path,
}

impl ExternalSchedulerInventory {
    pub(crate) fn cached(home: &Path, key: &[u8]) -> Self {
        static CACHE: OnceLock<Mutex<Option<CachedInventory>>> = OnceLock::new();
        Self::cached_with(
            home,
            key,
            CACHE.get_or_init(|| Mutex::new(None)),
            [
                &home.join("Library/LaunchAgents"),
                Path::new("/Library/LaunchAgents"),
            ],
            Instant::now(),
            refresh_crontab_inventory,
        )
    }

    fn cached_with(
        home: &Path,
        key: &[u8],
        cache: &Mutex<Option<CachedInventory>>,
        launchd_dirs: [&Path; 2],
        now: Instant,
        refresh_crontab: impl FnOnce(
            &[u8],
            Option<String>,
            Vec<ExternalSchedulerDefinition>,
        ) -> (Option<String>, Vec<ExternalSchedulerDefinition>),
    ) -> Self {
        let key_fingerprint = sha256_hex(key);
        let launchd_stamp = LaunchdStamp::read(launchd_dirs);
        let (previous_files, crontab_digest, crontab_definitions, fresh_since) = {
            let guard = cache.lock().ok();
            let previous = guard
                .as_deref()
                .and_then(Option::as_ref)
                .filter(|cached| cached.home == home && cached.key_fingerprint == key_fingerprint);
            let fresh_since = previous
                .map(|cached| cached.loaded_at)
                .filter(|loaded_at| now.duration_since(*loaded_at) < INVENTORY_TTL);
            if let Some(cached) = previous {
                if fresh_since.is_some() && cached.launchd_stamp == launchd_stamp {
                    return Self::from_definitions(cached.definitions.clone());
                }
                (
                    cached.launchd_files.clone(),
                    cached.crontab_digest.clone(),
                    cached.crontab_definitions.clone(),
                    fresh_since,
                )
            } else {
                (BTreeMap::new(), None, Vec::new(), None)
            }
        };

        let (mut definitions, launchd_files) =
            refresh_launchd_inventory(&launchd_stamp.paths, key, &previous_files);
        // A warm plist refresh keeps both the crontab and the daily deadline.
        let (crontab_digest, crontab_definitions) = if fresh_since.is_some() {
            (crontab_digest, crontab_definitions)
        } else {
            refresh_crontab(key, crontab_digest, crontab_definitions)
        };
        definitions.extend(crontab_definitions.clone());
        definitions.sort_by(|left, right| left.opaque_id.cmp(&right.opaque_id));
        definitions.dedup_by(|left, right| left.opaque_id == right.opaque_id);
        if let Ok(mut guard) = cache.lock() {
            *guard = Some(CachedInventory {
                loaded_at: fresh_since.unwrap_or(now),
                home: home.to_path_buf(),
                key_fingerprint,
                definitions: definitions.clone(),
                launchd_stamp,
                launchd_files,
                crontab_digest,
                crontab_definitions,
            });
        }
        Self::from_definitions(definitions)
    }

    fn from_definitions(definitions: Vec<ExternalSchedulerDefinition>) -> Self {
        Self {
            definitions,
            #[cfg(any(target_os = "macos", test))]
            live: Mutex::default(),
            #[cfg(any(target_os = "macos", test))]
            listing: live_owner::JobListing::default(),
        }
    }

    pub(crate) fn correlate(
        &self,
        session: ExternalSchedulerSession<'_>,
        headless: bool,
    ) -> Option<ExternalSchedulerMatch<'_>> {
        let matched = self
            .correlate_with_live_labels(session, &live_launchd_labels(self, &session, headless));
        #[cfg(target_os = "macos")]
        if matched.is_some() {
            self.live_scan().counts.matched += 1;
        }
        matched
    }

    fn correlate_with_live_labels(
        &self,
        session: ExternalSchedulerSession<'_>,
        live_labels: &BTreeSet<String>,
    ) -> Option<ExternalSchedulerMatch<'_>> {
        let started_at = session
            .source_started_at
            .and_then(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
            .map(local_schedule_time);
        let mut best: Option<(&ExternalSchedulerDefinition, u8, bool)> = None;
        let mut ambiguous = false;

        for definition in &self.definitions {
            let provider_matches = definition
                .provider_source
                .map(|source| source == session.source)
                .unwrap_or(false);
            let prompt_matches = definition
                .prompt_signature
                .as_deref()
                .zip(session.normalized_template)
                .map(|(signature, template)| {
                    signature.chars().count() >= MIN_PROMPT_SIGNATURE_CHARS
                        && template.contains(signature)
                })
                .unwrap_or(false);
            let repository_matches = definition
                .repository_hash
                .as_deref()
                .zip(session.repository_hash)
                .map(|(left, right)| left == right)
                .unwrap_or(false);
            let time_matches = started_at
                .map(|value| definition.schedule.matches(value))
                .unwrap_or(false);
            let live_matches = definition
                .launchd_label
                .as_ref()
                .is_some_and(|label| live_labels.len() == 1 && live_labels.contains(label));

            // A live job PID tied to the transcript is direct evidence, but
            // still requires one definition/session correlation signal.
            let live_qualified =
                live_matches && (provider_matches || prompt_matches || repository_matches);
            // Static evidence requires a schedule-time match plus every
            // available identity dimension. An interval alone has no phase
            // anchor and never passes.
            let static_signal_count = u8::from(provider_matches)
                + u8::from(prompt_matches)
                + u8::from(repository_matches);
            // Only calendar/cron constraints anchor a wall-clock start.
            // launchd StartInterval has no stable phase and cannot qualify
            // without live PID evidence. Static correlation also requires the
            // prompt signature, provider, and repository; any two plus a
            // coincident time can still describe a manual session.
            let calendar_prompt_matches = session.source == SnapshotSource::ClaudeCode
                && definition
                    .schedule
                    .direct_prompt
                    .as_deref()
                    .is_some_and(|prompt| Some(prompt) == session.normalized_template);
            let static_qualified = time_matches
                && !definition.schedule.calendar.is_empty()
                && (prompt_matches || calendar_prompt_matches)
                && provider_matches
                && repository_matches;
            if !live_qualified && !static_qualified {
                continue;
            }
            let score = if live_qualified {
                100 + static_signal_count
            } else {
                // Every qualifying calendar definition has all three signals.
                13
            };
            match best {
                None => {
                    best = Some((definition, score, live_qualified));
                    ambiguous = false;
                }
                Some((_, current_score, _)) if score > current_score => {
                    best = Some((definition, score, live_qualified));
                    ambiguous = false;
                }
                Some((current, current_score, _))
                    if score == current_score && current.opaque_id != definition.opaque_id =>
                {
                    ambiguous = true;
                }
                _ => {}
            }
        }

        let (definition, _, live) = (!ambiguous).then_some(best).flatten()?;
        Some(ExternalSchedulerMatch {
            scheduler_kind: definition.scheduler_kind.as_str(),
            schedule_definition_id: definition.opaque_id.clone(),
            launchd_label: definition.launchd_label.as_deref(),
            evidence_kind: if live {
                "live_process"
            } else {
                "scheduler_inventory"
            },
            evidence_strength: if live { "direct" } else { "corroborated" },
        })
    }

    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "only macOS builds call it")
    )]
    fn candidate_launchd_labels(&self, session: &ExternalSchedulerSession<'_>) -> Vec<&str> {
        self.definitions
            .iter()
            .filter(|definition| definition.scheduler_kind == ExternalSchedulerKind::Launchd)
            .filter(|definition| {
                let prompt_matches = definition
                    .prompt_signature
                    .as_deref()
                    .zip(session.normalized_template)
                    .map(|(signature, template)| template.contains(signature))
                    .unwrap_or(false);
                let repository_matches = definition
                    .repository_hash
                    .as_deref()
                    .zip(session.repository_hash)
                    .map(|(left, right)| left == right)
                    .unwrap_or(false);
                prompt_matches || repository_matches
            })
            .filter_map(|definition| definition.launchd_label.as_deref())
            .collect()
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn scan_counts(&self) -> SchedulerScanCounts {
        self.live_scan().counts
    }

    #[cfg(any(target_os = "macos", test))]
    fn live_scan(&self) -> std::sync::MutexGuard<'_, live_owner::LiveScan> {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SchedulerScanCounts {
    pub(crate) checks: usize,
    pub(crate) list: usize,
    pub(crate) print: usize,
    pub(crate) print_micros: u128,
    pub(crate) running: usize,
    pub(crate) walk_procs: usize,
    pub(crate) walk_paths_peak: usize,
    pub(crate) walk_incomplete: usize,
    pub(crate) ambiguous: usize,
    pub(crate) live_micros: u128,
    pub(crate) matched: usize,
}

crate::heap_layout_bound::fields!(SchedulerScanCounts; checks, list, print, print_micros, running, walk_procs, walk_paths_peak, walk_incomplete, ambiguous, live_micros, matched);

fn refresh_launchd_inventory(
    paths: &[PathBuf],
    key: &[u8],
    previous: &BTreeMap<PathBuf, CachedDefinitionFile>,
) -> (
    Vec<ExternalSchedulerDefinition>,
    BTreeMap<PathBuf, CachedDefinitionFile>,
) {
    let mut definitions = Vec::new();
    let mut files = BTreeMap::new();
    let mut wrapper_budget = MAX_WRAPPER_FILES_PER_REFRESH;
    for path in paths {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            continue;
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_LAUNCHD_FILE_BYTES
        {
            continue;
        }
        let modified_unix_nanos = metadata
            .modified()
            .ok()
            .and_then(|value| value.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|value| value.as_nanos())
            .unwrap_or_default();
        let definition = previous
            .get(path)
            .filter(|cached| {
                cached.size_bytes == metadata.len()
                    && cached.modified_unix_nanos == modified_unix_nanos
            })
            .map(|cached| cached.definition.clone())
            .unwrap_or_else(|| parse_launchd_definition(path, key, &mut wrapper_budget));
        if let Some(definition) = definition.as_ref() {
            definitions.push(definition.clone());
        }
        files.insert(
            path.clone(),
            CachedDefinitionFile {
                size_bytes: metadata.len(),
                modified_unix_nanos,
                definition,
            },
        );
    }
    (definitions, files)
}

fn collect_plists(root: &Path, paths: &mut Vec<PathBuf>) -> bool {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
    };
    let mut complete = true;
    paths.extend(
        entries
            .inspect(|entry| complete &= entry.is_ok())
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("plist")),
    );
    complete
}

fn launchd_id<'a>(root: &'a Dictionary, key: &[u8]) -> Option<(&'a str, String)> {
    let label = root.get("Label")?.as_string()?.trim();
    if label.is_empty() || label.len() > 256 {
        return None;
    }
    let id = opaque_hmac_id(key, "external_schedule_definition", label)?;
    Some((label, id))
}

/// Read just the declared timers. An unseen file could duplicate a wanted label.
pub(crate) fn matched_timers(
    dirs: [&Path; 2],
    key: &[u8],
    wanted: &BTreeSet<String>,
    seen_at: &str,
) -> Option<Vec<serde_json::Value>> {
    use std::os::unix::fs::MetadataExt;
    let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec());
    let mut paths = Vec::new();
    let mut stamps = Vec::new();
    for dir in dirs {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => stamps.push((dir, Some(stamp(&meta)))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => stamps.push((dir, None)),
            _ => return None,
        }
        if !collect_plists(dir, &mut paths) || paths.len() > MAX_LAUNCHD_FILES {
            return None;
        }
    }
    let mut found = BTreeMap::new();
    let mut bytes = Vec::new();
    for path in &paths {
        let file = crate::context_footprint::open_regular(path, false).ok()??;
        let meta = file.metadata().ok()?;
        if meta.len() > MAX_LAUNCHD_FILE_BYTES {
            return None;
        }
        bytes.resize(meta.len() as usize, 0);
        stamps.push((path, Some(stamp(&meta))));
        (&file).read_exact(&mut bytes).ok()?;
        let plist = Value::from_reader(std::io::Cursor::new(&bytes)).ok()?;
        let root = plist.as_dictionary()?;
        // A file without a usable `Label` names no job, so it cannot be a duplicate.
        let Some((_, id)) = launchd_id(root, key) else {
            continue;
        };
        if let Some(id) = wanted.get(&id) {
            found
                .entry(id)
                .and_modify(|row| *row = None)
                .or_insert_with(|| {
                    let timer = declared_timer(root)?;
                    Some(serde_json::json!({
                        "schedule_definition_id":id, "schedule":timer, "seen_at":seen_at
                    }))
                });
        }
    }
    for (path, before) in stamps {
        match fs::symlink_metadata(path) {
            Ok(meta) if Some(stamp(&meta)) == before => {}
            Err(e) if before.is_none() && e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    Some(found.into_values().flatten().collect())
}

fn parse_launchd_definition(
    path: &Path,
    key: &[u8],
    wrapper_budget: &mut usize,
) -> Option<ExternalSchedulerDefinition> {
    let value = Value::from_file(path).ok()?;
    let root = value.as_dictionary()?;
    let (label, opaque_id) = launchd_id(root, key)?;
    let arguments = launchd_arguments(root);
    let mut command_material = arguments.join(" ");
    let mut referenced_path = referenced_local_file(&arguments);
    if let Some(wrapper_path) = referenced_path.as_deref() {
        if *wrapper_budget > 0 {
            if let Some(wrapper) = read_bounded_text(wrapper_path, MAX_WRAPPER_FILE_BYTES) {
                command_material.push('\n');
                command_material.push_str(&wrapper);
                *wrapper_budget -= 1;
            }
        }
    }
    let (provider_source, prompt_signature) = provider_and_prompt_signature(&command_material);
    let workspace_path = root
        .get("WorkingDirectory")
        .and_then(Value::as_string)
        .map(PathBuf::from)
        .or_else(|| {
            referenced_path
                .take()
                .and_then(|value| value.parent().map(Path::to_path_buf))
        });
    let repository_hash = workspace_path
        .as_deref()
        .and_then(|workspace| resolve_repository_identity(workspace, false).repository_hash);
    let mut schedule = launchd_schedule(root).0;
    if !schedule.calendar.is_empty() {
        schedule.direct_prompt = direct_calendar_prompt(root);
    }
    Some(ExternalSchedulerDefinition {
        scheduler_kind: ExternalSchedulerKind::Launchd,
        opaque_id,
        launchd_label: Some(label.to_string()),
        provider_source,
        prompt_signature,
        repository_hash,
        schedule,
    })
}

fn launchd_arguments(root: &Dictionary) -> Vec<String> {
    let mut values = Vec::new();
    if let Some(program) = root.get("Program").and_then(Value::as_string) {
        values.push(program.chars().take(4096).collect());
    }
    if let Some(arguments) = root.get("ProgramArguments").and_then(Value::as_array) {
        values.extend(
            arguments
                .iter()
                .filter_map(Value::as_string)
                .take(64)
                .map(|value| value.chars().take(4096).collect()),
        );
    }
    values
}

fn referenced_local_file(arguments: &[String]) -> Option<PathBuf> {
    let candidates = arguments
        .iter()
        // The first value is the launch executable itself. Inspect only an
        // explicitly referenced wrapper/config argument, never /bin/sh or the
        // provider binary.
        .skip(1)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.is_file())
        .collect::<Vec<_>>();
    candidates
        .iter()
        .rev()
        .find(|path| {
            matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("sh" | "bash" | "zsh" | "py" | "js" | "ts" | "rb" | "pl")
            )
        })
        .cloned()
        .or_else(|| {
            candidates
                .into_iter()
                .rev()
                .find(|path| !matches!(path.to_str(), Some("/bin/sh" | "/bin/bash" | "/bin/zsh")))
        })
}

/// Keep permissive matching independent of whether the timer is safe to display.
fn launchd_schedule(root: &Dictionary) -> (ScheduleConstraint, bool) {
    let mut schedule = ScheduleConstraint::default();
    let mut valid = true;
    if let Some(value) = root.get("StartCalendarInterval") {
        let values = value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice);
        valid = !values.is_empty();
        for value in values {
            let Some(dict) = value.as_dictionary() else {
                valid = false;
                continue;
            };
            let c = calendar_from_dictionary(dict);
            let fields = [c.minute, c.hour, c.day, c.month, c.weekday];
            valid &= fields.into_iter().flatten().count() == dict.len();
            schedule.calendar.push(c);
        }
    }
    (schedule, valid)
}

fn declared_timer(root: &Dictionary) -> Option<serde_json::Value> {
    let (schedule, valid) = launchd_schedule(root);
    let interval = match root.get("StartInterval") {
        Some(v) => Some(u32::try_from(value_integer(v)?).ok()?),
        None => None,
    };
    if !valid || interval == Some(0) || (interval.is_none() && schedule.calendar.is_empty()) {
        return None;
    }
    let calendar: Vec<_> = schedule
        .calendar
        .iter()
        .map(|c| {
            [c.minute, c.hour, c.day, c.month, c.weekday.map(|w| w % 7)]
                .map(|field| field.map_or_else(|| "*".to_owned(), |n| n.to_string()))
                .join(" ")
        })
        .collect();
    Some(serde_json::json!({"kind":"launchd", "interval_seconds":interval, "calendar":calendar}))
}

/// In direct argv the prompt ends before the model option. For short prompts
/// the joined command signature includes that option. Keep the exact normalized
/// prompt for calendar corroboration only, leaving live candidates unchanged.
fn direct_calendar_prompt(root: &Dictionary) -> Option<String> {
    let [program, print, prompt, option, model] =
        root.get("ProgramArguments")?.as_array()?.as_slice()
    else {
        return None;
    };
    let prompt = prompt.as_string()?;
    if root.contains_key("Program")
        || Path::new(program.as_string()?).file_name()? != "claude"
        || !matches!(print.as_string()?, "-p" | "--print")
        || prompt.trim_start().starts_with('-')
        || option.as_string()? != "--model"
        || model.as_string()?.trim().is_empty()
    {
        return None;
    }
    normalize_template_material(prompt).filter(|value| {
        (MIN_PROMPT_SIGNATURE_CHARS..MAX_PROMPT_SIGNATURE_CHARS).contains(&value.chars().count())
    })
}

fn calendar_from_dictionary(value: &Dictionary) -> CalendarConstraint {
    CalendarConstraint {
        minute: bounded_calendar_value(value, "Minute", 0, 59),
        hour: bounded_calendar_value(value, "Hour", 0, 23),
        weekday: bounded_calendar_value(value, "Weekday", 0, 7),
        day: bounded_calendar_value(value, "Day", 1, 31),
        month: bounded_calendar_value(value, "Month", 1, 12),
    }
}

fn bounded_calendar_value(value: &Dictionary, key: &str, minimum: i64, maximum: i64) -> Option<u8> {
    let parsed = value.get(key).and_then(value_integer)?;
    (minimum..=maximum)
        .contains(&parsed)
        .then_some(parsed as u8)
}

fn value_integer(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(value) => value.as_signed(),
        _ => None,
    }
}

fn refresh_crontab_inventory(
    key: &[u8],
    previous_digest: Option<String>,
    previous_definitions: Vec<ExternalSchedulerDefinition>,
) -> (Option<String>, Vec<ExternalSchedulerDefinition>) {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = key;
        // Return from this cfg branch before the macOS-only block.
        #[allow(clippy::needless_return, reason = "exits before the macOS-only block")]
        return (previous_digest, previous_definitions);
    }
    #[cfg(target_os = "macos")]
    {
        let Some(raw) = read_user_crontab() else {
            return (None, Vec::new());
        };
        let digest = sha256_hex(raw.as_bytes());
        if previous_digest.as_deref() == Some(&digest) {
            return (Some(digest), previous_definitions);
        }
        let definitions = parse_crontab(&raw, key);
        (Some(digest), definitions)
    }
}

#[cfg(target_os = "macos")]
fn read_user_crontab() -> Option<String> {
    bounded_command_stdout("/usr/bin/crontab", &["-l"], MAX_CRONTAB_BYTES)
        .and_then(|value| String::from_utf8(value).ok())
}

#[cfg(any(target_os = "macos", test))]
fn parse_crontab(raw: &str, key: &[u8]) -> Vec<ExternalSchedulerDefinition> {
    raw.lines()
        .filter_map(|line| parse_crontab_line(line, key))
        .take(256)
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn parse_crontab_line(line: &str, key: &[u8]) -> Option<ExternalSchedulerDefinition> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.contains('=') && !trimmed.contains(' ')
    {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let minute = cron_single_value(parts.next()?, 0, 59)?;
    let hour = cron_single_value(parts.next()?, 0, 23)?;
    let day = cron_single_value(parts.next()?, 1, 31)?;
    let month = cron_single_value(parts.next()?, 1, 12)?;
    let weekday = cron_single_value(parts.next()?, 0, 7)?;
    let command = parts.collect::<Vec<_>>().join(" ");
    if command.is_empty() {
        return None;
    }
    let (provider_source, prompt_signature) = provider_and_prompt_signature(&command);
    let repository_hash = command_working_directory(&command)
        .as_deref()
        .and_then(|workspace| resolve_repository_identity(workspace, false).repository_hash);
    let opaque_id = opaque_hmac_id(key, "external_schedule_definition", trimmed)?;
    Some(ExternalSchedulerDefinition {
        scheduler_kind: ExternalSchedulerKind::Cron,
        opaque_id,
        launchd_label: None,
        provider_source,
        prompt_signature,
        repository_hash,
        schedule: ScheduleConstraint {
            calendar: vec![CalendarConstraint {
                minute,
                hour,
                weekday,
                day,
                month,
            }],
            direct_prompt: None,
        },
    })
}

#[cfg(any(target_os = "macos", test))]
fn cron_single_value(raw: &str, minimum: u8, maximum: u8) -> Option<Option<u8>> {
    if raw == "*" {
        return Some(None);
    }
    let parsed = raw.parse::<u8>().ok()?;
    (minimum..=maximum)
        .contains(&parsed)
        .then_some(Some(parsed))
}

#[cfg(any(target_os = "macos", test))]
fn command_working_directory(command: &str) -> Option<PathBuf> {
    let after_cd = command.split_once("cd ")?.1;
    let value = after_cd
        .split([';', '&'])
        .next()?
        .trim()
        .trim_matches(['\'', '"']);
    let path = PathBuf::from(value);
    path.is_absolute().then_some(path)
}

fn provider_and_prompt_signature(
    command_material: &str,
) -> (Option<SnapshotSource>, Option<String>) {
    let lower = command_material.to_ascii_lowercase();
    let (source, marker_end) = if let Some(index) = find_command_marker(&lower, "codex exec") {
        (Some(SnapshotSource::Codex), index + "codex exec".len())
    } else if let Some(index) = find_command_marker(&lower, "claude --print") {
        (
            Some(SnapshotSource::ClaudeCode),
            index + "claude --print".len(),
        )
    } else if let Some(index) = find_command_marker(&lower, "claude -p") {
        (Some(SnapshotSource::ClaudeCode), index + "claude -p".len())
    } else {
        let source = command_material.split_whitespace().find_map(provider_token);
        (source, 0)
    };
    let prompt = (marker_end > 0)
        .then(|| command_material.get(marker_end..))
        .flatten()
        .and_then(normalize_template_material)
        .map(|value| {
            value
                .trim_matches(['\'', '"'])
                .chars()
                .take(MAX_PROMPT_SIGNATURE_CHARS)
                .collect::<String>()
        })
        .filter(|value| value.chars().count() >= MIN_PROMPT_SIGNATURE_CHARS);
    (source, prompt)
}

fn find_command_marker(haystack: &str, marker: &str) -> Option<usize> {
    haystack.rfind(marker)
}

fn provider_token(token: &str) -> Option<SnapshotSource> {
    let token = token
        .trim_matches(|character: char| matches!(character, '\'' | '"' | '(' | ')' | ';' | '&'))
        .rsplit('/')
        .next()?
        .to_ascii_lowercase();
    match token.as_str() {
        "codex" => Some(SnapshotSource::Codex),
        "claude" => Some(SnapshotSource::ClaudeCode),
        _ => None,
    }
}

fn read_bounded_text(path: &Path, maximum: u64) -> Option<String> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > maximum {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > maximum {
        return None;
    }
    String::from_utf8(bytes).ok()
}

impl ScheduleConstraint {
    fn matches(&self, started_at: OffsetDateTime) -> bool {
        self.calendar
            .iter()
            .any(|constraint| constraint.matches(started_at))
    }
}

impl CalendarConstraint {
    fn matches(&self, started_at: OffsetDateTime) -> bool {
        let weekday = started_at.weekday().number_days_from_sunday();
        self.minute
            .map(|value| value == started_at.minute())
            .unwrap_or(true)
            && self
                .hour
                .map(|value| value == started_at.hour())
                .unwrap_or(true)
            && self
                .weekday
                .map(|value| value % 7 == weekday)
                .unwrap_or(true)
            && self
                .day
                .map(|value| value == started_at.day())
                .unwrap_or(true)
            && self
                .month
                .map(|value| value == u8::from(started_at.month()))
                .unwrap_or(true)
    }
}

#[cfg(unix)]
fn local_schedule_time(value: OffsetDateTime) -> OffsetDateTime {
    let timestamp = value.unix_timestamp();
    // SAFETY: `localtime_r` writes only to the supplied initialized `tm`, and
    // both pointers remain valid for the duration of the call.
    let mut local: libc::tm = unsafe { std::mem::zeroed() };
    let result = unsafe { libc::localtime_r(&timestamp, &mut local) };
    if result.is_null() {
        return value;
    }
    i32::try_from(local.tm_gmtoff)
        .ok()
        .and_then(|seconds| UtcOffset::from_whole_seconds(seconds).ok())
        .map(|offset| value.to_offset(offset))
        .unwrap_or(value)
}

#[cfg(not(unix))]
fn local_schedule_time(value: OffsetDateTime) -> OffsetDateTime {
    value
}

fn live_launchd_labels(
    inventory: &ExternalSchedulerInventory,
    session: &ExternalSchedulerSession<'_>,
    headless: bool,
) -> BTreeSet<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = inventory;
        let _ = (session, headless);
        BTreeSet::new()
    }
    #[cfg(target_os = "macos")]
    {
        inventory.live_owner_labels_for_mode(
            session,
            headless,
            &live_owner::NativeHost,
            live_owner::proven_owners(),
            SystemTime::now(),
        )
    }
}

impl ExternalSchedulerInventory {
    /// Labels of launchd jobs proven to run this session: remembered from an
    /// earlier scan, or found now in a running candidate job's process tree.
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "only macOS builds and tests call it")
    )]
    #[cfg(any(target_os = "macos", test))]
    fn live_owner_labels_for_mode(
        &self,
        session: &ExternalSchedulerSession<'_>,
        headless: bool,
        host: &impl live_owner::ProcessHost,
        proven: &Mutex<live_owner::ProvenOwners>,
        now: SystemTime,
    ) -> BTreeSet<String> {
        let remembered = proven
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .labels(session.source, session.source_session_id);
        if !remembered.is_empty() {
            return remembered;
        }
        let candidate_labels = self.candidate_launchd_labels(session);
        if candidate_labels.is_empty() {
            return BTreeSet::new();
        }
        let modified = fs::metadata(session.transcript_path)
            .ok()
            .and_then(|metadata| metadata.modified().ok());
        if !transcript_may_have_live_owner(modified, now) {
            return BTreeSet::new();
        }
        let started = Instant::now();
        let query = live_owner::OwnerQuery {
            source: session.source,
            source_session_id: session.source_session_id,
            transcript_path: session.transcript_path,
        };
        // Keep both the list and any fallback prints outside the scan mutex.
        let (claude_owner, unknown) = {
            let mut live = self.live_scan();
            live.counts.checks += 1;
            let claude_owner = if query.source == SnapshotSource::ClaudeCode {
                let Some(owner) = live.claude_owner(host, &query) else {
                    live.counts.live_micros += started.elapsed().as_micros();
                    return BTreeSet::new();
                };
                Some(owner)
            } else {
                None
            };
            (claude_owner, live.unknown_labels(&candidate_labels))
        };
        let mut list = 0;
        let listed = self.listing.get(host, &self.definitions, &mut list);
        let prints = if listed.is_some() { 0 } else { unknown.len() };
        let mut print_micros = 0;
        let looked_up = unknown
            .into_iter()
            .map(|label| {
                let job = match listed {
                    Some(jobs) => jobs.get(&label).copied(),
                    None => live_owner::running_job(host, &label, &mut print_micros),
                };
                (label, job)
            })
            .collect::<Vec<_>>();
        let mut labels = {
            let mut live = self.live_scan();
            live.counts.list += list;
            live.counts.print += prints;
            live.record_jobs(looked_up);
            let labels = live.owner_labels(host, &query, &candidate_labels, claude_owner);
            live.counts.print_micros += print_micros;
            live.counts.ambiguous += usize::from(labels.len() > 1);
            live.counts.live_micros += started.elapsed().as_micros();
            labels
        };
        if headless && labels.is_empty() {
            let started = Instant::now();
            let mut counts = SchedulerScanCounts::default();
            if let Some(label) = self.detached_label(
                host,
                &query,
                session.source_started_at,
                &candidate_labels,
                claude_owner,
                &mut counts,
            ) {
                labels.insert(label);
            }
            let mut live = self.live_scan();
            live.counts.print += counts.print;
            live.counts.print_micros += counts.print_micros;
            live.counts.live_micros += started.elapsed().as_micros();
        }
        proven
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remember(session.source, session.source_session_id, &labels);
        labels
    }
}

/// Only a session written in the last few minutes can still be running, so
/// untouched history never costs a process check. A session proven earlier
/// keeps its owner without this gate.
#[cfg_attr(
    not(target_os = "macos"),
    allow(dead_code, reason = "only macOS builds call it")
)]
fn transcript_may_have_live_owner(modified: Option<SystemTime>, now: SystemTime) -> bool {
    match modified {
        Some(modified) => now
            .duration_since(modified)
            .map(|idle| idle <= LIVE_OWNER_WRITE_WINDOW)
            .unwrap_or(true),
        None => false,
    }
}

#[cfg(target_os = "macos")]
fn launchd_job_pid(label: &str) -> Option<u32> {
    // SAFETY: `geteuid` has no preconditions and does not access memory.
    let domain = format!("gui/{}/{}", unsafe { libc::geteuid() }, label);
    let body = bounded_command_stdout(
        "/bin/launchctl",
        &["print", &domain],
        MAX_LAUNCHD_FILE_BYTES as usize,
    )
    .and_then(|value| String::from_utf8(value).ok())?;
    body.lines().find_map(|line| {
        line.trim()
            .strip_prefix("pid = ")
            .and_then(|value| value.trim().parse::<u32>().ok())
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn bounded_command_stdout(
    program: &str,
    arguments: &[&str],
    maximum: usize,
) -> Option<Vec<u8>> {
    bounded_command_stdout_with_env(program, arguments, maximum, &[])
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn bounded_command_stdout_with_env(
    program: &str,
    arguments: &[&str],
    maximum: usize,
    environment: &[(&str, &str)],
) -> Option<Vec<u8>> {
    let mut child = Command::new(program)
        .args(arguments)
        .envs(environment.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take().expect("piped command stdout");
    let pid = child.id();
    let (done, completion) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let output = stdout
            .take(maximum as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()
            .map(|_| bytes);
        // EOF can precede exit. Observe both here so even a very short print
        // wakes the scan directly, without a polling sleep for each label.
        if crate::process_guard::wait_for_exit(pid).is_ok() {
            let _ = done.send(());
        }
        output
    });
    let finished = completion.recv_timeout(LOCAL_COMMAND_TIMEOUT).is_ok()
        || match crate::process_guard::exited(&child) {
            Ok(done) => done,
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => return None,
            Err(_) => false,
        };
    if !finished {
        let _ = child.kill();
    }
    // WNOWAIT keeps this pid reserved for the reader until we join it.
    let output = reader.join();
    let status = child.wait().ok()?;
    let bytes = output.ok().flatten()?;
    (finished && status.success() && bytes.len() <= maximum).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("ottto-{name}-{unique}"))
    }

    #[cfg(unix)]
    #[test]
    fn command_completion_requires_bounded_output_and_successful_exit() {
        let run = |script: &str| {
            bounded_command_stdout_with_env("/bin/sh", &["-c", script], 4, &[("LC_ALL", "C")])
        };
        assert_eq!(run("printf test"), Some(b"test".to_vec()));
        assert_eq!(run("printf extra"), None);
        assert_eq!(run("printf test; exec 1>&-; exit 7"), None);
        // Closing the pipe cannot turn a hung command into a successful read.
        assert_eq!(run("printf test; exec 1>&-; exec /bin/sleep 3"), None);
    }

    /// [regress] Only a complete, unambiguous read can describe a matched job.
    #[test]
    fn matched_timer() {
        let home = crate::test_scratch::private_dir("ottto-timers");
        let other = home.join("system");
        let file = home.join("one.plist");
        let sibling = home.join("other.plist");
        let key = [7; 32];
        let label = "example.timer";
        let id = opaque_hmac_id(&key, "external_schedule_definition", label).unwrap();
        let wanted = BTreeSet::from([id.clone()]);
        let read = || matched_timers([&home, &other], &key, &wanted, "2026-01-01T00:00:00Z");
        let mut root = Dictionary::new();
        root.insert("Label".into(), "other".into());
        root.insert("StartInterval".into(), 31_i64.into());
        Value::Dictionary(root.clone())
            .to_file_xml(&sibling)
            .unwrap();
        // Some updaters leave a settings file with an empty dictionary behind.
        Value::Dictionary(Dictionary::new())
            .to_file_xml(home.join("empty.plist"))
            .unwrap();
        root.insert("Label".into(), format!(" {label} ").into());
        root.insert("Program".into(), "private".into());
        let mut minute = Dictionary::new();
        minute.insert("Minute".into(), 5_i64.into());
        let mut sunday = Dictionary::new();
        sunday.insert("Weekday".into(), 7_i64.into());
        root.insert("StartCalendarInterval".into(), minute.clone().into());
        Value::Dictionary(root.clone()).to_file_xml(&file).unwrap();
        assert_eq!(read().unwrap()[0]["schedule"]["calendar"][0], "5 * * * *");
        let calendar = |second| Value::Array(vec![Value::Dictionary(minute.clone()), second]);
        root.insert("StartCalendarInterval".into(), calendar(sunday.into()));
        Value::Dictionary(root.clone())
            .to_file_binary(&file)
            .unwrap();
        let expected = serde_json::json!({
            "kind": "launchd", "interval_seconds": 31, "calendar": ["5 * * * *", "* * * * 0"]
        });
        assert_eq!(
            read().unwrap(),
            vec![serde_json::json!({
                "schedule_definition_id":id,"seen_at":"2026-01-01T00:00:00Z","schedule":expected
            })]
        );
        fs::copy(&file, &sibling).unwrap();
        assert!(read().unwrap().is_empty());
        fs::remove_file(&sibling).unwrap();
        for bad in [true.into(), 4.5.into(), 60_i64.into(), "1-3".into()] {
            let mut invalid = Dictionary::new();
            invalid.insert("Minute".into(), bad);
            root.insert("StartCalendarInterval".into(), calendar(invalid.into()));
            Value::Dictionary(root.clone()).to_file_xml(&file).unwrap();
            assert!(read().unwrap().is_empty());
        }
        fs::write(&file, br#"{"Label":"example.timer","StartInterval":31}"#).unwrap();
        assert!(read().is_none());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn launchd_membership_refreshes_without_moving_the_inventory_deadline() {
        let home = crate::test_scratch::private_dir("ottto-scheduler-cache");
        let user = home.join("Library/LaunchAgents");
        let system = home.join("system/LaunchAgents");
        fs::create_dir_all(&user).expect("user LaunchAgents");
        let first = user.join("first.plist");
        let second = system.join("second.plist");
        let write_plist = |path: &Path, label: &str| {
            let mut root = Dictionary::new();
            root.insert("Label".into(), Value::String(label.into()));
            Value::Dictionary(root).to_file_xml(path).expect("plist");
        };
        let cache = Mutex::new(None);
        let now = Instant::now();
        let cron_reads = std::cell::Cell::new(0);
        let read = |home: &Path, key: &[u8], now: Instant| {
            ExternalSchedulerInventory::cached_with(
                home,
                key,
                &cache,
                [&home.join("Library/LaunchAgents"), &system],
                now,
                |_, digest, definitions| {
                    cron_reads.set(cron_reads.get() + 1);
                    (digest, definitions)
                },
            )
        };
        let labels = |inventory: ExternalSchedulerInventory| {
            inventory
                .definitions
                .into_iter()
                .filter_map(|d| d.launchd_label)
                .collect::<BTreeSet<_>>()
        };
        let key = [7_u8; 32];
        write_plist(&first, "com.example.first");
        assert_eq!(
            labels(read(&home, &key, now)),
            BTreeSet::from(["com.example.first".into()])
        );

        // An in-place edit keeps the directory stamp and waits for expiry.
        write_plist(&first, "com.example.first-edited");
        assert_eq!(
            labels(read(&home, &key, now)),
            BTreeSet::from(["com.example.first".into()])
        );
        // The system directory itself may appear after the inventory was loaded.
        fs::create_dir_all(&system).expect("system LaunchAgents");
        write_plist(&second, "com.example.second");
        let warm = now + INVENTORY_TTL / 2;
        assert_eq!(
            labels(read(&home, &key, warm)),
            BTreeSet::from([
                "com.example.first-edited".into(),
                "com.example.second".into(),
            ])
        );
        // A removal must be visible even when the directory mtime is unchanged.
        let dir = File::open(&user).expect("directory");
        let modified = dir.metadata().expect("metadata").modified().expect("mtime");
        fs::remove_file(&first).expect("remove plist");
        dir.set_times(fs::FileTimes::new().set_modified(modified))
            .expect("restore mtime");
        assert_eq!(
            labels(read(&home, &key, warm)),
            BTreeSet::from(["com.example.second".into()])
        );
        assert_eq!(cron_reads.get(), 1);

        write_plist(&second, "com.example.second-edited");
        assert_eq!(
            labels(read(&home, &key, warm)),
            BTreeSet::from(["com.example.second".into()])
        );
        let expired = now + INVENTORY_TTL;
        let aged = read(&home, &key, expired);
        assert_eq!(
            aged.definitions[0].launchd_label.as_deref(),
            Some("com.example.second-edited")
        );
        assert_eq!(cron_reads.get(), 2);

        let rotated = read(&home, &[8_u8; 32], expired);
        assert_ne!(
            aged.definitions[0].opaque_id,
            rotated.definitions[0].opaque_id
        );
        let other_home = home.join("other");
        let other_user = other_home.join("Library/LaunchAgents");
        fs::create_dir_all(&other_user).expect("other LaunchAgents");
        write_plist(&other_user.join("other.plist"), "com.example.other");
        assert_eq!(
            labels(read(&other_home, &[8_u8; 32], expired)),
            BTreeSet::from([
                "com.example.second-edited".into(),
                "com.example.other".into()
            ])
        );
        assert_eq!(cron_reads.get(), 4);
        fs::remove_dir_all(home).expect("cleanup");
    }

    #[test]
    fn launchd_definition_reduces_wrapper_to_safe_match_material() {
        let home = temp_dir("external-launchd");
        let launch_agents = home.join("Library/LaunchAgents");
        let repository = home.join("repo");
        fs::create_dir_all(&launch_agents).expect("launch agents");
        fs::create_dir_all(&repository).expect("repository");
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repository)
            .status()
            .expect("git init");
        let wrapper = repository.join("nightly.sh");
        fs::write(
            &wrapper,
            "#!/bin/sh\ncodex exec 'Inspect the landing queue and report safe results.'\n",
        )
        .expect("wrapper");
        let mut root = Dictionary::new();
        root.insert(
            "Label".to_string(),
            Value::String("com.example.nightly".to_string()),
        );
        root.insert(
            "ProgramArguments".to_string(),
            Value::Array(vec![
                Value::String("/bin/sh".to_string()),
                Value::String(wrapper.to_string_lossy().to_string()),
            ]),
        );
        let mut calendar = Dictionary::new();
        calendar.insert("Hour".to_string(), Value::from(3_i64));
        calendar.insert("Minute".to_string(), Value::from(0_i64));
        root.insert(
            "StartCalendarInterval".to_string(),
            Value::Dictionary(calendar),
        );
        Value::Dictionary(root)
            .to_file_xml(launch_agents.join("nightly.plist"))
            .expect("plist");

        let mut wrapper_budget = MAX_WRAPPER_FILES_PER_REFRESH;
        let definition = parse_launchd_definition(
            &launch_agents.join("nightly.plist"),
            &[7_u8; 32],
            &mut wrapper_budget,
        )
        .expect("definition");
        assert_eq!(definition.provider_source, Some(SnapshotSource::Codex));
        assert!(definition.prompt_signature.is_some());
        assert!(definition.repository_hash.is_some());
        assert!(!definition.opaque_id.contains("com.example"));
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn direct_calendar_prompt_excludes_a_trailing_model_option_only_for_static_proof() {
        let home = crate::test_scratch::private_dir("ottto-calendar");
        let path = home.join("job.plist");
        let prompt = "Check the synthetic calendar and summarize changes.";
        let mut root = Dictionary::new();
        root.insert("Label".into(), Value::String("com.example.daily".into()));
        root.insert(
            "ProgramArguments".into(),
            Value::Array(
                ["/bin/claude", "-p", prompt, "--model", "example"]
                    .map(|arg| Value::String(arg.into()))
                    .into(),
            ),
        );
        let start = "2026-07-19T10:05:00Z";
        let local = local_schedule_time(OffsetDateTime::parse(start, &Rfc3339).unwrap());
        let interval = |hour: u8| {
            let mut entry = Dictionary::new();
            entry.insert("Hour".into(), Value::from(i64::from(hour)));
            entry.insert("Minute".into(), Value::from(i64::from(local.minute())));
            Value::Dictionary(entry)
        };
        root.insert(
            "StartCalendarInterval".into(),
            Value::Array(vec![
                interval((local.hour() + 1) % 24),
                interval(local.hour()),
            ]),
        );
        Value::Dictionary(root).to_file_xml(&path).unwrap();
        let mut budget = MAX_WRAPPER_FILES_PER_REFRESH;
        let mut definition = parse_launchd_definition(&path, &[7; 32], &mut budget).unwrap();
        definition.repository_hash = Some("repository".into());
        let inventory = ExternalSchedulerInventory::from_definitions(vec![definition]);
        let normalized = normalize_template_material(prompt).unwrap();
        let session = ExternalSchedulerSession {
            source: SnapshotSource::ClaudeCode,
            normalized_template: Some(&normalized),
            repository_hash: Some("repository"),
            source_started_at: Some(start),
            source_session_id: "session",
            transcript_path: Path::new("/missing"),
        };
        let no_repo = ExternalSchedulerSession {
            repository_hash: None,
            ..session
        };
        assert!(inventory.candidate_launchd_labels(&no_repo).is_empty());
        let correlate = |input| {
            inventory
                .correlate_with_live_labels(input, &BTreeSet::new())
                .map(|matched| matched.evidence_kind)
        };
        assert_eq!(correlate(session), Some("scheduler_inventory"));
        assert_eq!(correlate(no_repo), None);
        assert_eq!(
            correlate(ExternalSchedulerSession {
                normalized_template: Some("a different synthetic calendar prompt"),
                ..session
            }),
            None
        );
        assert_eq!(
            correlate(ExternalSchedulerSession {
                source_started_at: Some("2026-07-19T10:06:00Z"),
                ..session
            }),
            None
        );
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn static_correlation_requires_time_prompt_provider_and_repository() {
        let key = [9_u8; 32];
        let prompt =
            normalize_template_material("Inspect the landing queue and report safe results.")
                .expect("prompt");
        let definition = ExternalSchedulerDefinition {
            scheduler_kind: ExternalSchedulerKind::Launchd,
            opaque_id: opaque_hmac_id(&key, "external_schedule_definition", "job").expect("id"),
            launchd_label: Some("job".to_string()),
            provider_source: Some(SnapshotSource::Codex),
            prompt_signature: Some(prompt.clone()),
            repository_hash: Some("repository".to_string()),
            schedule: ScheduleConstraint {
                calendar: vec![CalendarConstraint::default()],
                direct_prompt: None,
            },
        };
        let inventory = ExternalSchedulerInventory::from_definitions(vec![definition]);
        let session = ExternalSchedulerSession {
            source: SnapshotSource::Codex,
            normalized_template: Some(&prompt),
            repository_hash: Some("repository"),
            source_started_at: Some("2026-07-19T03:00:00Z"),
            source_session_id: "session",
            transcript_path: Path::new("/missing"),
        };
        let matched = inventory
            .correlate_with_live_labels(session, &BTreeSet::new())
            .expect("corroborated match");
        assert_eq!(matched.scheduler_kind, "launchd");
        assert_eq!(matched.evidence_strength, "corroborated");
        let ambiguous = BTreeSet::from(["job".to_string(), "other-job".to_string()]);
        let fallback = inventory
            .correlate_with_live_labels(session, &ambiguous)
            .expect("static evidence still qualifies");
        assert_eq!(fallback.evidence_strength, "corroborated");
    }

    #[test]
    fn headless_or_repeated_session_without_scheduler_proof_is_unattributed() {
        let inventory = ExternalSchedulerInventory::default();
        let session = ExternalSchedulerSession {
            source: SnapshotSource::Codex,
            normalized_template: Some("repeat this every day"),
            repository_hash: None,
            source_started_at: Some("2026-07-19T03:00:00Z"),
            source_session_id: "session",
            transcript_path: Path::new("/missing"),
        };
        assert!(inventory
            .correlate_with_live_labels(session, &BTreeSet::new())
            .is_none());
    }

    #[test]
    fn only_recently_written_transcripts_are_checked_for_a_live_owner() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(transcript_may_have_live_owner(
            Some(now - Duration::from_secs(30)),
            now
        ));
        assert!(transcript_may_have_live_owner(
            Some(now - LIVE_OWNER_WRITE_WINDOW),
            now
        ));
        assert!(!transcript_may_have_live_owner(
            Some(now - LIVE_OWNER_WRITE_WINDOW - Duration::from_secs(1)),
            now
        ));
        // A clock step backwards must not hide a transcript being written now.
        assert!(transcript_may_have_live_owner(
            Some(now + Duration::from_secs(5)),
            now
        ));
        assert!(!transcript_may_have_live_owner(None, now));
    }

    #[test]
    fn interval_job_requires_live_pid_relationship() {
        let definition = ExternalSchedulerDefinition {
            scheduler_kind: ExternalSchedulerKind::Launchd,
            opaque_id: "opaque-job".to_string(),
            launchd_label: Some("com.example.interval".to_string()),
            provider_source: None,
            prompt_signature: None,
            repository_hash: Some("repository".to_string()),
            schedule: ScheduleConstraint::default(),
        };
        let inventory = ExternalSchedulerInventory::from_definitions(vec![definition]);
        let session = ExternalSchedulerSession {
            source: SnapshotSource::Codex,
            normalized_template: None,
            repository_hash: Some("repository"),
            source_started_at: Some("2026-07-19T03:00:00Z"),
            source_session_id: "session",
            transcript_path: Path::new("/missing"),
        };
        assert!(inventory
            .correlate_with_live_labels(session, &BTreeSet::new())
            .is_none());
        let matched = inventory
            .correlate_with_live_labels(
                session,
                &BTreeSet::from(["com.example.interval".to_string()]),
            )
            .expect("live match");
        assert_eq!(matched.evidence_kind, "live_process");
        assert_eq!(matched.evidence_strength, "direct");
    }

    #[test]
    fn equally_strong_scheduler_matches_fail_closed() {
        let definitions = ["job-a", "job-b"]
            .into_iter()
            .map(|id| ExternalSchedulerDefinition {
                scheduler_kind: ExternalSchedulerKind::Launchd,
                opaque_id: id.to_string(),
                launchd_label: Some(id.to_string()),
                provider_source: Some(SnapshotSource::Codex),
                prompt_signature: Some("inspect the landing queue safely".to_string()),
                repository_hash: Some("repository".to_string()),
                schedule: ScheduleConstraint {
                    calendar: vec![CalendarConstraint::default()],
                    direct_prompt: None,
                },
            })
            .collect();
        let inventory = ExternalSchedulerInventory::from_definitions(definitions);
        let session = ExternalSchedulerSession {
            source: SnapshotSource::Codex,
            normalized_template: Some("inspect the landing queue safely"),
            repository_hash: Some("repository"),
            source_started_at: Some("2026-07-19T03:00:00Z"),
            source_session_id: "session",
            transcript_path: Path::new("/missing"),
        };
        assert!(inventory
            .correlate_with_live_labels(session, &BTreeSet::new())
            .is_none());
    }

    #[test]
    fn cron_parser_accepts_only_simple_schedule_fields() {
        let definitions = parse_crontab(
            "0 3 * * * cd /tmp && claude -p 'Review provider changes safely.'\n\
             */5 * * * * codex exec 'unsupported cadence'\n",
            &[4_u8; 32],
        );
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].provider_source,
            Some(SnapshotSource::ClaudeCode)
        );
        assert!(definitions[0].scheduler_kind == ExternalSchedulerKind::Cron);
    }
}

crate::heap_layout_bound::fields!(ExternalSchedulerInventory; definitions, #[cfg(any(target_os = "macos", test))] live, #[cfg(any(target_os = "macos", test))] listing);

crate::heap_layout_bound::fields!(ExternalSchedulerDefinition; scheduler_kind, opaque_id, launchd_label, provider_source, prompt_signature, repository_hash, schedule);

crate::heap_layout_bound::fields!(ScheduleConstraint; calendar, direct_prompt);

crate::heap_layout_bound::fields!(CalendarConstraint; minute, hour, weekday, day, month);

impl crate::heap_layout_bound::HeapLayoutBound for ExternalSchedulerKind {
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        match self {
            Self::Launchd => c.add(0),
            #[cfg(any(target_os = "macos", test))]
            Self::Cron => c.add(0),
        }
    }
}
