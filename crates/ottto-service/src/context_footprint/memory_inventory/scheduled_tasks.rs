//! Claude desktop scheduled task lists (`scheduled_task_inventory.v1`): a
//! second, independent post in the memory arm's pass, under its ceiling,
//! record, lifecycle and relay token. It reads every
//! `claude-code-sessions/<account>/<org>/scheduled-tasks.json` of every
//! Claude desktop folder and sends one body per Mac, or nothing when any part
//! of the read is incomplete (the server keeps the last list). Prompts, file
//! paths and folder paths stay on the Mac; the task id, name, description and
//! folder name go only while names are on.

use super::wire::BODY_BUDGET_BYTES;
use super::{recent, rfc3339, scan, Pass, Record, REPOST_AFTER};
use crate::context_footprint::{sha256_hex, workspace_label};
use crate::session_attribution::{attribution_key, is_claude_desktop_task_id, opaque_hmac_id};
use crate::snapshot_client::{RelayTokenAuthorizationRejected, UploadRefused};
use crate::snapshots::SnapshotSource;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::btree_map::{BTreeMap, Entry};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

pub(super) const SCHEMA: &str = "scheduled_task_inventory.v1";
const SESSIONS_DIR: &str = "claude-code-sessions";
const LIST_FILE: &str = "scheduled-tasks.json";
/// The whole-expression cron forms the receiver keeps as written.
const CRON_MACROS: [&str; 7] = [
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
];

/// The upload body. No `Debug`: it holds task names while names are on.
#[derive(Serialize)]
pub(super) struct Body {
    pub(super) schema: &'static str,
    pub(super) scanned_at: String,
    pub(super) collector_version: String,
    pub(super) machine_id: String,
    pub(super) names_withheld: bool,
    pub(super) coverage: Coverage,
    pub(super) tasks: Vec<Task>,
}

#[derive(Serialize)]
pub(super) struct Coverage {
    pub(super) desktop_folders: usize,
    pub(super) lists: usize,
    pub(super) tasks_without_id: usize,
}

/// One task row; every key is always sent, null when not measured, withheld
/// or invalid.
#[derive(Serialize)]
pub(super) struct Task {
    pub(super) scheduler_kind: &'static str,
    pub(super) account_identifier_hash: Option<String>,
    pub(super) organization_identifier_hash: Option<String>,
    pub(super) schedule_definition_id: Option<String>,
    pub(super) task_id: Option<String>,
    pub(super) display_name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) schedule: Option<Schedule>,
    pub(super) enabled: Option<bool>,
    pub(super) model: Option<String>,
    pub(super) permission_mode: Option<String>,
    pub(super) created_by_agent: Option<bool>,
    pub(super) workspace_hash: Option<String>,
    pub(super) workspace_label: Option<String>,
    pub(super) created_at: Option<String>,
    pub(super) last_run_at: Option<String>,
    pub(super) last_scheduled_for: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Schedule {
    Cron { expression: String },
    Once { fire_at: String },
}

/// What the task part of a pass did: a closed status word and counts only.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct TasksOutcome {
    pub(super) status: &'static str,
    pub(super) tasks: usize,
    pub(super) body_bytes: usize,
}

impl TasksOutcome {
    pub(super) fn status(status: &'static str) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

/// What one read needs besides the desktop folders.
pub(super) struct Inputs<'a> {
    pub(super) home: &'a Path,
    pub(super) names_on: bool,
    /// The attribution key: no schedule id without it.
    pub(super) key: Option<&'a [u8]>,
    pub(super) machine_id: &'a str,
    pub(super) scanned_at: &'a str,
}

/// Reads, and posts when the body changed for this destination or the last
/// accepted one is a week old. Only `{"accepted": true}` settles the digest;
/// every later pass reads again (a retry is never a stored body).
pub(super) fn run(
    pass: &Pass<'_>,
    record: &mut Record,
    record_path: &Path,
    destination: &str,
    names_on: bool,
    stopped: &dyn Fn() -> Option<&'static str>,
    now: SystemTime,
) -> TasksOutcome {
    let hint = pass.hint;
    let key = attribution_key(
        hint.session_attribution_enabled,
        hint.session_attribution_hmac_key.as_deref(),
        hint.session_attribution_hmac_key_version.as_deref(),
    );
    let scanned_at = rfc3339(now);
    let mut body = match read(&Inputs {
        home: pass.home,
        names_on,
        key: key.as_deref().map(Vec::as_slice),
        machine_id: pass.machine_id,
        scanned_at: &scanned_at,
    }) {
        Ok(body) => body,
        Err(status) => return TasksOutcome::status(status),
    };
    let mut outcome = TasksOutcome {
        status: "unchanged",
        tasks: body.tasks.len(),
        body_bytes: 0,
    };
    let (Some(digest), Ok(payload)) = (digest(&mut body), serde_json::to_vec(&body)) else {
        outcome.status = "encode_failed";
        return outcome;
    };
    drop(body);
    if payload.len() > BODY_BUDGET_BYTES {
        outcome.status = "budget_exceeded";
        return outcome;
    }
    if record.tasks_destination == destination
        && record.tasks_body_sha256 == digest
        && recent(record.tasks_posted_at.as_deref(), REPOST_AFTER, now)
    {
        return outcome;
    }
    outcome.body_bytes = payload.len();
    outcome.status = match post(pass, &payload, stopped) {
        Ok("uploaded") => {
            // A source removed, an account forgotten, a logout or an
            // uninstall during the upload: nothing is saved.
            crate::snapshot_sync::with_source_erasure_turn(|| {
                if stopped().is_none() {
                    record.tasks_destination = destination.to_string();
                    record.tasks_body_sha256 = digest;
                    record.tasks_posted_at = Some(scanned_at);
                    record.save(record_path);
                }
            });
            "uploaded"
        }
        Ok(status) => status,
        Err(error) if error.is::<UploadRefused>() => "source_disabled",
        Err(error)
            if error
                .downcast_ref::<RelayTokenAuthorizationRejected>()
                .is_some() =>
        {
            "unauthorized"
        }
        Err(_) => "failed",
    };
    outcome
}

/// The lifecycle and switches are read before the mint and again right
/// before the send. The route maps no status to a shed, so a refusal or
/// throttle never defers the source's snapshot uploads.
fn post(
    pass: &Pass<'_>,
    payload: &[u8],
    stopped: &dyn Fn() -> Option<&'static str>,
) -> Result<&'static str> {
    if let Some(status) = stopped() {
        return Ok(status);
    }
    let relay_token = (pass.mint_relay_token)()?;
    if let Some(status) = stopped() {
        return Ok(status);
    }
    let answer = crate::snapshot_sync::small_source_upload(SnapshotSource::ClaudeCode, || {
        pass.client
            .upload_scheduled_task_inventory(&relay_token, payload)
    })?;
    let reason = answer.get("reason");
    Ok(
        match (
            answer.get("accepted").and_then(Value::as_bool),
            reason.and_then(Value::as_str),
        ) {
            (Some(true), None) if reason.is_none() => "uploaded",
            (Some(false), Some("older_scan")) => "older_scan",
            (Some(false), Some("local_uploads_disabled")) => "source_disabled",
            _ => "not_accepted",
        },
    )
}

/// The Mac's body, or the closed status word for why nothing is sent this
/// pass: discovery capped or failed, or a list that could not be read whole.
pub(super) fn read(input: &Inputs<'_>) -> Result<Body, &'static str> {
    let discovery = crate::claude_desktop::discover_support_roots(input.home);
    if discovery.capped || discovery.error {
        return Err("discovery_incomplete");
    }
    // Keyed by canonical bytes: sorted, and a row seen twice (one account in
    // two desktop folders) is kept once. The body budget is checked as rows
    // are kept, so an oversized read stops early.
    let mut rows: BTreeMap<Vec<u8>, (Task, bool)> = BTreeMap::new();
    let mut kept_bytes = 0;
    let mut lists = 0;
    for root in &discovery.roots {
        let store = root.join(SESSIONS_DIR);
        for account in sub_dirs(&store)? {
            for organization in sub_dirs(&account)? {
                let path = organization.join(LIST_FILE);
                let Some(tasks) = read_list(&path)? else {
                    continue;
                };
                lists += 1;
                let owner = crate::snapshots::claude_desktop_folder_owner(&store, &path);
                for task in &tasks {
                    let (row, without_id) = row(task, &owner, input);
                    let bytes = serde_json::to_vec(&row).map_err(|_| "encode_failed")?;
                    if let Entry::Vacant(slot) = rows.entry(bytes) {
                        kept_bytes += slot.key().len() + 1;
                        slot.insert((row, without_id));
                    }
                    if kept_bytes > BODY_BUDGET_BYTES {
                        return Err("budget_exceeded");
                    }
                }
            }
        }
    }
    Ok(Body {
        schema: SCHEMA,
        scanned_at: input.scanned_at.to_string(),
        collector_version: ottto_core::compiled_release_version(),
        machine_id: input.machine_id.to_string(),
        names_withheld: !input.names_on,
        coverage: Coverage {
            desktop_folders: discovery.roots.len(),
            lists,
            tasks_without_id: rows.values().filter(|(_, without_id)| *without_id).count(),
        },
        tasks: rows.into_values().map(|(row, _)| row).collect(),
    })
}

/// Sub-folders, not followed through links; none when `dir` is missing.
fn sub_dirs(dir: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("list_unreadable"),
    };
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| "list_unreadable")?;
        if entry.file_type().map_err(|_| "list_unreadable")?.is_dir() {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

/// A list's tasks; None when the folder has no list. A list that is not a
/// local regular file, cannot be read or parsed, or is over the body budget
/// stops the whole read.
fn read_list(path: &Path) -> Result<Option<Vec<Map<String, Value>>>, &'static str> {
    #[derive(Deserialize)]
    struct List {
        #[serde(rename = "scheduledTasks")]
        tasks: Vec<Map<String, Value>>,
    }
    let file = match scan::open_regular(path, false) {
        Ok(Some(file)) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(None) | Err(_) => return Err("list_unreadable"),
    };
    let mut bytes = Vec::new();
    file.take(BODY_BUDGET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "list_unreadable")?;
    if bytes.len() > BODY_BUDGET_BYTES {
        return Err("budget_exceeded");
    }
    let list: List = serde_json::from_slice(&bytes).map_err(|_| "list_unreadable")?;
    Ok(Some(list.tasks))
}

/// One row, and whether its id was missing or invalid.
fn row(
    task: &Map<String, Value>,
    owner: &(Option<String>, Option<String>),
    input: &Inputs<'_>,
) -> (Task, bool) {
    let text = |key: &str| task.get(key).and_then(Value::as_str);
    let id = text("id").filter(|id| is_claude_desktop_task_id(id));
    let named = |value: Option<String>| value.filter(|_| input.names_on);
    let cwd = text("cwd");
    let row = Task {
        scheduler_kind: "claude_scheduled",
        account_identifier_hash: owner.0.clone(),
        organization_identifier_hash: owner.1.clone(),
        schedule_definition_id: id
            .zip(input.key)
            .and_then(|(id, key)| opaque_hmac_id(key, "claude_desktop_task", id)),
        task_id: named(id.map(str::to_string)),
        display_name: named(
            text("displayName").and_then(|name| scan::checked(name, scan::NAME_CHARS)),
        ),
        description: id
            .filter(|_| input.names_on)
            .zip(text("filePath"))
            .and_then(|(id, file)| description(input.home, id, file)),
        schedule: schedule(task),
        enabled: task.get("enabled").and_then(Value::as_bool),
        model: text("model")
            .filter(|model| {
                token(model, 128, |b| {
                    b.is_ascii_alphanumeric() || b"._:-".contains(&b)
                })
            })
            .map(str::to_string),
        permission_mode: text("permissionMode")
            .filter(|mode| token(mode, 32, |b| b.is_ascii_alphabetic()))
            .map(str::to_string),
        created_by_agent: task.get("madeByClaude").and_then(Value::as_bool),
        workspace_hash: cwd.map(|cwd| sha256_hex(&[cwd])),
        workspace_label: named(cwd.and_then(|cwd| folder_label(Path::new(cwd)))),
        created_at: task.get("createdAt").and_then(epoch_ms),
        last_run_at: text("lastRunAt").and_then(instant),
        last_scheduled_for: text("lastScheduledFor").and_then(instant),
    };
    (row, id.is_none())
}

/// The `description` of the task's own `SKILL.md`, at the path derived from
/// the id, and only when the list names that same path.
fn description(home: &Path, id: &str, file_path: &str) -> Option<String> {
    let derived = home
        .join(".claude/scheduled-tasks")
        .join(id)
        .join("SKILL.md");
    if matches!(id, "." | "..") || derived.to_str() != Some(file_path) {
        return None;
    }
    let mut head = vec![0u8; scan::LIMITS.head_bytes];
    let (length, whole) = scan::read_head(&derived, &mut head)?;
    scan::parse_frontmatter(&head[..length], whole).description
}

/// Exactly one of `cronExpression` (five numeric fields or a named form, as
/// the receiver keeps them) and `fireAt`; anything else is null.
fn schedule(task: &Map<String, Value>) -> Option<Schedule> {
    let present = |key: &str| task.get(key).filter(|value| !value.is_null());
    match (present("cronExpression"), present("fireAt")) {
        (Some(cron), None) => {
            let expression = cron.as_str().filter(|cron| {
                cron.len() <= 128
                    && (CRON_MACROS.contains(cron) || {
                        let fields: Vec<&str> = cron.split(' ').collect();
                        fields.len() == 5
                            && fields.iter().all(|field| {
                                token(field, 128, |b| b.is_ascii_digit() || b"*/,-".contains(&b))
                            })
                    })
            })?;
            Some(Schedule::Cron {
                expression: expression.to_string(),
            })
        }
        (None, Some(at)) => epoch_ms(at).map(|fire_at| Schedule::Once { fire_at }),
        _ => None,
    }
}

fn token(value: &str, max: usize, allowed: impl Fn(u8) -> bool) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(allowed)
}

/// The folder's own name, never a path or home-relative form, and not one
/// that looks like a link, an email address or a credential.
fn folder_label(cwd: &Path) -> Option<String> {
    workspace_label(cwd).filter(|label| {
        !label.starts_with('~')
            && label.chars().count() <= 200
            && scan::plain_text(label)
            && !scan::sensitive_text(label)
    })
}

fn epoch_ms(value: &Value) -> Option<String> {
    let nanos = i128::from(value.as_i64()?) * 1_000_000;
    utc_seconds(OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?)
}

fn instant(value: &str) -> Option<String> {
    utc_seconds(OffsetDateTime::parse(value, &Rfc3339).ok()?)
}

/// UTC, whole seconds, written with `Z`.
fn utc_seconds(at: OffsetDateTime) -> Option<String> {
    at.to_offset(UtcOffset::UTC)
        .replace_nanosecond(0)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// SHA-256 of the body without `scanned_at` and `collector_version`: an
/// unchanged list after an upgrade has an unchanged digest.
pub(super) fn digest(body: &mut Body) -> Option<String> {
    let scanned_at = std::mem::take(&mut body.scanned_at);
    let version = std::mem::take(&mut body.collector_version);
    let bytes = serde_json::to_vec(&*body);
    body.scanned_at = scanned_at;
    body.collector_version = version;
    Some(format!("{:x}", Sha256::digest(bytes.ok()?)))
}
