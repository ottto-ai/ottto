//! Trusted companion access to the local transcript registry.
use super::{default_support_dir, local_lifecycle_home_dir};
use crate::{
    snapshot_roots::confirmed::{legacy, Checked, Registry, Row, Scope},
    snapshots::SnapshotSource,
};
use ottto_protocol::{LocalControlCommand as Command, SessionLaunchProviderV1 as App};
use serde_json::{json, Value};

fn app(version: u16, app: App) -> Checked<SnapshotSource> {
    if version != 1 {
        return Err("invalid_folder");
    }
    match app {
        App::ClaudeCode => Ok(SnapshotSource::ClaudeCode),
        App::Codex => Ok(SnapshotSource::Codex),
        App::Unknown => Err("wrong_source"),
    }
}

fn view(row: &Row, available: bool) -> Value {
    let state = if available {
        "active"
    } else if row.require_missing().is_ok() {
        "missing"
    } else {
        "unavailable"
    };
    json!({"source":row.source,"id":row.id,"path":row.path,"state":state})
}

pub(super) fn run(cmd: Command) -> Checked<Value> {
    let support = default_support_dir();
    let home = local_lifecycle_home_dir().map_err(|_| "registry_unavailable")?;
    if let Command::TranscriptFoldersList {
        schema_version,
        source,
        after_id,
    } = cmd
    {
        let source = app(schema_version, source)?;
        let scope = Scope::capture(&support, &home, source).map_err(|_| "registry_unavailable")?;
        let registry = Registry::load(&support)?;
        let mut covered = legacy(&home, source)?;
        let rows = registry.rows.iter().filter(|r| r.source == source);
        let recent = match source {
            SnapshotSource::Codex => crate::agent_status::recent_process_homes(),
            SnapshotSource::ClaudeCode | SnapshotSource::Pi => vec![],
        };
        let recent: Vec<_> = recent
            .into_iter()
            .filter(|p| {
                p.to_str().is_some() && !covered.contains(p) && !rows.clone().any(|r| r.path == *p)
            })
            .collect();
        if after_id.is_some() {
            covered.clear();
        } else {
            covered.extend(rows.clone().map(|r| r.path.clone()));
        }
        let mut rows = rows;
        if let Some(after) = after_id {
            rows.find(|r| r.id == after.expose_secret())
                .ok_or("stale_folder")?;
        }
        let mut folders = vec![];
        let mut last = None;
        for row in rows.by_ref().take(64) {
            let mut folder = view(row, scope.folders().any(|f| f.id == row.id));
            folder["stopped"] = json!(row.stopped);
            folders.push(folder);
            last = Some(&row.id);
        }
        if !scope.current() {
            return Err("registry_unavailable");
        }
        let mut reply = json!({"schema_version":1,"supports_stop":true,"folders":folders,"covered_paths":covered,"recent_process_homes":recent});
        if rows.next().is_some() {
            reply["next_after_id"] = json!(last)
        }
        return Ok(reply);
    }
    crate::snapshot_sync::change_transcript_folders(|| {
        let mut registry = Registry::load(&support)?;
        let (source, reply) = match cmd {
            Command::TranscriptFolderAdd {
                schema_version,
                source,
                path,
            } => {
                let row = registry.add(
                    &home,
                    app(schema_version, source)?,
                    std::path::Path::new(path.expose_secret()),
                )?;
                (
                    row.source,
                    json!({"schema_version":1,"folder":view(&row,true)}),
                )
            }
            Command::TranscriptFolderRemove {
                schema_version,
                source,
                id,
            } => {
                let reply = json!({"schema_version":1,"id":id.expose_secret()});
                let source = app(schema_version, source)?;
                registry.remove(source, id.expose_secret())?;
                (source, reply)
            }
            Command::TranscriptFolderSetStopped {
                schema_version,
                source,
                id,
                stopped,
            } => {
                let source = app(schema_version, source)?;
                let id = id.expose_secret();
                let row = registry
                    .rows
                    .iter_mut()
                    .find(|r| r.source == source && r.id == id)
                    .ok_or("stale_folder")?;
                let reply = json!({"schema_version":1,"source":source,"id":id,"stopped":stopped});
                if row.stopped == stopped {
                    return Ok(reply);
                }
                row.stopped = stopped;
                (source, reply)
            }
            _ => return Err("invalid_folder"),
        };
        registry.save(&support)?;
        crate::snapshot_sync::transcript_folders_changed(source);
        Ok(reply)
    })
}
