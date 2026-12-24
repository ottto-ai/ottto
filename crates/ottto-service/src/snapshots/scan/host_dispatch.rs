//! Host sender evidence. Only closed app and sender classes leave these readers.
//! The map is attached after file selection and never participates in a Tail.
use crate::agent_configs::t3_userdata_dir;
use crate::owned_heap::OwnedVec;
use crate::snapshot_client::ActivityHintResponse;
use crate::snapshots::codex_sqlite_read::CodexSqliteRead;
use crate::snapshots::{
    claude_subagent_identity, sampled_scan::SharedCache, OwnedSourceScan, PerSource,
    SnapshotAccumulator, SnapshotSource,
};
use crate::transcript_acquisition::{SourceStamp, StampedFacts};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(in crate::snapshots) mod conductor;
#[cfg(test)]
pub(in crate::snapshots) mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Sender {
    Agent,
    App,
    Schedule,
    Person,
}

#[derive(Clone, Copy, Default)]
enum App {
    #[default]
    T3Code,
    Conductor {
        fresh: bool,
    },
}

#[derive(Clone, Copy, Default)]
pub(crate) struct HostDispatch {
    app: App,
    opening: Option<Sender>,
    followups: [bool; 3],
}

const T3_ENTRYPOINT: &str = "t3-code";
const T3_ORIGINATOR: &str = "T3 Code";

impl crate::snapshots::SnapshotItem {
    /// A native T3 launcher is sufficient for local display even when sender
    /// attribution is off. Conductor always requires its existing marker.
    pub(crate) fn local_host_app(
        &self,
        source: SnapshotSource,
    ) -> Option<ottto_protocol::HostAppV1> {
        use ottto_protocol::HostAppV1;
        if let Some(dispatch) = self.host_dispatch {
            return Some(match dispatch.app {
                App::T3Code => HostAppV1::T3Code,
                App::Conductor { .. } => HostAppV1::Conductor,
            });
        }
        let origin = self.origin.as_ref()?;
        let launched = match source {
            SnapshotSource::ClaudeCode => {
                origin.entrypoint.as_deref() == Some(T3_ENTRYPOINT)
                    && origin.entrypoint_inherited != Some(true)
                    && origin.is_sidechain != Some(true)
                    && origin.session_kind.as_deref() != Some("bg")
            }
            SnapshotSource::Codex => {
                origin.originator.as_deref() == Some(T3_ORIGINATOR)
                    && origin.thread_source.as_deref() != Some("subagent")
                    && origin.source_subagent != Some(true)
            }
            SnapshotSource::Pi => false,
        };
        launched.then_some(HostAppV1::T3Code)
    }
}

impl fmt::Debug for HostDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDispatch")
            .field("opening", &self.opening)
            .field("followups", &self.followups.iter().filter(|v| **v).count())
            .finish()
    }
}

impl Serialize for HostDispatch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        let name = match self.app {
            App::T3Code => "t3_code",
            App::Conductor { .. } => "conductor",
        };
        map.serialize_entry("app", name)?;
        map.serialize_entry("version", &1)?;
        if let Some(opening) = self.opening {
            map.serialize_entry("opening_sender", &opening)?;
        }
        let senders = [Sender::Agent, Sender::App, Sender::Schedule]
            .into_iter()
            .filter(|sender| self.followups[*sender as usize])
            .collect::<Vec<_>>();
        if !senders.is_empty() || matches!(self.app, App::T3Code) {
            map.serialize_entry("followup_senders", &senders)?;
        }
        map.end()
    }
}

#[derive(Default, Clone)]
struct Session {
    dispatch: HostDispatch,
    executed: bool,
    incomplete: bool,
}

// The flag records whether any run still has a thread. Orphans can veto
// other runs for this key, but alone have no binding to retain.
type Bindings = BTreeMap<String, (bool, Session)>;

#[derive(Default)]
pub(in crate::snapshots) struct T3Dispatch {
    sessions: PerSource<OwnedVec<(Box<str>, Session)>>,
    threads: usize,
}
crate::heap_layout_bound::no_heap!(true; HostDispatch { app, opening, followups }, Session {dispatch, executed, incomplete});
crate::heap_layout_bound::fields!(T3Dispatch; sessions; inline threads);

impl fmt::Debug for T3Dispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("T3Dispatch")
            .field("threads", &self.threads)
            .field("bound_sessions", &self.len())
            .finish()
    }
}

impl T3Dispatch {
    // Fold by native key while reading. Freeze once in key order so the shared
    // heap charge uses the vector summary, even with thousands of bindings.
    fn freeze(mut rows: Bindings) -> OwnedVec<(Box<str>, Session)> {
        rows.retain(|_, (bound, _)| *bound);
        rows.into_iter()
            .map(|(id, (_, session))| (id.into_boxed_str(), session))
            .collect::<Vec<_>>()
            .into()
    }

    fn get(&self, source: SnapshotSource, id: &str) -> Option<&Session> {
        let rows = &self.sessions[source.slot()];
        let index = rows
            .binary_search_by(|(key, _)| key.as_ref().cmp(id))
            .ok()?;
        Some(&rows[index].1)
    }

    // A continuation owns and accounts for its frozen page evidence. Retain
    // the paused owner and filename candidates without pinning the full map.
    pub(in crate::snapshots) fn for_codex<'a>(
        &self,
        ids: impl Iterator<Item = &'a String>,
    ) -> Arc<Self> {
        let mut share = Self::default();
        let source = SnapshotSource::Codex;
        let rows = ids
            .filter_map(|id| {
                self.get(source, id)
                    .map(|s| (id.clone(), (true, s.clone())))
            })
            .collect();
        share.sessions[source.slot()] = Self::freeze(rows);
        Arc::new(share)
    }

    fn len(&self) -> usize {
        self.sessions.iter().map(|rows| rows.len()).sum()
    }
}

pub(in crate::snapshots) type Facts = StampedFacts<PathBuf, Arc<T3Dispatch>>;

impl OwnedSourceScan {
    // Continuations use the same hint and cache without reopening a host store.
    pub(crate) fn with_conductor(mut self, home: &Path, hint: &ActivityHintResponse) -> Self {
        if let Some(context) = &mut self.sampling {
            context.conductor_root = (!self.walk_idle
                && self.source.supports_conductor()
                && hint.session_attribution_enabled
                && hint.host_dispatch_supported)
                .then(|| Arc::new(home.join("conductor/workspaces")));
        }
        self
    }

    pub(crate) fn with_host_dispatch(
        mut self,
        home: &Path,
        cache: &SharedCache,
        hint: &ActivityHintResponse,
    ) -> Self {
        self = self.with_conductor(home, hint);
        if !self.walk_idle && hint.session_attribution_enabled && hint.host_dispatch_supported {
            let target = match self.source {
                SnapshotSource::ClaudeCode => &mut self.claude_title_metadata.t3_dispatch,
                SnapshotSource::Codex => &mut self.codex_title_metadata.t3_dispatch,
                SnapshotSource::Pi => return self,
            };
            *target = cache.t3_dispatch(home);
            if target.is_none() {
                crate::local_resource_diagnostics::pass_outcomes(|counts| counts.t3_no_map += 1);
            }
        }
        self
    }
}

impl SnapshotAccumulator {
    fn owned_fresh_start(&self) -> bool {
        match self.source {
            SnapshotSource::ClaudeCode => {
                !self.session_start.inherited_prefix() && self.claude_fork_parent.is_none()
            }
            SnapshotSource::Codex => !self.codex_is_fork,
            SnapshotSource::Pi => false,
        }
    }

    pub(in crate::snapshots) fn t3_dispatch(
        &self,
        path: &Path,
        map: Option<&T3Dispatch>,
    ) -> Option<HostDispatch> {
        let map = map?;
        let id = self.source_session_id.as_deref()?;
        let root = match self.source {
            SnapshotSource::ClaudeCode => {
                self.origin.entrypoint.as_deref() == Some(T3_ENTRYPOINT)
                    && self.claude_owned_session_id_observed
                    && !self.claude_owned_session_id_conflicted
                    && path.file_stem().and_then(|s| s.to_str()) == Some(id)
                    && self.origin.is_sidechain != Some(true)
                    && claude_subagent_identity(path).is_none()
            }
            SnapshotSource::Codex => {
                self.origin.originator.as_deref() == Some(T3_ORIGINATOR)
                    && self.origin.thread_source.as_deref() != Some("subagent")
                    && self.origin.source_subagent != Some(true)
                    && !self.codex_sidecar_identity_ambiguous
                    && !self.codex_creator_evidence_conflicted
            }
            SnapshotSource::Pi => false,
        };
        if !root {
            return None;
        }
        let session = map.get(self.source, id);
        let result = session.filter(|s| s.executed && !s.incomplete).map(|s| {
            let mut dispatch = s.dispatch;
            if !self.owned_fresh_start() {
                dispatch.opening = None;
            }
            dispatch
        });
        crate::local_resource_diagnostics::pass_outcomes(|counts| {
            counts.t3_omitted += u64::from(result.is_none());
            counts.t3_incomplete += u64::from(session.is_some_and(|s| s.incomplete));
            if let Some(sender) = result.and_then(|d| d.opening) {
                match sender {
                    Sender::Person => counts.t3_opening_person += 1,
                    Sender::Agent => counts.t3_opening_agent += 1,
                    Sender::App => counts.t3_opening_app += 1,
                    Sender::Schedule => counts.t3_opening_schedule += 1,
                }
            }
        });
        result
    }
}

pub(in crate::snapshots) fn load(home: &Path, facts: &mut Facts) -> Option<Arc<T3Dispatch>> {
    let path = t3_userdata_dir(home).join("statev2.sqlite");
    let before = SourceStamp::capture_sqlite(&path);
    let mut initial = Some(before.clone());
    facts
        .reuse_or_load(
            path.clone(),
            || {
                initial
                    .take()
                    .unwrap_or_else(|| SourceStamp::capture_sqlite(&path))
                    .ok_or_else(|| std::io::Error::other("unverified store"))
            },
            || {
                let result = match before.as_ref() {
                    Some(SourceStamp::Absent) => Err("absent"),
                    Some(stamp) => read(&path, stamp, Instant::now() + Duration::from_secs(1)),
                    None => Err("busy"),
                };
                let (state, threads, sessions) = match &result {
                    Ok(map) => ("ok", map.threads, map.len()),
                    Err(state) => (*state, 0, 0),
                };
                eprintln!("t3_dispatch state={state} threads={threads} bound_sessions={sessions}");
                result.map(Arc::new)
            },
        )
        .ok()
}

fn read(path: &Path, stamp: &SourceStamp, deadline: Instant) -> Result<T3Dispatch, &'static str> {
    let db = CodexSqliteRead::open_stamped(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        Duration::from_millis(100),
        Some(stamp),
    )
    .map_err(failure)?;
    let result = db.read_until(&deadline, query);
    // The progress callback runs periodically. Cover the final steps and
    // freezing the map too. Never publish a prefix or cache a late result.
    if Instant::now() >= deadline {
        crate::local_resource_diagnostics::pass_outcomes(|counts| counts.t3_deadline += 1);
        return Err("deadline");
    }
    let (map, after) = result.map_err(failure)?;
    after.map(|_| map).ok_or("busy")
}

fn failure(error: anyhow::Error) -> &'static str {
    use rusqlite::ErrorCode;
    match error
        .downcast_ref::<rusqlite::Error>()
        .and_then(|e| e.sqlite_error_code())
    {
        Some(
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked | ErrorCode::OperationInterrupted,
        ) => "busy",
        _ if error.downcast_ref::<crate::codex_scan_diagnostics::LoaderStage>()
            == Some(&crate::codex_scan_diagnostics::LoaderStage::Prepare) =>
        {
            "unsupported"
        }
        _ => "error",
    }
}

#[derive(Default)]
struct Flags {
    restarted: bool,
    scheduled: bool,
    agent: bool,
    linked: bool,
    server: bool,
    automatic: bool,
    notification: bool,
    person: bool,
}

fn classify(f: Flags) -> Option<Sender> {
    if f.restarted {
        None
    } else if f.scheduled {
        Some(Sender::Schedule)
    } else if f.agent && f.linked {
        Some(Sender::Agent)
    // Resume attaches a synthetic notification to a user web/mobile message.
    // A notification alone cannot turn that explicit user action into a wake.
    } else if f.automatic || (f.notification && !f.person) || (f.agent && f.server) {
        Some(Sender::App)
    } else if f.agent {
        Some(Sender::Agent)
    } else if f.person {
        Some(Sender::Person)
    } else {
        None
    }
}

// Scan attempts once across all threads, including old provider bindings.
// An attempt outliving its run must invalidate the binding even after a purge.
// Check restarts across the entire run, including still-pending attempts.
const SQL: &str = r#"
WITH bindings AS (
  SELECT json_extract(a.payload_json,'$.nativeThreadId') native_id,
         p.driver = 'codex' codex, a.run_id, a.attempt_id,
         json_extract(a.payload_json,'$.startedAt') IS NOT NULL started,
         json_extract(p.payload_json,'$.firstRunOrdinal') first_ordinal
  FROM orchestration_v2_projection_run_attempts a
  JOIN orchestration_v2_projection_provider_threads p ON p.provider_thread_id=a.provider_thread_id
  WHERE (p.driver='codex' OR p.driver GLOB 'claudeAgent*')
    AND json_type(a.payload_json,'$.nativeThreadId')='text'
), attempts AS (
  SELECT b.native_id, b.codex, b.run_id,
         b.started AND EXISTS (
           SELECT 1 FROM orchestration_v2_projection_provider_turns t WHERE t.run_attempt_id=b.attempt_id
         ) executed,
         r.ordinal = b.first_ordinal opening
  FROM bindings b
  LEFT JOIN orchestration_v2_projection_runs r ON r.run_id=b.run_id
), bound AS (
  SELECT native_id,codex,run_id,max(executed) executed,
         CASE WHEN max(executed AND opening) THEN 1
              WHEN max(opening IS NOT 0) THEN NULL ELSE 0 END opening
  FROM attempts GROUP BY 1,2,3
)
SELECT b.native_id, b.codex, b.executed, b.opening,
       h.thread_id IS NULL OR h.deleted_at IS NOT NULL OR m.message_id IS NULL,
       EXISTS (SELECT 1 FROM orchestration_v2_projection_run_attempts x
               WHERE x.run_id=b.run_id AND json_extract(x.payload_json,'$.reason')='steering_restart'),
       json_extract(m.payload_json,'$.scheduledTaskId') IS NOT NULL,
       json_extract(m.payload_json,'$.createdBy')='agent',
       json_extract(m.payload_json,'$.senderThreadId') IS NOT NULL OR json_type(m.payload_json,'$.linkedSender')='object',
       json_extract(m.payload_json,'$.creationSource')='server',
       json_extract(m.payload_json,'$.idleCompaction') IS NOT NULL
         OR json_type(m.payload_json,'$.delegatedCompletion')='object'
         OR json_extract(r.payload_json,'$.restartContinuationOfRunId') IS NOT NULL
         OR json_extract(r.payload_json,'$.usageLimitContinuationOfRunId') IS NOT NULL
         OR json_type(h.payload_json,'$.workflowRun')='object'
         OR json_extract(h.payload_json,'$.lineage.workflowStep')=1
         OR json_extract(m.payload_json,'$.createdBy')='system',
       json_extract(m.payload_json,'$.createdBy')='user'
         AND json_extract(m.payload_json,'$.creationSource') IN ('web','mobile'),
       (SELECT count(*) FROM orchestration_v2_projection_threads),
       json_type(m.payload_json,'$.notification')='object', h.thread_id IS NOT NULL
FROM bound b
LEFT JOIN orchestration_v2_projection_runs r ON r.run_id=b.run_id
LEFT JOIN orchestration_v2_projection_threads h ON h.thread_id=r.thread_id
LEFT JOIN orchestration_v2_projection_messages m ON m.message_id=json_extract(r.payload_json,'$.userMessageId')
"#;

fn query(c: &Connection) -> Result<T3Dispatch> {
    c.execute_batch("PRAGMA trusted_schema=OFF")?;
    let mut stmt = c
        .prepare(SQL)
        .context(crate::codex_scan_diagnostics::LoaderStage::Prepare)?;
    let mut rows = stmt.query([])?;
    let mut bindings: PerSource<Bindings> = Default::default();
    let mut threads = 0;
    while let Some(row) = rows.next()? {
        let flag = |i: usize| row.get::<_, Option<bool>>(i).map(Option::unwrap_or_default);
        let source = if flag(1)? {
            SnapshotSource::Codex
        } else {
            SnapshotSource::ClaudeCode
        };
        threads = row.get(12)?;
        let (bound, session) = bindings[source.slot()].entry(row.get(0)?).or_default();
        *bound |= flag(14)?;
        session.incomplete |= flag(4)?;
        if !flag(2)? || session.incomplete {
            continue;
        }
        session.executed = true;
        let sender = classify(Flags {
            restarted: flag(5)?,
            scheduled: flag(6)?,
            agent: flag(7)?,
            linked: flag(8)?,
            server: flag(9)?,
            automatic: flag(10)?,
            notification: flag(13)?,
            person: flag(11)?,
        });
        match row.get::<_, Option<bool>>(3)? {
            Some(true) => session.dispatch.opening = sender,
            Some(false) => {
                if let Some(s @ (Sender::Agent | Sender::App | Sender::Schedule)) = sender {
                    session.dispatch.followups[s as usize] = true;
                }
            }
            None => {}
        }
    }
    Ok(T3Dispatch {
        sessions: bindings.map(T3Dispatch::freeze),
        threads,
    })
}
