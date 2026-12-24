//! The kinds_version 2 changed-days upload.
//!
//! A scope uploads when a commit changed its totals since the last
//! acknowledged upload, or when its last upload is a week old. The payload
//! carries only the days whose rows changed since that upload, plus
//! `retention_floor` (the oldest day still kept) so the server keeps every
//! day inside it. Parts, tools, files and sessions go as 30-day and
//! everything-kept totals. A state whose content equals the last
//! acknowledged one is not sent again (compared on a hash of the totals
//! without their commit generations, so a re-read that changed nothing does
//! not upload).
//!
//! The payload follows the server's field rules: only kinds_version 2 kinds
//! and parts (anything else is dropped and counted), labels and server names
//! display-safe and at most 64 characters (an unsafe or long add-on server
//! joins the "other add-ons" row; an unsafe tool row is dropped and counted).
//! One refused field would refuse the whole scope's upload every day.

use super::super::measure::date_ymd;
use super::super::{BUCKET_TIMEZONE, CHARS_PER_TOKEN, COUNTER_SOURCE};
use super::aggregate::{
    date_of, day_of, merge_file_totals, AggregateRef, Bucket, Day, FileTotals, Slot, Window,
};
use super::checkpoint::{name_hash, read_json, write_json};
use super::file::Source;
use super::harvest::Run;
use super::scope::{scope_file_stem, Scope};
use super::window_upload::Gate;
use super::{
    COLLECTOR_VERSION, MAX_TOOL_LABEL_CHARS, UPLOAD_STALENESS_SECS, UPLOAD_TOP_FILES,
    UPLOAD_TOP_SERVERS, UPLOAD_TOP_SESSIONS, UPLOAD_TOP_TOOLS,
};
use crate::composition_kinds::{Kind, Part};
use crate::context_footprint::sha256_hex;
use crate::snapshot_client::NamesFrom;
use crate::snapshots::SnapshotUploadPolicy;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Advertised on the existing fresh activity hint only after backend admission.
pub(super) const DETAILS_CONTRACT: &str = "context_composition_details:v1";
pub(super) fn details_enabled(contract: Option<&str>) -> bool {
    contract == Some(DETAILS_CONTRACT)
}

pub(super) trait Uploader {
    fn post_windows(
        &mut self,
        _body: &[u8],
        _attempts: u32,
    ) -> Result<super::window_upload::Reply> {
        anyhow::bail!("session days unavailable")
    }
    fn binding_current(&self, _destination: &str) -> bool {
        true
    }
    /// Read right before each upload: false once the app is paused. What was
    /// not sent stays owed.
    fn source_on(&self) -> bool {
        true
    }
    fn window_hint(&mut self) -> Result<super::window_upload::FetchedHint> {
        Ok(Default::default())
    }
    /// The signed-in account, as the counter's saved state names it. Without
    /// one no name goes: the day saved for it cannot be looked up.
    fn names_account(&self) -> Option<String> {
        None
    }
    fn upload(&mut self, request: &Value) -> Result<UploadReceipt>;
}

/// What one accepted upload cost and changed, for the run's metrics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct UploadReceipt {
    /// Request body bytes sent.
    pub(super) payload_bytes: u64,
    /// The server's `daily_rollup_rows_written`, when it reported one.
    pub(super) rows_written: Option<u64>,
}

/// Where and how a source uploads in this run.
pub(super) struct UploadTarget<'a> {
    pub(super) uploader: &'a mut dyn Uploader,
    pub(super) machine_id: &'a str,
    /// Device, machine and server: an upload acknowledged by another
    /// destination does not count here.
    pub(super) destination: &'a str,
    pub(super) policy: SnapshotUploadPolicy,
    pub(super) details_enabled: bool,
    /// The server accepts withheld totals.
    pub(super) names_withheld: bool,
    /// The first day whose names may go, as the server says in this pass for
    /// this account on this Mac: the first full day after a change, since the
    /// day of a change cannot be split. `ALL_DAYS` when it sets no limit.
    /// `None`: not known in this pass.
    pub(super) names_first: Option<Day>,
    /// The first day that may go, when an earlier account's history stays
    /// behind. Totals on this Mac keep every day.
    pub(super) start: Option<Day>,
}

/// Names of every day may go, and so may the all-time rows, which hold no days.
pub(super) const ALL_DAYS: Day = Day::MIN;

impl UploadTarget<'_> {
    pub(super) fn post_windows(
        &mut self,
        bytes: &[u8],
        attempts: u32,
        units: usize,
        pieces: usize,
        stats: &mut super::harvest::SourceStats,
    ) -> Result<super::window_upload::Reply> {
        stats.count("units", units);
        stats.count("pieces", pieces);
        stats.count("bytes", bytes.len());
        self.uploader.post_windows(bytes, attempts)
    }

    /// Whom a receipt is for: this destination, from its start on. Days left
    /// out under another start are not received.
    pub(super) fn receipt_key(&self) -> String {
        match self.start {
            Some(first) => format!("{}|from {first}", self.destination),
            None => self.destination.to_string(),
        }
    }

    /// A start was saved for this destination, as a folder's receipt shows,
    /// and is no longer: the saved sign-in state was lost, rebuilt or put
    /// back from an older copy. Which days are this account's own is then not
    /// known, so the folder waits for a new sign-in, which uploads to a
    /// destination of its own. Nothing saved beside the receipt is trusted to
    /// say otherwise.
    pub(super) fn start_lost(&self, receipt: Option<&UploadAck>) -> bool {
        let from_a_start = |ack: &UploadAck| {
            let rest = ack.destination.strip_prefix(self.destination);
            rest.is_some_and(|rest| rest.starts_with("|from "))
        };
        self.start.is_none() && receipt.is_some_and(from_a_start)
    }

    /// The first day whose names go, when labels are on. `None` sends no name.
    pub(super) fn names_from(&self) -> Option<Day> {
        self.names_first.filter(|_| self.policy.names())
    }

    /// Whether the 7-day and the 30-day file list go by name on `today`: each
    /// once every day it covers may be named.
    pub(super) fn lists_named(&self, today: Day) -> (bool, bool) {
        let window = Window::ending(today);
        let window = self.start.map_or(window, |first| window.starting(first));
        let named = |floor: Day| self.names_from().is_some_and(|from| from <= floor);
        (
            // The 7-day list goes only with details.
            self.details_enabled && named(window.floor.max(today - 6)),
            named(window.period_floor),
        )
    }

    /// Labels are on, but from which day is not known in this pass. The
    /// server replaces its rows with what is sent, so nothing goes: rows
    /// without names would erase good ones.
    pub(super) fn names_unknown(&self) -> bool {
        self.policy.names() && self.names_first.is_none()
    }
}

/// The server's first day with names as a day here.
pub(super) fn first_named_day(answered: NamesFrom) -> Option<Day> {
    match answered {
        NamesFrom::Unknown => None,
        NamesFrom::EveryDay => Some(ALL_DAYS),
        NamesFrom::Day(day) => Some(day),
    }
}

fn day_or_none<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Day>, D::Error> {
    let saved = Box::<RawValue>::deserialize(d)?;
    Ok(serde_json::from_str(saved.get()).ok())
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(super) struct UploadAck {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) windows: BTreeMap<String, super::window_upload::Receipt>,
    #[serde(default)]
    pub(super) details_enabled: bool,
    /// `None` on an ack from before this field: treated as matching, so an
    /// upgrade alone does not resend every scope.
    /// Needed: an unchanged scope returns before `state_sha`, so a flip would wait for staleness.
    #[serde(default)]
    pub(super) names_enabled: Option<bool>,
    /// The first day with names this upload was built with. None when it went
    /// without names, on a receipt from before this field, and for a value
    /// that is no day: the rest of the receipt still counts.
    #[serde(
        default,
        deserialize_with = "day_or_none",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) names_from: Option<Day>,
    pub(super) generation: u64,
    pub(super) state_sha: String,
    pub(super) posted_at: i64,
    pub(super) destination: String,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct AckWrite {
    pub(super) bytes: u64,
    pub(super) frozen_uncompressed: u64,
    pub(super) receipts_uncompressed: u64,
}

impl UploadAck {
    // A lost serialization can be rebuilt under a higher sequence. If
    // reading the file itself fails, leave the whole scope for another pass.
    pub(super) fn load(path: &Path) -> std::io::Result<Option<Self>> {
        match read_json(path) {
            Ok(saved) => Ok(saved),
            Err(()) => {
                let mut file = std::fs::File::open(path)?;
                std::io::copy(&mut file, &mut std::io::sink())?;
                eprintln!("session_days ack_lost=1");
                Ok(None)
            }
        }
    }

    /// `load`, with the file's stamp when the file did not change during the
    /// read (no stamp for a missing or lost file).
    pub(super) fn load_stamped(path: &Path) -> std::io::Result<(Option<Self>, Option<AckStamp>)> {
        let before = ack_stamp(path);
        let saved = Self::load(path)?;
        let stamp = before.filter(|b| saved.is_some() && ack_stamp(path).as_ref() == Some(b));
        Ok((saved, stamp))
    }

    /// Held size, charged against the pass's hand-off bound.
    pub(super) fn accounted_bytes(&self) -> usize {
        let entry = std::mem::size_of::<(String, super::window_upload::Receipt)>();
        self.windows
            .iter()
            .map(|(key, receipt)| entry + key.len() + receipt.heap_bytes())
            .sum::<usize>()
            + self.state_sha.len()
            + self.destination.len()
    }

    pub(super) fn save(&self, path: &Path) -> std::io::Result<AckWrite> {
        if self.windows.is_empty() {
            return Ok(AckWrite {
                bytes: write_json(path, self)?,
                ..Default::default()
            });
        }
        let bytes = super::checkpoint::write_packed(path, self)?;
        Ok(AckWrite {
            bytes,
            frozen_uncompressed: 0,
            receipts_uncompressed: super::checkpoint::json_bytes(&self.windows),
        })
    }

    /// Whether names would now go from another first day than in this upload.
    /// A receipt that does not say counts as another day, never as the same.
    fn names_day_moved(&self, target: &UploadTarget) -> bool {
        target.policy.names() && self.names_from != target.names_from()
    }

    /// Whether the same totals would now upload differently. Another first
    /// day with names counts too: the names are replaced in the next pass,
    /// not at the weekly refresh.
    pub(super) fn upload_shape_changed(&self, target: &UploadTarget, now: i64) -> bool {
        let day = |at: i64| {
            let at = OffsetDateTime::from_unix_timestamp(at).ok()?;
            Some(day_of(at.date()))
        };
        self.details_enabled != target.details_enabled
            || self
                .names_enabled
                .is_some_and(|names| names != target.policy.names())
            || self.names_day_moved(target)
            // A file list goes by name from the day its last unnamed day
            // leaves it. A quiet folder would miss that day otherwise.
            || day(now).zip(day(self.posted_at)).is_some_and(|(today, then)| {
                target.lists_named(then) != target.lists_named(today)
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UploadOutcome {
    Uploaded,
    Unchanged,
    Failed,
}

/// What an upload did, and the rows it left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UploadResult {
    pub(super) outcome: UploadOutcome,
    pub(super) ack: AckWrite,
    /// Rows naming a kind or part outside kinds_version 2.
    pub(super) dropped_non_v2: u64,
    /// Rows or labels the server's text rules would refuse.
    pub(super) dropped_unsafe: u64,
    /// Set when the upload was accepted.
    pub(super) receipt: Option<UploadReceipt>,
    /// Nothing went because the folder's start was lost.
    pub(super) start_lost: bool,
    /// Left out under a start date: the folder has no day since the start.
    pub(super) left_no_day: bool,
    /// The receipts could not be read, so a lost start would not show.
    pub(super) receipt_unread: bool,
}

impl UploadResult {
    fn only(outcome: UploadOutcome) -> Self {
        Self {
            outcome,
            ack: AckWrite::default(),
            dropped_non_v2: 0,
            dropped_unsafe: 0,
            receipt: None,
            start_lost: false,
            left_no_day: false,
            receipt_unread: false,
        }
    }
}

/// Rows left out of one payload.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Dropped {
    pub(super) non_v2: u64,
    pub(super) unsafe_text: u64,
}

/// A receipts file's identity, size and modification time as it was read or
/// written: a copy kept within a pass is used only while the file has them.
pub(super) type AckStamp = ((u64, u64), u64, super::checkpoint::Stamp);

pub(super) fn ack_stamp(path: &Path) -> Option<AckStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((
        super::checkpoint::file_identity(&metadata),
        metadata.len(),
        super::checkpoint::stamp(&metadata),
    ))
}

pub(super) fn ack_path(state_dir: &Path, source: Source, scope_id: &str) -> PathBuf {
    state_dir
        .join("scopes")
        .join(format!("{}.upload.json", scope_file_stem(source, scope_id)))
}

/// Write the account's start on a folder's receipt in a pass that sends
/// nothing yet, as an upload would: `start_lost` then still finds it. Nothing
/// counts as sent, so the first pass that uploads sends every day since.
pub(super) fn note_start(path: &Path, target: &UploadTarget) -> std::io::Result<AckWrite> {
    let prior = UploadAck::load(path)?.unwrap_or_default();
    let destination = target.receipt_key();
    if target.start.is_none() || prior.destination == destination {
        return Ok(AckWrite::default());
    }
    let noted = UploadAck {
        windows: prior.windows,
        destination,
        ..Default::default()
    };
    noted.save(path)
}

/// Upload one scope if it changed (or is stale), and record the ack.
#[cfg(test)]
pub(super) fn upload_scope(
    state_dir: &Path,
    source: Source,
    scope: &Scope,
    target: &mut UploadTarget,
    now: OffsetDateTime,
    window: Window,
) -> UploadResult {
    upload_checked(
        state_dir, source, scope, target, now, window, None, None, None,
    )
}

#[expect(clippy::too_many_arguments, reason = "one upload's inputs")]
pub(super) fn upload_checked(
    state_dir: &Path,
    source: Source,
    scope: &Scope,
    target: &mut UploadTarget,
    now: OffsetDateTime,
    window: Window,
    roster: Option<&crate::snapshot_roots::confirmed::Scope>,
    pass: Option<(&Run, &Gate)>,
    mut handed: Option<&mut super::scope::Handed>,
) -> UploadResult {
    let path = ack_path(state_dir, source, &scope.scope_id);
    let kept = handed
        .as_deref_mut()
        .and_then(|handed| handed.take_ack(&scope.scope_id, &path));
    let (mut prior, stamp) = match kept {
        Some((ack, stamp)) => (Some(ack), Some(stamp)),
        None => match UploadAck::load_stamped(&path) {
            Ok(read) => read,
            Err(_) => {
                return UploadResult {
                    receipt_unread: true,
                    ..UploadResult::only(UploadOutcome::Failed)
                };
            }
        },
    };
    let mut disk = OnDisk::Prior;
    let result = upload_known(
        scope, source, target, now, window, roster, pass, &path, &mut prior, &mut disk,
    );
    // The receipts as this upload leaves the file, for the same pass's send.
    let kept = match disk {
        OnDisk::Prior => prior.zip(stamp),
        OnDisk::Written(ack, stamp) => stamp.map(|stamp| (ack, stamp)),
        OnDisk::Unknown => None,
    };
    if let (Some(handed), Some((ack, stamp))) = (handed, kept) {
        handed.keep_ack(&scope.scope_id, stamp, ack);
    }
    result
}

/// What the receipts file holds after an upload.
enum OnDisk {
    /// Untouched: the prior receipts.
    Prior,
    Written(UploadAck, Option<AckStamp>),
    /// A write that may have failed.
    Unknown,
}

/// `upload_checked` once the prior receipts are known.
#[expect(clippy::too_many_arguments, reason = "one upload's inputs")]
fn upload_known(
    scope: &Scope,
    source: Source,
    target: &mut UploadTarget,
    now: OffsetDateTime,
    window: Window,
    roster: Option<&crate::snapshot_roots::confirmed::Scope>,
    pass: Option<(&Run, &Gate)>,
    path: &Path,
    prior: &mut Option<UploadAck>,
    disk: &mut OnDisk,
) -> UploadResult {
    if target.start_lost(prior.as_ref()) {
        // The receipt stays as it is: it is what remembers the start.
        return UploadResult {
            start_lost: true,
            ..UploadResult::only(UploadOutcome::Unchanged)
        };
    }
    let window = target.start.map_or(window, |first| window.starting(first));
    if window.floor > window.today {
        return UploadResult::only(UploadOutcome::Unchanged);
    }
    let receipt_key = target.receipt_key();
    let ack = prior.as_ref().filter(|ack| ack.destination == receipt_key);
    let now_secs = now.unix_timestamp();
    let stale = ack.map_or(true, |ack| {
        now_secs - ack.posted_at >= UPLOAD_STALENESS_SECS
    });
    let acked_generation = ack.map_or(0, |ack| ack.generation);
    let changed = scope
        .agg
        .day_generation
        .values()
        .any(|generation| *generation > acked_generation);
    let shape_changed = ack
        .as_ref()
        .is_some_and(|ack| ack.upload_shape_changed(target, now_secs));
    if !stale && !changed && !shape_changed {
        return UploadResult::only(UploadOutcome::Unchanged);
    }
    let state_sha = state_sha(
        scope,
        target.names_from(),
        target.lists_named(window.today),
        target.details_enabled,
        target.names_withheld && target.names_from() != Some(ALL_DAYS),
    );
    if let Some(ack) = ack.filter(|ack| !stale && ack.state_sha == state_sha) {
        if roster.is_some_and(|r| !r.current()) {
            return UploadResult::only(UploadOutcome::Failed);
        }
        // Same content as acknowledged (a re-read that changed nothing):
        // move the acknowledgment forward instead of uploading.
        let advanced = UploadAck {
            generation: scope.generation,
            names_from: target.names_from(),
            ..ack.clone()
        };
        return UploadResult {
            ack: save_kept(advanced, path, disk),
            ..UploadResult::only(UploadOutcome::Unchanged)
        };
    }
    let mut settled = UploadAck {
        windows: BTreeMap::new(),
        details_enabled: target.details_enabled,
        names_enabled: Some(target.policy.names()),
        names_from: target.names_from(),
        generation: scope.generation,
        state_sha,
        posted_at: now_secs,
        destination: receipt_key,
    };
    if target.start.is_some() && !scope.agg.days.keys().any(|(day, _)| window.contains(*day)) {
        // Not used since the start: settled until it is.
        settled.windows = prior.take().unwrap_or_default().windows;
        return UploadResult {
            ack: save_kept(settled, path, disk),
            left_no_day: true,
            ..UploadResult::only(UploadOutcome::Unchanged)
        };
    }
    let (request, dropped) = build_request(scope, source, target, now, window, acked_generation);
    let failed = UploadResult {
        outcome: UploadOutcome::Failed,
        ack: AckWrite::default(),
        dropped_non_v2: dropped.non_v2,
        dropped_unsafe: dropped.unsafe_text,
        receipt: None,
        start_lost: false,
        left_no_day: false,
        receipt_unread: false,
    };
    let Ok(payload) = serde_json::to_value(&request) else {
        return failed;
    };
    if roster.is_some_and(|r| !r.current()) {
        return failed;
    }
    // The account can change, and the app can be paused, between two folders
    // of one pass. The pause is read last, after any wait for an account change.
    let send = |target: &mut UploadTarget| {
        let on = target.uploader.source_on();
        on.then(|| target.uploader.upload(&payload).ok()).flatten()
    };
    let sent = match pass {
        Some((run, gate)) => gate.admitted(run, source, target, send),
        None => Some(send(target)),
    };
    let Some(receipt) = sent.flatten() else {
        return failed;
    };
    let uploaded = UploadResult {
        outcome: UploadOutcome::Uploaded,
        receipt: Some(receipt),
        ..failed
    };
    settled.windows = prior.take().unwrap_or_default().windows;
    // If this write fails the upload still landed; the next run sends the
    // same days again, which replaces them with the same values.
    UploadResult {
        ack: save_kept(settled, path, disk),
        ..uploaded
    }
}

/// Save the receipts and record what the file now holds.
fn save_kept(mut ack: UploadAck, path: &Path, disk: &mut OnDisk) -> AckWrite {
    let Ok(write) = ack.save(path) else {
        *disk = OnDisk::Unknown;
        return AckWrite::default();
    };
    // The file no longer holds a legacy piece cache.
    super::window_upload::as_saved(&mut ack);
    *disk = OnDisk::Written(ack, ack_stamp(path));
    write
}

/// Hash of everything an upload is built from (not the commit generations),
/// written straight into the hash. The same value as `sha256_hex` over the
/// stored totals, the scope info and the first day sent by name.
fn state_sha(
    scope: &Scope,
    names_from: Option<Day>,
    lists: (bool, bool),
    details_enabled: bool,
    files_withheld: bool,
) -> String {
    use sha2::{Digest, Sha256};
    struct Hashing(Sha256);
    impl std::io::Write for Hashing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut hashing = Hashing(Sha256::new());
    let totals = AggregateRef {
        agg: &scope.agg,
        generations: false,
    };
    let _ = serde_json::to_writer(&mut hashing, &totals);
    hashing.0.update([0]);
    let _ = serde_json::to_writer(&mut hashing, &scope.info);
    hashing.0.update([0]);
    let labels = match names_from {
        None => "no-labels".into(),
        Some(ALL_DAYS) => "labels".into(),
        // The same totals upload differently once a list goes by name.
        Some(from) => format!("labels {from} {} {}", lists.0, lists.1),
    };
    hashing.0.update(labels.as_bytes());
    hashing.0.update([0]);
    if details_enabled {
        hashing.0.update(DETAILS_CONTRACT.as_bytes());
    }
    if files_withheld {
        hashing.0.update(b"\0top_files_withheld");
    }
    format!("{:x}", hashing.0.finalize())
}

// -------------------------------------------------------------------------
// Payload.
// -------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct DailyRow {
    pub(super) date: String,
    pub(super) category: String,
    pub(super) events: u64,
    pub(super) tokens_entered_est: u64,
    pub(super) residency_weighted_tokens_est: u64,
    pub(super) image_count: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct FileRow {
    pub(super) relative_path_or_name: String,
    pub(super) category: String,
    pub(super) events: u64,
    pub(super) tokens_entered_est: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) last_accessed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) part: Option<String>,
    pub(super) events_30d: u64,
    pub(super) tokens_entered_est_30d: u64,
    /// Sessions that read the file in the window and in the 30-day period;
    /// a subagent's transcript counts as its parent session.
    pub(super) session_count: u64,
    pub(super) session_count_30d: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct SessionRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) top_tool: Option<SessionTool>,
    pub(super) session_id_hash: String,
    pub(super) source_session_id: String,
    pub(super) top_kind_tokens_entered_est: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) started_at: Option<String>,
    pub(super) total_tokens_entered_est: u64,
    pub(super) top_kind: String,
    pub(super) in_30d: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct SessionTool {
    pub(super) label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) server_label: Option<String>,
    pub(super) kind: String,
    pub(super) tokens_entered_est: u64,
}

/// A file's actual totals in the seven UTC calendar days ending at scan day.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct FileWindowRow {
    pub(super) relative_path_or_name: String,
    pub(super) category: String,
    pub(super) part: Option<String>,
    pub(super) events: u64,
    pub(super) tokens_entered_est: u64,
    pub(super) session_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) last_accessed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct PartRow {
    pub(super) kind: String,
    pub(super) part: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) server: Option<String>,
    pub(super) window: &'static str,
    pub(super) events: u64,
    pub(super) tokens_entered_est: u64,
    pub(super) residency_weighted_tokens_est: u64,
    pub(super) image_count: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct ToolRow {
    pub(super) label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) server: Option<String>,
    pub(super) kind: String,
    pub(super) window: &'static str,
    pub(super) calls: u64,
    pub(super) distinct_sessions: u64,
    pub(super) tokens_entered_est: u64,
}

/// Every kept file's totals while their names are not sent. No session count:
/// distinct sessions do not add up across files.
#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub(super) struct TopFilesWithheld {
    pub(super) files: u64,
    pub(super) events: u64,
    pub(super) tokens: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub(super) struct RequestV2 {
    pub(super) agent_source: String,
    pub(super) machine_id: String,
    pub(super) workspace_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workspace_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workspace_label_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) repository_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) repository_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) repository_label_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) repository_identity_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workspace_kind: Option<String>,
    pub(super) config_hash: String,
    pub(super) window_start: String,
    pub(super) window_end: String,
    pub(super) bucket_timezone: String,
    pub(super) captured_at: String,
    pub(super) collector_version: String,
    pub(super) counter_source: String,
    pub(super) daily_aggregates: Vec<DailyRow>,
    /// Omitted, not empty, while names are hidden: `[]` means measured empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) top_files: Option<Vec<FileRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) top_files_withheld: Option<TopFilesWithheld>,
    pub(super) sessions: Vec<SessionRow>,
    pub(super) kinds_version: u8,
    pub(super) parts: Vec<PartRow>,
    pub(super) tools: Vec<ToolRow>,
    pub(super) session_count_window: u64,
    pub(super) session_count_30d: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) top_files_7d: Option<Vec<FileWindowRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) top_files_withheld_7d: Option<TopFilesWithheld>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) sessions_7d: Option<Vec<SessionRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) session_count_7d: Option<u64>,
    pub(super) retention_floor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) history_reset_at: Option<String>,
    pub(super) upload_mode: &'static str,
}

/// Methodology fingerprint of the kinds_version 2 reader.
pub(super) fn config_hash_v2(agent_source: &str) -> String {
    let kinds = Kind::V2
        .iter()
        .map(|kind| kind.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let mut descriptor = format!(
        "chars_per_token={CHARS_PER_TOKEN};images=vision_v1;fallback=520/1040;bucket_tz={BUCKET_TIMEZONE};kinds={kinds};upload=changed_days"
    );
    if agent_source == Source::Claude.label() {
        descriptor += ";attachments=rendered_v1;queued=blocks_v1;skip=bare_hook_cancel_v1";
    } else if agent_source == Source::Codex.label() {
        descriptor += ";codex_surface=v1";
    }
    sha256_hex(&[COUNTER_SOURCE, agent_source, COLLECTOR_VERSION, &descriptor])
}

/// Empty for a day that is no date, as an unclear start is.
pub(super) fn ymd(day: Day) -> String {
    date_of(day).map(date_ymd).unwrap_or_default()
}

fn iso(ts: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|ts| ts.format(&Rfc3339).ok())
}

// -------------------------------------------------------------------------
// The server's field rules, on the client.
// -------------------------------------------------------------------------

/// The longest tool label or add-on server name the server accepts.
pub(super) const MAX_SERVER_CHARS: usize = 64;
const MAX_LABEL_CHARS: usize = 255;
const MAX_FILE_NAME_CHARS: usize = 512;

/// Display-safe text as the server keeps it: whitespace normalized, no
/// forbidden fragment, at most `max` characters, and no space left at the
/// end by the cap.
fn safe_text(raw: &str, max: usize) -> Option<String> {
    let text = crate::context_footprint::safe_text(raw, max)?;
    let text = text.trim_end();
    (!text.is_empty()).then(|| text.to_string())
}

/// A kinds_version 2 kind. The reader classifies with kinds_version 2 only
/// (a debug build stops on anything else when the line is read); this guard
/// keeps a release build's upload acceptable if one ever slips through.
fn is_v2(kind: Kind) -> bool {
    Kind::V2.contains(&kind)
}

/// A part the server accepts under `kind`.
fn part_of(kind: Kind, part: Part) -> bool {
    is_v2(kind) && part.kind() == Some(kind)
}

/// An add-on server name as sent (whitespace normalized), or `None` when it
/// is unsafe or longer than the server accepts.
pub(super) fn safe_server(raw: &str) -> Option<String> {
    let text = safe_text(raw, usize::MAX)?;
    (text.chars().count() <= MAX_SERVER_CHARS).then_some(text)
}

/// A repository label the server accepts: display-safe text, not a git
/// remote, no path separators.
fn safe_repository_label(raw: &str) -> Option<String> {
    let text = safe_text(raw, MAX_LABEL_CHARS)?;
    let lowered = text.to_ascii_lowercase();
    let remote = lowered.contains("://")
        || text.split_once('@').is_some_and(|(user, rest)| {
            !user.is_empty() && !user.contains(' ') && rest.contains(':')
        });
    (!remote && !text.contains('/') && !text.contains('\\')).then_some(text)
}

/// A file name the server accepts: display-safe, relative, no `..` part.
pub(super) fn safe_file_name(raw: &str) -> Option<String> {
    let text = safe_text(raw, MAX_FILE_NAME_CHARS)?;
    let absolute =
        text.starts_with(['/', '\\', '~']) || text.contains(":/") || text.contains(":\\");
    let parent = text.replace('\\', "/").split('/').any(|part| part == "..");
    (!absolute && !parent).then_some(text)
}

pub(super) fn build_request(
    scope: &Scope,
    source: Source,
    target: &UploadTarget,
    now: OffsetDateTime,
    window: Window,
    acked_generation: u64,
) -> (RequestV2, Dropped) {
    let mut dropped = Dropped::default();
    let agg = &scope.agg;
    let changed_days: BTreeSet<Day> = agg
        .day_generation
        .iter()
        .filter(|(day, generation)| **generation > acked_generation && window.contains(**day))
        .map(|(day, _)| *day)
        .collect();
    let daily_aggregates: Vec<DailyRow> = agg
        .days
        .iter()
        // Zero rows (left by a full re-read) are sent too: they replace
        // the server's earlier values for that day and kind.
        .filter(|((day, _), _)| changed_days.contains(day))
        .filter(|((_, kind), _)| {
            let keep = is_v2(*kind);
            dropped.non_v2 += u64::from(!keep);
            keep
        })
        .map(|((day, kind), bucket)| DailyRow {
            date: ymd(*day),
            category: kind.as_str().to_string(),
            events: bucket.events,
            tokens_entered_est: bucket.tokens,
            residency_weighted_tokens_est: bucket.residency,
            image_count: bucket.images,
        })
        .collect();
    let window_start = changed_days.first().copied().unwrap_or(window.today);
    let names_from = target.names_from();
    // Without a day of its own, a folder's label goes with the first tool named
    // since: a daily row alone may hold lines whose time is not known. It is a
    // name like the others: both label settings have to be on.
    let workspace_labels = names_from.is_some_and(|from| {
        // Days ahead of today (a clock that ran fast) prove nothing.
        let first = from.max(target.start.unwrap_or(ALL_DAYS));
        let days = first..=window.today;
        let mut tools = agg.sessions.values().filter_map(|s| s.tools.as_ref());
        first == ALL_DAYS
            || tools.any(|tools| tools.keys().any(|(day, _)| days.contains(day)))
            || (agg.day_tools.keys()).any(|(day, tool)| days.contains(day) && !tool.is_empty())
    });
    let identity = &scope.info.identity;
    let mut checked = |label: Option<&String>, safe: fn(&str) -> Option<String>| {
        let label = label.filter(|_| workspace_labels)?;
        let safe = safe(label);
        dropped.unsafe_text += u64::from(safe.is_none());
        safe
    };
    let repository_label = checked(identity.repository_label.as_ref(), safe_repository_label);
    let directory_label = checked(identity.workspace_label.as_ref(), |raw| {
        safe_text(raw, MAX_LABEL_CHARS)
    });
    let (workspace_label, workspace_label_source) = match (&repository_label, directory_label) {
        (Some(label), _) => (Some(label.clone()), Some("repository".to_string())),
        (None, Some(label)) => (Some(label), Some("directory_name".to_string())),
        (None, None) => (None, None),
    };
    // The all-time totals hold no days, so they cannot be limited to a start:
    // the 30-day ones go in their place.
    let recent_only = target.start.is_some();
    let own_start = |mut rows: Vec<SessionRow>| {
        if let Some(first) = target.start.map(ymd) {
            for row in &mut rows {
                row.started_at = row.started_at.take().filter(|at| *at >= first);
            }
        }
        rows
    };
    let (sessions, session_count_window, session_count_30d) = build_sessions(
        scope,
        window,
        names_from.filter(|_| target.details_enabled),
        &mut dropped,
    );
    let short_window = Window {
        floor: window.floor.max(window.today - 6),
        period_floor: window.floor.max(window.today - 6),
        today: window.today,
    };
    // The server takes a list's file names or its withheld totals, not both: a
    // list goes by name once every day it covers may be named.
    let named = |window: Window| names_from.is_some_and(|from| from <= window.period_floor);
    let withheld = |window: Window, recent_only: bool| {
        (target.names_withheld && !named(window))
            .then(|| files_withheld(scope, window, recent_only))
    };
    let top_files = named(window).then(|| {
        // The server also requires each file's all-time values. Those cannot be
        // limited to the days with names, so they repeat the 30-day ones.
        let recent_only = recent_only || names_from != Some(ALL_DAYS);
        let days = Window {
            floor: if recent_only {
                window.period_floor
            } else {
                window.floor
            },
            ..window
        };
        build_files(scope, days, recent_only, &mut dropped)
    });
    let top_files_withheld = withheld(window, recent_only);
    let (top_files_7d, top_files_withheld_7d, sessions_7d, session_count_7d) = if target
        .details_enabled
    {
        let files = named(short_window).then(|| {
            build_files(scope, short_window, true, &mut dropped)
                .into_iter()
                .map(|row| FileWindowRow {
                    relative_path_or_name: row.relative_path_or_name,
                    category: row.category,
                    part: row.part,
                    events: row.events_30d,
                    tokens_entered_est: row.tokens_entered_est_30d,
                    session_count: row.session_count_30d,
                    last_accessed_at: row.last_accessed_at,
                })
                .collect()
        });
        let withheld = withheld(short_window, true);
        let (sessions, count, _) = build_sessions(scope, short_window, names_from, &mut dropped);
        (files, withheld, Some(own_start(sessions)), Some(count))
    } else {
        (None, None, None, None)
    };
    let mut tools = Vec::new();
    if let Some(from) = names_from {
        tools = build_tools(
            scope,
            window,
            from,
            "30d",
            from == ALL_DAYS && !recent_only,
            &mut dropped,
        );
        if target.details_enabled {
            // Reuse bounded daily totals; no transcript or state-file reads.
            tools.extend(build_tools(
                scope,
                short_window,
                from,
                "7d",
                false,
                &mut dropped,
            ));
        }
    }
    let request = RequestV2 {
        agent_source: source.label().to_string(),
        machine_id: target.machine_id.to_string(),
        workspace_hash: scope.info.workspace_hash.clone(),
        workspace_label,
        workspace_label_source,
        repository_hash: identity.repository_hash.clone(),
        repository_label_source: repository_label
            .as_ref()
            .and(identity.repository_label_source.clone()),
        repository_label,
        repository_identity_source: identity.repository_identity_source.clone(),
        workspace_kind: identity.workspace_kind.clone(),
        config_hash: config_hash_v2(source.label()),
        window_start: ymd(window_start),
        window_end: ymd(window.today),
        bucket_timezone: BUCKET_TIMEZONE.to_string(),
        captured_at: now
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
        collector_version: COLLECTOR_VERSION.to_string(),
        counter_source: COUNTER_SOURCE.to_string(),
        daily_aggregates,
        top_files,
        top_files_withheld,
        sessions: own_start(sessions),
        kinds_version: 2,
        parts: build_parts(scope, window, names_from, recent_only, &mut dropped),
        tools,
        top_files_7d,
        top_files_withheld_7d,
        sessions_7d,
        session_count_7d,
        session_count_window,
        session_count_30d,
        // What the server may drop: age only, never a later first day.
        retention_floor: ymd(Window::ending(window.today).floor),
        history_reset_at: if recent_only {
            // A folder that restarted later than that covers less.
            Some(ymd(window
                .period_floor
                .max(scope.history_reset_at.unwrap_or(Day::MIN))))
        } else {
            scope.history_reset_at.map(ymd)
        },
        upload_mode: "changed_days",
    };
    (request, dropped)
}

fn build_parts(
    scope: &Scope,
    window: Window,
    names_from: Option<Day>,
    recent_only: bool,
    dropped: &mut Dropped,
) -> Vec<PartRow> {
    let agg = &scope.agg;
    let mut period: BTreeMap<Slot, Bucket> = BTreeMap::new();
    for ((day, slot), bucket) in &agg.day_parts {
        if *day >= window.period_floor && *day <= window.today {
            let mut slot = slot.clone();
            // An earlier day's add-ons count in the row without a name.
            if names_from.is_none_or(|from| *day < from) {
                slot.server = None;
            }
            add_bucket(period.entry(slot).or_default(), bucket);
        }
    }
    let named = names_from.is_some();
    let mut rows = part_rows(&period, "30d", named, dropped);
    let (all, named) = if recent_only {
        // The copy of a limited upload is all-time by name only; it goes
        // without add-on names like the totals it stands for.
        (&period, named && names_from == Some(ALL_DAYS))
    } else {
        (&agg.all_parts, names_from == Some(ALL_DAYS))
    };
    let all = part_rows(all, "all", named, dropped);
    if recent_only && all.is_empty() {
        // Known empty: one zero row, always of the same part. Without a row
        // the server keeps the totals it has.
        let part = Part::OtherCommands;
        rows.extend(part.kind().map(|kind| PartRow {
            kind: kind.as_str().to_string(),
            part: part.as_str().to_string(),
            server: None,
            window: "all",
            events: 0,
            tokens_entered_est: 0,
            residency_weighted_tokens_est: 0,
            image_count: 0,
        }));
    }
    rows.extend(all);
    rows
}

fn add_bucket(into: &mut Bucket, other: &Bucket) {
    into.events += other.events;
    into.tokens += other.tokens;
    into.residency += other.residency;
    into.images += other.images;
}

fn part_rows(
    totals: &BTreeMap<Slot, Bucket>,
    period: &'static str,
    labels: bool,
    dropped: &mut Dropped,
) -> Vec<PartRow> {
    // Add-on servers: the top safe ones by tokens keep their (normalized)
    // name; the rest (and all of them without label consent) merge into
    // the "other add-ons" row.
    let mut servers: BTreeMap<String, u64> = BTreeMap::new();
    let mut unsafe_servers: BTreeSet<&str> = BTreeSet::new();
    for (slot, bucket) in totals {
        if let Some(server) = slot.server.as_deref() {
            match safe_server(server) {
                Some(name) => *servers.entry(name).or_default() += bucket.tokens,
                None => {
                    unsafe_servers.insert(server);
                }
            }
        }
    }
    if labels {
        dropped.unsafe_text += unsafe_servers.len() as u64;
    }
    let mut ranked: Vec<(String, u64)> = servers.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let named: BTreeSet<String> = ranked
        .into_iter()
        .take(if labels { UPLOAD_TOP_SERVERS } else { 0 })
        .map(|(server, _)| server)
        .collect();
    let mut merged: BTreeMap<(Kind, Part, Option<String>), Bucket> = BTreeMap::new();
    for (slot, bucket) in totals {
        if bucket.is_zero() {
            continue;
        }
        if !part_of(slot.kind, slot.part) {
            // A kinds_version 1 kind or part, stored by an older build.
            dropped.non_v2 += 1;
            continue;
        }
        let server = slot
            .server
            .as_deref()
            .and_then(safe_server)
            .filter(|server| slot.part == Part::Addon && named.contains(server));
        add_bucket(
            merged.entry((slot.kind, slot.part, server)).or_default(),
            bucket,
        );
    }
    let mut rows: Vec<PartRow> = merged
        .into_iter()
        .map(|((kind, part, server), bucket)| PartRow {
            kind: kind.as_str().to_string(),
            part: part.as_str().to_string(),
            server,
            window: period,
            events: bucket.events,
            tokens_entered_est: bucket.tokens,
            residency_weighted_tokens_est: bucket.residency,
            image_count: bucket.images,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.tokens_entered_est
            .cmp(&a.tokens_entered_est)
            .then_with(|| (&a.kind, &a.part, &a.server).cmp(&(&b.kind, &b.part, &b.server)))
    });
    rows
}

fn build_tools(
    scope: &Scope,
    window: Window,
    names_from: Day,
    period_label: &'static str,
    include_all: bool,
    dropped: &mut Dropped,
) -> Vec<ToolRow> {
    let agg = &scope.agg;
    let floor = window.period_floor.max(names_from);
    let mut period: BTreeMap<&str, (u64, u64, Option<Kind>)> = BTreeMap::new();
    for ((day, tool), totals) in &agg.day_tools {
        if *day >= floor && *day <= window.today {
            let entry = period.entry(tool).or_default();
            entry.0 += totals.calls;
            entry.1 += totals.tokens;
            entry.2 = totals.kind.or(entry.2);
        }
    }
    let mut period_sessions: BTreeMap<&str, u64> = BTreeMap::new();
    for ((tool, _), last) in &agg.tool_sessions {
        if *last >= floor {
            *period_sessions.entry(tool).or_default() += 1;
        }
    }
    let mut rows: Vec<ToolRow> = Vec::new();
    let mut period_rows = Vec::new();
    for (tool, (calls, tokens, kind)) in period {
        let Some(kind) = kind else { continue };
        let sessions = period_sessions.get(tool).copied().unwrap_or(0);
        if let Some(row) = tool_row(tool, kind, period_label, calls, sessions, tokens, dropped) {
            period_rows.push(row);
        }
    }
    rows.extend(top_tools(period_rows));
    let mut all_rows = Vec::new();
    for (tool, totals) in agg.all_tools.iter().filter(|_| include_all) {
        let Some(kind) = totals.kind else { continue };
        if totals.calls == 0 && totals.tokens == 0 {
            continue;
        }
        let row = tool_row(
            tool,
            kind,
            "all",
            totals.calls,
            totals.sessions,
            totals.tokens,
            dropped,
        );
        all_rows.extend(row);
    }
    rows.extend(top_tools(all_rows));
    rows
}

fn top_tools(mut rows: Vec<ToolRow>) -> Vec<ToolRow> {
    rows.sort_by(|a, b| {
        b.tokens_entered_est
            .cmp(&a.tokens_entered_est)
            .then_with(|| a.label.cmp(&b.label))
    });
    // One row per (server, label): truncated or normalized labels may
    // collide.
    let mut seen = BTreeSet::new();
    rows.retain(|row| seen.insert((row.server.clone(), row.label.clone())));
    rows.truncate(UPLOAD_TOP_TOOLS);
    rows
}

/// One tool row, or `None` when its kind is outside kinds_version 2 or its
/// label is not display-safe (counted).
fn tool_row(
    tool: &str,
    kind: Kind,
    period: &'static str,
    calls: u64,
    sessions: u64,
    tokens: u64,
    dropped: &mut Dropped,
) -> Option<ToolRow> {
    if !is_v2(kind) {
        dropped.non_v2 += 1;
        return None;
    }
    let Some(label) = safe_text(tool, MAX_TOOL_LABEL_CHARS) else {
        dropped.unsafe_text += 1;
        return None;
    };
    // An add-on tool is `<server>/<tool>`: its server must be safe and fit
    // whole in the label.
    let server = match tool.split_once('/') {
        None => None,
        Some((raw, _)) => match safe_server(raw) {
            Some(server) if label.starts_with(&format!("{server}/")) => Some(server),
            _ => {
                dropped.unsafe_text += 1;
                return None;
            }
        },
    };
    Some(ToolRow {
        label,
        server,
        kind: kind.as_str().to_string(),
        window: period,
        calls,
        distinct_sessions: sessions,
        tokens_entered_est: tokens,
    })
}

// Only the five FilesRead parts can pass the upload filter. Keep the
// totals once per name and only the ranking tokens separately per part.
#[derive(Default)]
struct FileRank {
    all: FileTotals,
    recent: FileTotals,
    parts: [Option<Part>; 5],
    tokens: [u64; 5],
}

impl FileRank {
    fn add_part(&mut self, part: Part, tokens: u64) {
        let i = self
            .parts
            .iter()
            .position(|p| p.is_none() || *p == Some(part))
            .expect("room for every FilesRead part");
        self.parts[i] = Some(part);
        self.tokens[i] += tokens;
    }

    fn part(&self) -> Option<Part> {
        self.parts
            .iter()
            .zip(self.tokens)
            .filter_map(|(&part, tokens)| Some((part?, tokens)))
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            .map(|(part, _)| part)
    }
}

fn build_files(
    scope: &Scope,
    window: Window,
    recent_only: bool,
    dropped: &mut Dropped,
) -> Vec<FileRow> {
    let mut top = BTreeMap::new();
    for (name, rank) in all_file_rows(scope, window, recent_only, dropped) {
        let tokens = rank.all.tokens.max(rank.recent.tokens);
        top.insert((std::cmp::Reverse(tokens), name), rank);
        if top.len() > UPLOAD_TOP_FILES {
            top.pop_last();
        }
    }
    let mut rows = Vec::with_capacity(top.len());
    for ((std::cmp::Reverse(tokens), name), rank) in top {
        let (all, recent) = (rank.all, rank.recent);
        rows.push(FileRow {
            relative_path_or_name: name,
            category: Kind::FilesRead.as_str().to_string(),
            events: all.events.max(recent.events),
            tokens_entered_est: tokens,
            last_accessed_at: all.last.or(recent.last).and_then(iso),
            part: rank.part().map(|part| part.as_str().to_string()),
            events_30d: recent.events,
            tokens_entered_est_30d: recent.tokens,
            session_count: 0,
            session_count_30d: 0,
        });
    }
    let mut counted = window;
    if recent_only {
        counted.floor = window.period_floor;
    }
    count_file_sessions(scope, counted, &mut rows);
    rows
}

/// Summed before the top-file cut, over the rows names-on would rank.
fn files_withheld(scope: &Scope, window: Window, recent_only: bool) -> TopFilesWithheld {
    let mut totals = TopFilesWithheld {
        files: 0,
        events: 0,
        tokens: 0,
    };
    for (_, rank) in all_file_rows(scope, window, recent_only, &mut Dropped::default()) {
        totals.files += 1;
        totals.events += rank.all.events.max(rank.recent.events);
        totals.tokens += rank.all.tokens.max(rank.recent.tokens);
    }
    totals
}

fn all_file_rows(
    scope: &Scope,
    window: Window,
    recent_only: bool,
    dropped: &mut Dropped,
) -> impl Iterator<Item = (String, FileRank)> {
    let agg = &scope.agg;
    // Names were resolved when their lines were read; this only keeps the
    // server's rules. A top file is a file read (a `files_read` part).
    let mut unsafe_names = 0u64;
    let mut non_v2 = 0u64;
    let mut keep = |path: &str, kind: Kind, part: Part| -> Option<String> {
        if !part_of(kind, part) || kind != Kind::FilesRead {
            non_v2 += 1;
            return None;
        }
        let name = safe_file_name(path);
        unsafe_names += u64::from(name.is_none());
        name
    };
    let mut by_name = BTreeMap::<String, FileRank>::new();
    for (key, totals) in agg.all_files.iter().filter(|_| !recent_only) {
        let Some(name) = keep(&key.path, key.kind, key.part) else {
            continue;
        };
        let row = by_name.entry(name).or_default();
        merge_file_totals(&mut row.all, totals);
        row.add_part(key.part, totals.tokens);
    }
    for ((day, key), totals) in &agg.day_files {
        if *day < window.period_floor || *day > window.today {
            continue;
        }
        let Some(name) = keep(&key.path, key.kind, key.part) else {
            continue;
        };
        let row = by_name.entry(name).or_default();
        merge_file_totals(&mut row.recent, totals);
        row.add_part(key.part, if recent_only { totals.tokens } else { 0 });
    }
    dropped.non_v2 += non_v2;
    dropped.unsafe_text += unsafe_names;
    by_name
        .into_iter()
        .filter(|(_, row)| row.all.events != 0 || row.recent.events != 0)
}

/// Fill top-file counts from the incremental membership multiset.
fn count_file_sessions(scope: &Scope, window: Window, rows: &mut [FileRow]) {
    let mut sessions: BTreeMap<&str, (BTreeSet<u64>, BTreeSet<u64>)> = rows
        .iter()
        .map(|row| (row.relative_path_or_name.as_str(), Default::default()))
        .collect();
    let by_hash: BTreeMap<u32, &str> = rows
        .iter()
        .map(|row| {
            let name = row.relative_path_or_name.as_str();
            (name_hash(name), name)
        })
        .collect();
    for (hash, session, day) in &scope.file_sessions {
        if !window.contains(*day) {
            continue;
        }
        let Some(path) = by_hash.get(hash) else {
            continue;
        };
        if let Some((all, recent)) = sessions.get_mut(path) {
            all.insert(*session);
            if *day >= window.period_floor {
                recent.insert(*session);
            }
        }
    }
    // In-memory test scopes can be assembled without a persisted manifest.
    for checkpoint in scope.files.values() {
        for (hash, session, day) in super::scope::checkpoint_members(checkpoint) {
            if !window.contains(day) {
                continue;
            }
            if let Some((all, recent)) = by_hash.get(&hash).and_then(|name| sessions.get_mut(name))
            {
                all.insert(session);
                if day >= window.period_floor {
                    recent.insert(session);
                }
            }
        }
    }
    let counts: BTreeMap<String, (u64, u64)> = sessions
        .into_iter()
        .map(|(name, (all, recent))| (name.to_string(), (all.len() as u64, recent.len() as u64)))
        .collect();
    for row in rows {
        if let Some((all, recent)) = counts.get(&row.relative_path_or_name) {
            row.session_count = *all;
            row.session_count_30d = *recent;
        }
    }
}

pub(super) fn plain_session_id(id: &str) -> bool {
    id.len() <= 255
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
        && !id.contains("..")
}

/// The top sessions of each period (their union), with the period counts.
/// Only kinds_version 2 tokens count; a session with none is left out.
fn build_sessions(
    scope: &Scope,
    window: Window,
    names_from: Option<Day>,
    dropped: &mut Dropped,
) -> (Vec<SessionRow>, u64, u64) {
    struct Row<'a> {
        id: &'a str,
        started: Option<i64>,
        total: u64,
        recent: u64,
        top: Kind,
        top_tokens: u64,
    }
    let mut rows: Vec<Row> = Vec::new();
    for (id, totals) in &scope.agg.sessions {
        if !plain_session_id(id) {
            dropped.unsafe_text += 1;
            continue;
        }
        let mut per_kind: BTreeMap<Kind, u64> = BTreeMap::new();
        let mut total = 0u64;
        let mut recent = 0u64;
        let mut other = 0u64;
        for (day, kinds) in &totals.days {
            if !window.contains(*day) {
                continue;
            }
            for (kind, tokens) in kinds {
                if !is_v2(*kind) {
                    other += tokens;
                    continue;
                }
                *per_kind.entry(*kind).or_default() += tokens;
                total += tokens;
                if *day >= window.period_floor {
                    recent += tokens;
                }
            }
        }
        let mut top: Option<(Kind, u64)> = None;
        for (kind, tokens) in per_kind {
            if top.is_none_or_less(tokens) {
                top = Some((kind, tokens));
            }
        }
        match top.filter(|_| total > 0) {
            Some((top, top_tokens)) => rows.push(Row {
                id,
                started: totals.started,
                total,
                recent,
                top,
                top_tokens,
            }),
            None if other > 0 => dropped.non_v2 += 1,
            None => {}
        }
    }
    let count_window = rows.len() as u64;
    let count_30d = rows.iter().filter(|row| row.recent > 0).count() as u64;
    let mut by_total: Vec<&Row> = rows.iter().collect();
    by_total.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.id.cmp(b.id)));
    let mut by_recent: Vec<&Row> = rows.iter().filter(|row| row.recent > 0).collect();
    by_recent.sort_by(|a, b| b.recent.cmp(&a.recent).then_with(|| a.id.cmp(b.id)));
    let mut picked = BTreeSet::new();
    let mut out = Vec::new();
    for row in by_total
        .into_iter()
        .take(UPLOAD_TOP_SESSIONS)
        .chain(by_recent.into_iter().take(UPLOAD_TOP_SESSIONS))
    {
        if !picked.insert(row.id) {
            continue;
        }
        out.push(SessionRow {
            top_tool: names_from
                .and_then(|from| session_top_tool(scope, row.id, window, from, dropped)),
            session_id_hash: format!("sha256:{}", sha256_hex(&[row.id])),
            source_session_id: row.id.to_string(),
            top_kind_tokens_entered_est: row.top_tokens,
            started_at: row.started.and_then(iso),
            total_tokens_entered_est: row.total,
            top_kind: row.top.as_str().to_string(),
            in_30d: row.recent > 0,
        });
    }
    (out, count_window, count_30d)
}

trait TopKind {
    fn is_none_or_less(&self, tokens: u64) -> bool;
}

impl TopKind for Option<(Kind, u64)> {
    fn is_none_or_less(&self, tokens: u64) -> bool {
        self.map_or(true, |(_, best)| tokens > best)
    }
}

/// Largest tool by entered tokens, never call frequency. Incomplete histories,
/// sessions with a day before `names_from` (its tokens are in the same row)
/// and unsafe winners are omitted rather than replaced by a guessed runner-up.
fn session_top_tool(
    scope: &Scope,
    id: &str,
    window: Window,
    names_from: Day,
    dropped: &mut Dropped,
) -> Option<SessionTool> {
    let session = scope.agg.sessions.get(id)?;
    let tools = session.tools.as_ref()?;
    let mut days = session.days.iter().map(|(day, _)| *day);
    if days.any(|day| window.contains(day) && day < names_from) {
        return None;
    }
    let mut totals: BTreeMap<&str, (Kind, u64)> = BTreeMap::new();
    for ((day, tool), (kind, tokens)) in tools {
        if window.contains(*day) {
            let entry = totals.entry(tool).or_insert((*kind, 0));
            entry.0 = *kind;
            entry.1 += tokens;
        }
    }
    let (tool, (kind, tokens)) = totals
        .into_iter()
        .max_by(|a, b| a.1 .1.cmp(&b.1 .1).then_with(|| b.0.cmp(a.0)))?;
    if tokens == 0 {
        return None;
    }
    let row = tool_row(tool, kind, "all", 0, 0, tokens, dropped)?;
    Some(SessionTool {
        label: row.label,
        server_label: row.server,
        kind: row.kind,
        tokens_entered_est: tokens,
    })
}

#[cfg(test)]
mod tests;
