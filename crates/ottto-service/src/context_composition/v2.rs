//! The new-lines composition reader (kinds_version 2).
//!
//! Per-file checkpoints remember offsets and parse state (open tool calls,
//! residency and copied-history mode); normal later runs read added lines,
//! and full reads of rewritten files share a daily budget.
//! Daily rows and part, tool, file and session totals live in per-scope local
//! state, and uploads send only the days that changed.
//!
//! - `reader`: whole-line reader (length at open, complete lines only).
//! - `decode`: typed borrowed views of transcript lines and the text
//!   measurement over them, with no whole-line `Value` trees.
//! - `claude`, `codex`: the per-line handlers, resumable at any line.
//! - `aggregate`: per-scope totals and the residency of open lines.
//! - `checkpoint`: per-file checkpoints, file pins and the run record.
//! - `scope`: the stable repository scope a file belongs to.
//! - `harvest`: three scheduled slots per UTC day (gate, budgets,
//!   discovery, commit per scope).
//! - `upload`: the changed-days kinds_version 2 payload.
//!
//! Methodology changes apply forward only: a checkpoint keeps its offset
//! when the parser changes, so old bytes are never read twice.
//!
mod aggregate;
mod checkpoint;
mod claude;
mod codex;
mod decode;
mod file;
mod harvest;
mod health;
mod reader;
mod recent;
pub(crate) use recent::recent_scopes;
mod replay;
mod scope;
mod upload;
mod window_start;
pub(crate) use window_start::StartMemory;
mod window_upload;
pub(crate) use window_upload::{finish_window_switch, window_credential_change};

pub use harvest::run_context_composition_worker;
pub(crate) use harvest::saved_start;
pub(super) use harvest::spawn_v2_sync;

use std::time::Duration;

/// Local state folder, under the composition state folder.
const STATE_DIR: &str = "v2";
/// Bumped when the local state layout changes incompatibly; a mismatch reads
/// as bad state (the scope is set aside and counted, never a failure or a
/// re-read). Once released, a layout change must ship a migration of the old
/// state instead of a bump: a bump would set every scope aside.
const STATE_SCHEMA: u32 = 1;
/// Parser identity recorded on each checkpoint at its first read. Changing it
/// never re-reads old bytes. Retained for older checkpoint readers on rollback.
const PARSER_VERSION: &str = "context-composition-reader-v2.1";
const COLLECTOR_VERSION: &str = "context-composition-0.2.0";

// Run gate.
/// The loop waits this long between ordinary wakes.
const WAKE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Fixed UTC slots start at 00, 08 and 16 UTC.
/// A day holds exactly three, so no slot crosses midnight.
const RUN_SLOT_SECS: i64 = 8 * 60 * 60;
/// The daemon must have been up this long before a run, so a start-up burst
/// never stacks on other start-up work. With no saved run, the first import
/// step ends the wait sooner.
const MIN_UPTIME: Duration = Duration::from_secs(15 * 60);
/// Wall-clock cap for one run. A cut run commits the scopes it finished; the
/// rest continues the next run.
const RUN_WALL_CAP: Duration = Duration::from_secs(30 * 60);

// Budgets.
/// Full reads of files rewritten in place, per day.
/// New bytes are not capped.
const REPAIR_BYTES_PER_DAY: u64 = 1024 * 1024 * 1024;

// Retention.
/// Daily rows kept (the server's capture-window cap).
const KEEP_DAYS: i32 = 92;
/// Days of per-day file, tool and part maps (the 30-day period).
const PERIOD_DAYS: i32 = 30;
/// Session days the server keeps, today included.
const SESSION_DAYS: i32 = 14;
/// A Claude record with no `forkedFrom` marker dated more than this before
/// its transcript was born (or first seen) was copied from an earlier
/// transcript (a resume, a restored file): it adds residency only. Copies
/// keep their original timestamps.
const COPIED_SLACK_SECS: i64 = 60;
/// Pins and checkpoints of files gone this long are dropped. One whose file
/// has a compressed copy stays `KEEP_DAYS`, like the daily rows it counted.
const FORGET_MISSING_DAYS: i32 = 30;

// Upload.
const UPLOAD_TOP_FILES: usize = 100;
const UPLOAD_TOP_SESSIONS: usize = 50;
const UPLOAD_TOP_TOOLS: usize = 20;
const UPLOAD_TOP_SERVERS: usize = 10;
const MAX_TOOL_LABEL_CHARS: usize = 64;
/// Re-upload at least this often when nothing changed.
const UPLOAD_STALENESS_SECS: i64 = 7 * 24 * 60 * 60;

#[cfg(test)]
mod tests;

pub(crate) use harvest::thread_cpu_micros;

#[cfg(test)]
pub(crate) fn source_labels_for_test() -> [&'static str; 2] {
    [file::Source::Claude.label(), file::Source::Codex.label()]
}
