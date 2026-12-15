//! One Claude transcript's opening, read once more for the MCP tool-name
//! catalog: the deferred MCP tool names each roster row counted before the
//! first response, exactly as the start row's `deferred_count` and
//! `deferred_chars` count them.
//!
//! The read goes through the scan's own parser and Claude line handler into
//! a fresh accumulator, from byte 0 to the line on which the first response
//! is seen (the opening's positive closure), within the file's length at
//! open and never past a trailing fragment. It writes nothing: no index,
//! store, upload or checkpoint. The roster's names reach a thread-local sink
//! that exists only during this read.

use super::mcp_roster::{with_catalog_sink, CatalogList, CatalogSkip};
use crate::snapshots::scan::lines::parser::JsonlReaderStep;
use crate::snapshots::sources::claude::line::{
    claude_fork_line_provenance, ClaudeForkLineProvenance,
};
use crate::snapshots::{rfc3339_unix_nanos, OwnedJsonlParser, SnapshotSource};
use serde_json::Value;
use std::fs::File;
use std::ops::Range;
use std::path::Path;

/// A root record this much older than its file's birth was copied in
/// (the same slack as the start row's file-birth rule).
const COPIED_BY_BIRTH_SLACK_NANOS: i128 = 60 * 1_000_000_000;

/// Claude Code's bookkeeping record types, which carry no time. An undated
/// record of one of these types is skipped only when it carries no
/// attachment (the roster's name input, whatever the outer type); the
/// roster takes no name from these types otherwise. Any other undated owned
/// record in the opening, including a type Claude Code adds later, makes
/// the opening undated: a later timestamp never stands in for it.
const UNDATED_BOOKKEEPING: [&str; 14] = [
    "agent-name",
    "ai-title",
    "api-request-blob",
    "api-request-route",
    "atis-latch",
    "bridge-session",
    "custom-title",
    "data-flow-records",
    "file-history-snapshot",
    "last-prompt",
    "relocated",
    "session-owner",
    "summary",
    "tools-used",
];

/// What one opening read gave.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CatalogOpening {
    /// The opening's lists; `start_nanos` is its earliest owned timestamp.
    Lists {
        start_nanos: i128,
        lists: Vec<Result<CatalogList, CatalogSkip>>,
    },
    /// No first response within the file's length at open, or a first
    /// response without usage.
    Unclosed,
    /// An owned record in the opening other than Claude Code's bookkeeping
    /// has no time, or none has one.
    Undated,
    /// Copied history: an inherited prefix, an invalid fork marker, a first
    /// request that continues an earlier one (`base`) or a record older than
    /// the file's birth.
    NotOwned,
    /// A line in the opening is not JSON or not UTF-8: it cannot be ruled
    /// out as evidence.
    Malformed,
    /// The caller's permit ended during the read; nothing is kept.
    Stopped,
    /// The roster saturated, so no count is exact.
    Saturated,
    /// The opening started before collection was allowed.
    BeforeConsent,
    /// The file opened now is not the regular file listed (replaced or a
    /// link since), or was born outside the window it was listed in.
    OutsideWindow,
}

/// The file's birth in Unix nanoseconds, when the platform reports one.
pub(crate) fn file_birth_nanos(metadata: &std::fs::Metadata) -> Option<i128> {
    let created = metadata.created().ok()?;
    let since = created.duration_since(std::time::UNIX_EPOCH).ok()?;
    i128::try_from(since.as_nanos())
        .ok()
        .filter(|nanos| *nanos > 0)
}

/// Opens `path` for reading without following a final symlink.
fn open_no_follow(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// The file object behind `metadata` (device and inode), where the
/// platform has one.
fn object_identity(metadata: &std::fs::Metadata) -> Option<[u64; 2]> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some([metadata.dev(), metadata.ino()])
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

/// Reads `path`'s opening once. `object` is the file object it was listed
/// as (device and inode), `window` the birth window it was listed in;
/// `allowed_since` the first instant collection was allowed; `keep` is
/// checked before each parser step. Returns the outcome and the bytes read.
/// An I/O error is returned as is; the caller does not read the file again.
pub(crate) fn replay_claude_opening(
    path: &Path,
    object: Option<[u64; 2]>,
    window: &Range<i128>,
    allowed_since: i128,
    keep: &dyn Fn() -> bool,
) -> std::io::Result<(CatalogOpening, u64)> {
    let file = open_no_follow(path)?;
    let metadata = file.metadata()?;
    let listed = metadata.is_file() && (object.is_none() || object_identity(&metadata) == object);
    let birth = file_birth_nanos(&metadata).filter(|birth| window.contains(birth));
    let (true, Some(birth)) = (listed, birth) else {
        return Ok((CatalogOpening::OutsideWindow, 0));
    };
    // The scan's own Claude open: the roster on, the birth read from this
    // opened file's metadata; no other read.
    let mut parser = OwnedJsonlParser::open_plain(file, path, SnapshotSource::ClaudeCode, None)
        .map_err(std::io::Error::other)?;
    parser.reader.set_extent_limit(metadata.len());
    let mut region = Region::default();
    let (closed, sink) = with_catalog_sink(|| -> std::io::Result<Option<bool>> {
        loop {
            if !keep() {
                return Ok(None);
            }
            let step = parser.with_line_sink(
                |value| region.observe(value, birth),
                |reader, sink| reader.step_lines_with_raw(sink, None),
            )?;
            if parser.accumulator.claude_response_sequence >= 1 {
                return Ok(Some(true));
            }
            // A response without usage ends the opening too: never read on.
            if region.responded || matches!(step, JsonlReaderStep::Complete(_)) {
                return Ok(Some(false));
            }
        }
    });
    let read = parser.reader.consumed_bytes();
    let report = &parser.reader.report;
    let outcome = match closed? {
        None => Err(CatalogOpening::Stopped),
        Some(false) => Err(CatalogOpening::Unclosed),
        Some(true) => region.outcome(
            report.malformed_json_line_count + report.invalid_utf8_line_count > 0,
            parser.accumulator.session_start.inherited_prefix(),
            allowed_since,
        ),
    };
    let outcome = match outcome {
        Ok(start_nanos) => match parser.accumulator.session_start.mcp_catalog_lists(sink) {
            Some(lists) => CatalogOpening::Lists { start_nanos, lists },
            None => CatalogOpening::Saturated,
        },
        Err(outcome) => outcome,
    };
    Ok((outcome, read))
}

/// What the opening's lines showed, seen before the line handler applies
/// each of them.
#[derive(Default)]
struct Region {
    /// Earliest valid timestamp over owned records.
    start: Option<i128>,
    /// An owned record, other than bookkeeping, without a valid timestamp.
    undated: bool,
    /// A malformed fork marker.
    invalid: bool,
    /// An owned record more than the slack older than the file's birth, or
    /// a first request that continues an earlier one.
    copied: bool,
    /// An assistant record was seen.
    responded: bool,
}

impl Region {
    /// `Ok(start)` when the opening's lists may be read, else the verdict.
    fn outcome(
        &self,
        malformed: bool,
        inherited: bool,
        allowed_since: i128,
    ) -> Result<i128, CatalogOpening> {
        if malformed {
            return Err(CatalogOpening::Malformed);
        }
        if self.copied || self.invalid || inherited {
            return Err(CatalogOpening::NotOwned);
        }
        match self.start {
            Some(_) if self.undated => Err(CatalogOpening::Undated),
            None => Err(CatalogOpening::Undated),
            Some(start) if start < allowed_since => Err(CatalogOpening::BeforeConsent),
            Some(start) => Ok(start),
        }
    }

    fn observe(&mut self, value: &Value, birth: i128) {
        match claude_fork_line_provenance(value) {
            ClaudeForkLineProvenance::Inherited => return,
            ClaudeForkLineProvenance::Invalid => {
                self.invalid = true;
                return;
            }
            ClaudeForkLineProvenance::None => {}
        }
        // The fields `note_time` reads, in its order.
        let at = ["/timestamp", "/created_at", "/message/created_at"]
            .into_iter()
            .find_map(|pointer| value.pointer(pointer).and_then(Value::as_str))
            .and_then(rfc3339_unix_nanos);
        let kind = value.get("type").and_then(Value::as_str);
        self.responded |= kind == Some("assistant");
        // A first request that continues an earlier one: history was copied.
        if kind == Some("api-request") && value.get("base").is_some() {
            self.copied = true;
        }
        if let Some(at) = at {
            self.start = Some(self.start.map_or(at, |start| start.min(at)));
            self.copied |= at < birth - COPIED_BY_BIRTH_SLACK_NANOS;
        } else if value.get("attachment").is_some()
            || !kind.is_some_and(|kind| UNDATED_BOOKKEEPING.contains(&kind))
        {
            self.undated = true;
        }
    }
}

#[cfg(test)]
mod tests;
