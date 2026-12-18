//! Claude Code request lines written again with an old time stamp: counted, never changed.
//!
//! Some Claude Code builds write earlier lines of a session into the same
//! transcript again, keeping their line ids and time stamps (seen when one
//! session was reopened from a second account). The composition reader
//! counts those requests a second time. This module only detects them: a
//! request line an hour or more older than the newest time already read in
//! its file is counted in `replay_suspect_requests`. No line is skipped and
//! none is counted again, so the reader's totals are unchanged. The only
//! extra read is the tail before each forward read, described below.
//!
//! "Newest time already read" needs no saved field. At the start of a read
//! it is the newest top-level time stamp of the complete lines in the
//! `FINGERPRINT_BYTES` before the read's offset, the bytes the checkpoint's
//! tail fingerprint covers; within the read it is the newest time of every
//! line that is not copied history. Real lines that arrive late (queued
//! prompts, hook output) are not requests and are never counted; a session
//! resumed after days has newer times and is never counted.
//!
//! The count is a lower bound. When the newest time is not in those bytes
//! (a read that starts inside a replayed block longer than them, or after
//! one very large line), the watch starts from an older time or none, and
//! the rest of that block is not counted. Its first part already was.

use super::checkpoint::FINGERPRINT_BYTES;
use super::decode::claude_never_counted;
use serde::de::IgnoredAny;
use std::borrow::Cow;
use std::fs::File;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// A request line this much older than the newest time read is counted.
pub(super) const REPLAY_AGE_SECS: i64 = 60 * 60;

/// A transcript line's own time, as the reader takes it.
#[derive(serde::Deserialize)]
struct Dated<'a> {
    #[serde(borrow, default)]
    timestamp: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    ts: Option<Cow<'a, str>>,
    /// Copied by a branch or fork: history, never a newest time.
    #[serde(rename = "forkedFrom", default)]
    forked_from: Option<IgnoredAny>,
}

/// The newest time read in one transcript, for one read of it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReplayWatch {
    latest: Option<i64>,
}

impl ReplayWatch {
    /// A read that starts at `offset` of `file`: the newest time in the
    /// bytes before it, and how many bytes that read (0 at the start of a
    /// file or when the bytes cannot be read; the watch then starts empty).
    pub(super) fn before(file: &File, offset: u64) -> (Self, u64) {
        let len = offset.min(FINGERPRINT_BYTES);
        if len == 0 {
            return (Self::default(), 0);
        }
        let mut bytes = vec![0u8; len as usize];
        let read = read_tail(file, offset - len, &mut bytes);
        bytes.truncate(read);
        (Self::from_tail(&bytes, offset == len), read as u64)
    }

    /// The newest top-level `timestamp` (else `ts`) of the complete Claude
    /// lines in `tail`, the bytes just before a read. Unless `at_start` (the
    /// bytes begin the file), the first piece is part of a line and is
    /// skipped; so is a line the reader never counts, a copied (`forkedFrom`)
    /// line and one that does not parse.
    pub(super) fn from_tail(tail: &[u8], at_start: bool) -> Self {
        let mut watch = Self::default();
        let mut lines = tail.split(|byte| *byte == b'\n');
        if !at_start {
            lines.next();
        }
        for line in lines {
            if line.is_empty() || claude_never_counted(line) {
                continue;
            }
            let Ok(dated) = serde_json::from_slice::<Dated>(line) else {
                continue;
            };
            if dated.forked_from.is_some() {
                continue;
            }
            let time = dated
                .timestamp
                .or(dated.ts)
                .and_then(|text| OffsetDateTime::parse(&text, &Rfc3339).ok());
            if let Some(time) = time {
                watch.note(time.unix_timestamp());
            }
        }
        watch
    }

    /// One line, in file order. `ts` is the line's time in unix seconds, or
    /// `None` when it has none or is copied history (copies keep their old
    /// times on purpose). `request` is true when the line starts a request
    /// the reader counts: an assistant line, not copied, whose message id
    /// differs from the previous assistant line's (`claude::handle_line`).
    /// Returns true when that request is an hour or more older than the
    /// newest time read before it.
    pub(super) fn line(&mut self, ts: Option<i64>, request: bool) -> bool {
        let Some(ts) = ts else {
            return false;
        };
        let replayed = request
            && self
                .latest
                .is_some_and(|latest| ts <= latest - REPLAY_AGE_SECS);
        self.note(ts);
        replayed
    }

    fn note(&mut self, ts: i64) {
        self.latest = Some(self.latest.map_or(ts, |latest| latest.max(ts)));
    }
}

/// Read up to `buf.len()` bytes at `at`; the count read (0 on error).
fn read_tail(file: &File, at: u64, buf: &mut [u8]) -> usize {
    let mut read = 0usize;
    while read < buf.len() {
        match read_at(file, &mut buf[read..], at + read as u64) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                read += count;
                #[cfg(test)]
                super::checkpoint::record_transcript_read(count as u64);
            }
        }
    }
    read
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

/// Without positional reads the watch starts empty: a shared file cursor is
/// never moved under the line reader.
#[cfg(not(unix))]
fn read_at(_file: &File, _buf: &mut [u8], _offset: u64) -> std::io::Result<usize> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(text: &str) -> i64 {
        OffsetDateTime::parse(text, &Rfc3339)
            .unwrap()
            .unix_timestamp()
    }

    #[test]
    fn tail_takes_the_newest_own_time_of_complete_lines() {
        let tail = concat!(
            // The end of a line cut by the window: skipped.
            r#"amp":"2026-10-01T23:00:00.000Z"}"#,
            "\n",
            r#"{"type":"user","timestamp":"2026-10-01T12:00:00.000Z"}"#,
            "\n",
            // A newer time nested in tool output is not the line's own.
            r#"{"type":"user","timestamp":"2026-10-01T11:00:00.000Z","toolUseResult":{"timestamp":"2026-10-01T22:00:00.000Z"}}"#,
            "\n",
            // Copied history is never the newest time.
            r#"{"type":"user","timestamp":"2026-10-01T21:00:00.000Z","forkedFrom":{"sessionId":"s0"}}"#,
            "\n",
            r#"{"type":"system","timestamp":"not a time"}"#,
            "\n",
        );
        let watch = ReplayWatch::from_tail(tail.as_bytes(), false);
        assert_eq!(watch.latest, Some(secs("2026-10-01T12:00:00Z")));
        // At the start of the file the first line is whole.
        let watch = ReplayWatch::from_tail(tail.as_bytes(), true);
        assert_eq!(watch.latest, Some(secs("2026-10-01T12:00:00Z")));
        let whole = concat!(r#"{"type":"user","ts":"2026-10-01T09:00:00Z"}"#, "\n");
        let watch = ReplayWatch::from_tail(whole.as_bytes(), true);
        assert_eq!(watch.latest, Some(secs("2026-10-01T09:00:00Z")));
        assert_eq!(
            ReplayWatch::from_tail(b"no times here\n", false).latest,
            None
        );
    }

    #[test]
    fn only_requests_an_hour_older_count() {
        let mut watch = ReplayWatch::default();
        let noon = secs("2026-10-01T12:00:00Z");
        // Nothing read yet: even an old request is not counted.
        assert!(!watch.line(Some(noon), true));
        // Minutes out of order: not counted.
        assert!(!watch.line(Some(noon - 10 * 60), true));
        // An old line that is not a request: not counted, and it never
        // lowers the newest time.
        assert!(!watch.line(Some(noon - 2 * 3600), false));
        // An old request: counted, at exactly an hour too.
        assert!(watch.line(Some(noon - 3600), true));
        assert!(watch.line(Some(noon - 30 * 86_400), true));
        // Copied history and undated lines: never counted.
        assert!(!watch.line(None, true));
        // Days later: a resumed session, not counted.
        assert!(!watch.line(Some(noon + 3 * 86_400), true));
        assert_eq!(watch.latest, Some(noon + 3 * 86_400));
    }
}
