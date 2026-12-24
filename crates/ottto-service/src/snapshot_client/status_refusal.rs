//! What a refused agent status upload may say in the service log.

use super::snapshot_error_indexes;
use serde_json::Value;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// The most of a refusal reply that is read, in bytes and in time. A reply cut
/// here does not parse, and the log then names the status and the rows only.
const REPLY_BYTES: u64 = 64 * 1024;
const REPLY_WAIT: Duration = Duration::from_secs(2);

/// The kinds of failed check a refusal reply may name in `errors[].type`.
const REFUSED_CHECKS: [&str; 10] = [
    "extra_forbidden",
    "missing",
    "value_error",
    "literal_error",
    "too_long",
    "string_too_long",
    "string_type",
    "string_pattern_mismatch",
    "greater_than_equal",
    "less_than_equal",
];

/// The fields of a status row, for the one a refusal names. Deeper names stay
/// out: some are map keys, such as model names, and not fixed words.
const ROW_FIELDS: [&str; 14] = [
    "source",
    "status",
    "collection_method",
    "captured_at",
    "expires_at",
    "account",
    "model",
    "quota_windows",
    "credit_balances",
    "context",
    "runtime_defaults",
    "capabilities",
    "plan_observations",
    "diagnostics",
];

/// The word of `known` that the reply gives at `pointer`: `none` when it gives
/// nothing there, `other` when the word is not known.
fn fixed_word(body: &Value, pointer: &str, known: &[&'static str]) -> &'static str {
    let Some(given) = body.pointer(pointer) else {
        return "none";
    };
    known
        .iter()
        .copied()
        .find(|word| given == word)
        .unwrap_or("other")
}

/// Set while a refusal reply is being read, so a reply that never ends holds
/// one thread and one connection, however many uploads are refused after it.
static READING: AtomicBool = AtomicBool::new(false);

/// The first `REPLY_BYTES` of the reply, or nothing when they take longer than
/// `wait` or an earlier reply is still being read. One read of a chunked or
/// compressed reply can wait on the socket many times, so a thread of its own
/// does the reading and the upload never waits longer.
fn reply_excerpt(
    reader: impl Read + Send + 'static,
    wait: Duration,
    reading: &'static AtomicBool,
) -> Vec<u8> {
    if reading.swap(true, Ordering::AcqRel) {
        return Vec::new();
    }
    let (sender, receiver) = mpsc::channel();
    let started = std::thread::Builder::new()
        .name("status-refusal".to_string())
        .spawn(move || {
            let mut reply = Vec::new();
            let _ = reader.take(REPLY_BYTES).read_to_end(&mut reply);
            reading.store(false, Ordering::Release);
            let _ = sender.send(reply);
        });
    if started.is_err() {
        reading.store(false, Ordering::Release);
    }
    receiver.recv_timeout(wait).unwrap_or_default()
}

/// What a refused status upload may say in a log: how many rows it held, how
/// many the server named (`None` when none, as when it refuses the whole list),
/// and the first failed check's row field and kind. No reply text is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatusRowsRefused {
    rows: usize,
    refused: Option<usize>,
    field: &'static str,
    check: &'static str,
}

impl StatusRowsRefused {
    pub(super) fn from_response(reader: impl Read + Send + 'static, rows: usize) -> Self {
        Self::from_reply(&reply_excerpt(reader, REPLY_WAIT, &READING), rows)
    }

    fn from_reply(reply: &[u8], rows: usize) -> Self {
        let body: Value = serde_json::from_slice(reply).unwrap_or(Value::Null);
        Self {
            rows,
            refused: snapshot_error_indexes(&body, rows).map(|indexes| indexes.len()),
            field: fixed_word(&body, "/errors/0/loc/3", &ROW_FIELDS),
            check: fixed_word(&body, "/errors/0/type", &REFUSED_CHECKS),
        }
    }
}

impl std::fmt::Display for StatusRowsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rows={}, refused_rows=", self.rows)?;
        match self.refused {
            Some(refused) => write!(f, "{refused}")?,
            None => f.write_str("not_named")?,
        }
        write!(f, ", field={}, check={}", self.field, self.check)
    }
}

impl std::error::Error for StatusRowsRefused {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read that does not return until `release` is dropped, as a chunk
    /// header that never completes.
    struct Stalled {
        release: mpsc::Receiver<()>,
    }

    impl Read for Stalled {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            let _ = self.release.recv();
            Ok(0)
        }
    }

    /// [behaviour] A reply that never ends is cut at the exact size, short
    /// reads included. One read that never returns holds neither the caller nor
    /// a second reader, and reading works again once it ends.
    #[test]
    fn a_refusal_reply_is_read_within_its_bounds() {
        static READING: AtomicBool = AtomicBool::new(false);
        let long = Duration::from_secs(60);
        let flood = std::io::Cursor::new(b"short").chain(std::io::repeat(b' '));
        assert_eq!(
            reply_excerpt(flood, long, &READING).len() as u64,
            REPLY_BYTES
        );
        // Only the bound can end this wait: the read ends when `hold` drops.
        let (hold, release) = mpsc::channel();
        let stalled = Stalled { release };
        assert!(reply_excerpt(stalled, Duration::from_millis(20), &READING).is_empty());
        assert!(reply_excerpt(&b"next"[..], long, &READING).is_empty());
        drop(hold);
        while READING.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        assert_eq!(reply_excerpt(&b"next"[..], long, &READING), b"next");
    }

    /// [format] Only fixed words and counts leave a reply: a deeper name, an
    /// unknown word, the message and the refused value never do.
    #[test]
    fn a_refusal_keeps_fixed_words_only() {
        for (reply, expected) in [
            (
                r#"{"errors":[{"type":"int_type","loc":["body","snapshots",0,"runtime_defaults","private-key"],"msg":"private","input":"private"}]}"#,
                "rows=2, refused_rows=1, field=runtime_defaults, check=other",
            ),
            (
                r#"{"errors":[{"type":"extra_forbidden","loc":["body","snapshots",0,"private"]},{"type":"missing","loc":["body","snapshots",1,"source"]}]}"#,
                "rows=2, refused_rows=2, field=other, check=extra_forbidden",
            ),
            (
                r#"{"errors":[{"type":"value_error","loc":["body","snapshots",1],"msg":"private"}]}"#,
                "rows=2, refused_rows=1, field=none, check=value_error",
            ),
            (
                r#"{"errors":[{"type":"too_long","loc":["body","snapshots",0,"account"#,
                "rows=2, refused_rows=not_named, field=none, check=none",
            ),
            (
                "private",
                "rows=2, refused_rows=not_named, field=none, check=none",
            ),
        ] {
            assert_eq!(
                StatusRowsRefused::from_reply(reply.as_bytes(), 2).to_string(),
                expected
            );
        }
    }
}
