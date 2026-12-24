//! What a refused agent status upload may say in the service log.

use super::snapshot_error_indexes;
use serde_json::Value;
use std::io::Read;
use std::time::{Duration, Instant};

/// The most of a refusal reply that is read, in bytes and in time. A reply cut
/// here does not parse, and the log then names the status and the rows only.
const REPLY_BYTES: usize = 64 * 1024;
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

/// The reply up to `REPLY_BYTES`, or what came before `wait` ran out. One read
/// can still last until the connection's own read timeout.
fn reply_excerpt(mut reader: impl Read, wait: Duration) -> Vec<u8> {
    let started = Instant::now();
    let mut reply = Vec::new();
    let mut chunk = [0; 4096];
    while reply.len() < REPLY_BYTES && started.elapsed() < wait {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => reply.extend_from_slice(&chunk[..read]),
        }
    }
    reply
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
    pub(super) fn from_response(reader: impl Read, rows: usize) -> Self {
        let reply = reply_excerpt(reader, REPLY_WAIT);
        let body: Value = serde_json::from_slice(&reply).unwrap_or(Value::Null);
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

    /// Gives `byte` one at a time, `pause` apart, and never ends.
    struct Endless {
        byte: u8,
        pause: Duration,
    }

    impl Read for Endless {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.pause);
            let given = if self.pause.is_zero() {
                buffer.len()
            } else {
                1
            };
            buffer[..given].fill(self.byte);
            Ok(given)
        }
    }

    /// [behaviour] A reply that never ends is cut by size, and one that drips
    /// is cut by time.
    #[test]
    fn a_refusal_reply_is_read_within_its_bounds() {
        let flood = Endless {
            byte: b' ',
            pause: Duration::ZERO,
        };
        assert_eq!(
            reply_excerpt(flood, Duration::from_secs(600)).len(),
            REPLY_BYTES
        );
        let drip = Endless {
            byte: b' ',
            pause: Duration::from_millis(2),
        };
        assert!(reply_excerpt(drip, Duration::from_millis(50)).len() < 100);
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
                StatusRowsRefused::from_response(reply.as_bytes(), 2).to_string(),
                expected
            );
        }
    }
}
