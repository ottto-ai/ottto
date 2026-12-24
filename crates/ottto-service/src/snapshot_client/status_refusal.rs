//! What a refused agent status upload may say in the service log.

use super::snapshot_error_indexes;
use serde_json::Value;
use std::io::Read;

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
        let body: Value = serde_json::from_reader(reader).unwrap_or(Value::Null);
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
