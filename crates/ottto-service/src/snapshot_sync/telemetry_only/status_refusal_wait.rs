//! How long an app's status waits after the server refused its content.
//!
//! Such a refusal does not heal by itself, so sending the same content every
//! minute only repeats it. The wait doubles while the server gives the same
//! refusal, and ends at once when the content changes. It is kept in memory
//! only: a restart sends at once, and the short ceiling lets a fix on the
//! server reach this Mac without one.

use super::{AgentStatusSnapshot, FailureClass, SnapshotSource};
use crate::snapshots::PerSource;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The wait after the first refusal: the ordinary delay after a failed pass.
const FIRST_WAIT: Duration = Duration::from_secs(60);
/// The longest wait. The pass that sends again is a regular one, at most six
/// minutes after the wait ends, so the same content is sent at least every 30.
const LONGEST_WAIT: Duration = Duration::from_secs(24 * 60);

static REFUSED: Mutex<PerSource<Option<RefusedStatus>>> =
    Mutex::new([const { None }; SnapshotSource::COUNT]);

/// The last refusal of one app's status.
#[derive(Debug, Clone, Copy)]
struct RefusedStatus {
    class: FailureClass,
    content: u64,
    times: u32,
    until: Instant,
}

/// The rows as they would leave this Mac, without what moves on every read:
/// numbers and the digits in text, so clocks, meters and counts. A row, list
/// entry, field, word or login that comes or goes is a change.
fn content(rows: &[AgentStatusSnapshot]) -> u64 {
    fn visit(value: &serde_json::Value, hasher: &mut DefaultHasher) {
        use serde_json::Value;
        std::mem::discriminant(value).hash(hasher);
        match value {
            Value::Null | Value::Number(_) => {}
            Value::Bool(value) => value.hash(hasher),
            Value::String(text) => {
                for letter in text.chars().filter(|letter| !letter.is_ascii_digit()) {
                    letter.hash(hasher);
                }
            }
            Value::Array(items) => {
                items.len().hash(hasher);
                items.iter().for_each(|item| visit(item, hasher));
            }
            Value::Object(fields) => {
                fields.len().hash(hasher);
                for (name, value) in fields {
                    name.hash(hasher);
                    visit(value, hasher);
                }
            }
        }
    }
    let rows = rows
        .iter()
        .cloned()
        .map(AgentStatusSnapshot::redacted_for_backend)
        .collect::<Vec<_>>();
    let mut hasher = DefaultHasher::new();
    visit(&serde_json::to_value(rows).unwrap_or_default(), &mut hasher);
    hasher.finish()
}

/// Whether the server refused these rows and the wait still runs.
pub(super) fn waits(source: SnapshotSource, rows: &[AgentStatusSnapshot]) -> bool {
    let refused = REFUSED.lock().ok().and_then(|all| all[source.slot()]);
    refused.is_some_and(|refused| {
        crate::scan_clock::now() < refused.until && refused.content == content(rows)
    })
}

/// Start the wait after a failed upload when its content was refused, and give
/// its length. The same refusal as the last one doubles it.
pub(super) fn note_failure(
    source: SnapshotSource,
    rows: &[AgentStatusSnapshot],
    class: FailureClass,
) -> Option<Duration> {
    if !class.refuses_content() {
        return None;
    }
    let mut all = REFUSED.lock().ok()?;
    let last = &mut all[source.slot()];
    let times = last
        .filter(|last| last.class == class)
        .map_or(1, |last| last.times.saturating_add(1));
    let wait = FIRST_WAIT
        .saturating_mul(1 << (times - 1).min(5))
        .min(LONGEST_WAIT);
    *last = Some(RefusedStatus {
        class,
        content: content(rows),
        times,
        until: crate::scan_clock::now() + wait,
    });
    Some(wait)
}

/// The server took the app's status: the next refusal starts from the first wait.
pub(super) fn note_accepted(source: SnapshotSource) {
    if let Ok(mut all) = REFUSED.lock() {
        all[source.slot()] = None;
    }
}

#[cfg(test)]
mod tests {
    use super::super::{status_round_outcome, StatusUploadFailure, StatusUploadsFailed};
    use super::*;
    use crate::scan_clock::with_clock;
    use ottto_protocol::{AgentDiagnosticSeverity, AgentQuotaWindow, AgentStatusDiagnostic};

    fn row(minute: u64, windows: &[&str]) -> AgentStatusSnapshot {
        let mut row = super::super::super::tests::test_agent_status(ottto_protocol::SourceKind::Pi);
        row.captured_at = format!("2026-06-01T10:{minute:02}:00Z");
        row.quota_windows = windows
            .iter()
            .map(|name| AgentQuotaWindow {
                name: name.to_string(),
                used_percent: Some(minute as u8),
                ..Default::default()
            })
            .collect();
        row.diagnostics = vec![AgentStatusDiagnostic::source(
            "read",
            AgentDiagnosticSeverity::Info,
            format!("{minute} reads"),
        )];
        row
    }

    /// [behaviour] The same refusal waits 1, 2, 4, 8, 16, then 24 minutes. New
    /// clocks and meters are the same content; a new list entry is sent at
    /// once. Another refusal or an accepted status starts over.
    #[test]
    #[serial_test::serial(status_refusal_wait)]
    fn the_same_refused_content_waits_longer_up_to_the_ceiling() {
        let source = SnapshotSource::Pi;
        let refused = FailureClass::for_test(422);
        note_accepted(source);
        let mut now = 0;
        for minutes in [1, 2, 4, 8, 16, 24, 24, 24] {
            let wait = with_clock(now, || note_failure(source, &[row(0, &["week"])], refused));
            assert_eq!(wait, Some(Duration::from_secs(minutes * 60)));
            with_clock(now + minutes * 60 - 1, || {
                assert!(waits(source, &[row(5, &["week"])]), "clocks and meters");
                assert!(!waits(source, &[row(5, &["week", "day"])]), "a new entry");
                assert!(!waits(source, &[row(5, &["day"])]), "another word");
            });
            now += minutes * 60;
            assert!(!with_clock(now, || waits(source, &[row(0, &["week"])])));
        }
        // The regular pass after the longest wait is within 30 minutes.
        assert!(LONGEST_WAIT + Duration::from_secs(6 * 60) <= Duration::from_secs(30 * 60));

        let other = FailureClass::for_test(413);
        let first = Some(FIRST_WAIT);
        assert_eq!(note_failure(source, &[row(0, &["week"])], other), first);
        note_accepted(source);
        assert!(!waits(source, &[row(0, &["week"])]));
        assert_eq!(note_failure(source, &[row(0, &["week"])], other), first);
        note_accepted(source);
    }

    /// [behaviour] Only a refusal of the content waits, and a round that only
    /// waits keeps the regular pass instead of the short retry.
    #[test]
    #[serial_test::serial(status_refusal_wait)]
    fn only_a_refusal_of_the_content_waits() {
        for status in [401, 403, 408, 409, 425, 429, 500, 503] {
            let class = FailureClass::for_test(status);
            assert_eq!(
                note_failure(SnapshotSource::Pi, &[], class),
                None,
                "{status}"
            );
        }
        let round = |failures| status_round_outcome(&Err(StatusUploadsFailed(failures).into()));
        let waiting = ("pi", StatusUploadFailure::SameContentRefused);
        let backoff = ("codex", StatusUploadFailure::UploadBackoff);
        assert_eq!(round(vec![waiting]), ("waiting", true));
        assert_eq!(round(vec![waiting, backoff]), ("error", false));
        assert_eq!(status_round_outcome(&Ok(0)), ("ok", true));
    }
}
