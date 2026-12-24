//! How long an app's status waits after the server refused its content.
//!
//! Such a refusal does not heal by itself, so sending the same content every
//! minute only repeats it. The wait doubles while the server gives the same
//! refusal, and ends at once when the content changes. It is kept in memory
//! only: a restart sends at once, and the short ceiling lets a fix on the
//! server reach this Mac without one.

use super::{AgentStatusSnapshot, FailureClass, SnapshotSource};
use crate::snapshot_sync::status::agent_status_requests;
use crate::snapshots::PerSource;
use serde_json::Value;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// The wait after the first refusal: the ordinary delay after a failed pass.
const FIRST_WAIT: Duration = Duration::from_secs(60);
/// The longest wait. The pass that sends again is a regular one, at most six
/// minutes after the wait ends. The rest of 30 minutes is for reading and
/// sending.
const LONGEST_WAIT: Duration = Duration::from_secs(20 * 60);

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

/// The rows the server would get and the device they are sent with,
/// without what moves on every read: times, meters, credit amounts, context
/// counts and the numbers in a diagnostic's text. Anything else is a change.
/// A new field that moves on every read ends the wait early, which only sends
/// again with the next pass.
pub(super) fn content(binding: impl Hash, machine_id: &str, rows: &[AgentStatusSnapshot]) -> u64 {
    fn visit(name: &str, value: &Value, meters: bool, hasher: &mut DefaultHasher) {
        match value {
            Value::Number(_) if meters => "meter".hash(hasher),
            // A credit amount is a number or its text.
            Value::String(text)
                if meters
                    && matches!(name, "remaining" | "used" | "quota")
                    && text.parse::<f64>().is_ok() =>
            {
                "meter".hash(hasher);
            }
            Value::String(text) if OffsetDateTime::parse(text, &Rfc3339).is_ok() => {
                "time".hash(hasher);
            }
            Value::String(text) if name == "message" => text
                .chars()
                .filter(|letter| !letter.is_ascii_digit())
                .for_each(|letter| letter.hash(hasher)),
            Value::Array(items) => {
                ("list", items.len()).hash(hasher);
                items
                    .iter()
                    .for_each(|item| visit(name, item, meters, hasher));
            }
            Value::Object(fields) => {
                ("fields", fields.len()).hash(hasher);
                for (name, value) in fields {
                    name.hash(hasher);
                    visit(name, value, meters, hasher);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                value.to_string().hash(hasher);
            }
        }
    }
    let mut hasher = DefaultHasher::new();
    (binding, machine_id).hash(&mut hasher);
    let (requests, _) = agent_status_requests(machine_id, rows);
    for row in requests.into_iter().flatten() {
        let row = serde_json::to_value(row).unwrap_or_default();
        "row".hash(&mut hasher);
        for (name, value) in row.as_object().into_iter().flatten() {
            let meters = matches!(
                name.as_str(),
                "quota_windows" | "credit_balances" | "context"
            );
            name.hash(&mut hasher);
            visit(name, value, meters, &mut hasher);
        }
    }
    hasher.finish()
}

/// Whether the server refused this content and the wait still runs.
pub(super) fn waits(source: SnapshotSource, content: u64) -> bool {
    let refused = REFUSED.lock().ok().and_then(|all| all[source.slot()]);
    refused.is_some_and(|refused| {
        crate::scan_clock::now() < refused.until && refused.content == content
    })
}

/// Start the wait after a failed upload when its content was refused, and give
/// its length. The same refusal as the last one doubles it.
pub(super) fn note_failure(
    source: SnapshotSource,
    content: u64,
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
        content,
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
    use crate::snapshot_client::UploadFailureDiagnostics;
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

    /// [behaviour] The same refusal waits 1, 2, 4, 8, 16, then 20 minutes, which
    /// leaves the regular pass inside 30. Other content is sent at once. Another
    /// refusal or an accepted status starts over.
    #[test]
    #[serial_test::serial(status_refusal_wait)]
    fn the_same_refused_content_waits_longer_up_to_the_ceiling() {
        let source = SnapshotSource::Pi;
        let refused = FailureClass::for_test(422);
        note_accepted(source);
        let mut now = 0;
        for minutes in [1, 2, 4, 8, 16, 20, 20, 20] {
            let wait = with_clock(now, || note_failure(source, 1, refused));
            assert_eq!(wait, Some(Duration::from_secs(minutes * 60)));
            with_clock(now + minutes * 60 - 1, || {
                assert!(waits(source, 1));
                assert!(!waits(source, 2), "other content");
            });
            now += minutes * 60;
            assert!(!with_clock(now, || waits(source, 1)));
        }
        let other = FailureClass::for_test(413);
        assert_eq!(note_failure(source, 1, other), Some(FIRST_WAIT));
        note_accepted(source);
        assert!(!waits(source, 1));
        assert_eq!(note_failure(source, 1, other), Some(FIRST_WAIT));
        note_accepted(source);
    }

    /// [behaviour] New times, meters and counts are the same content, and so is
    /// a change in a row that never leaves this Mac. A new entry, word, model
    /// name, setting or login, or another device binding, is not.
    #[test]
    fn only_what_moves_on_every_read_is_the_same_content() {
        let first = row(0, &["week"]);
        let same = content("binding", "machine", std::slice::from_ref(&first));
        let mut withheld = first.clone();
        withheld.source = ottto_protocol::SourceKind::ClaudeCode;
        let mut account = super::super::super::tests::test_agent_account("account", "organization");
        account.claude_quota_access_state =
            Some(ottto_protocol::ClaudeQuotaAccessState::ReconnectRequired);
        withheld.account = Some(account);
        assert!(withheld.is_unproved_claude_degraded_identity());
        let mut too_large = first.clone();
        too_large.diagnostics[0].message = "a".repeat(1 << 20);
        for rows in [
            vec![row(5, &["week"])],
            vec![first.clone(), withheld],
            vec![first.clone(), too_large],
        ] {
            assert_eq!(content("binding", "machine", &rows), same);
        }
        let credit = |remaining: &str| {
            let mut row = first.clone();
            row.credit_balances = vec![ottto_protocol::AgentCreditBalance {
                name: "credits".to_string(),
                remaining: ottto_protocol::CreditAmount::from_decimal(remaining),
                ..Default::default()
            }];
            content("binding", "machine", &[row])
        };
        assert_ne!(credit("5"), same, "the balance leaves this Mac");
        assert_eq!(credit("5"), credit("4.25"));

        let changed = |change: &dyn Fn(&mut AgentStatusSnapshot)| {
            let mut row = first.clone();
            change(&mut row);
            content("binding", "machine", &[row])
        };
        let model = |name: &str, compact: u64| {
            changed(&|row| {
                row.runtime_defaults = Some(
                    serde_json::from_value(serde_json::json!({
                        "model": name, "auto_compact_tokens": compact,
                    }))
                    .expect("runtime defaults"),
                );
            })
        };
        // A setting keyed by a model that is named like a list of meters.
        let context_setting = |compact: u64| {
            changed(&|row| {
                row.runtime_defaults = Some(
                    serde_json::from_value(serde_json::json!({
                        "auto_compact_tokens_by_model": {"context": compact},
                    }))
                    .expect("runtime defaults"),
                );
            })
        };
        let meter_model =
            |name: &str| changed(&|row| row.quota_windows[0].model = Some(name.to_string()));
        let login = |email: &str| {
            changed(&|row| {
                let mut account =
                    super::super::super::tests::test_agent_account("account", "organization");
                account.email = Some(email.to_string());
                row.account = Some(account);
            })
        };
        let all = [
            same,
            content("another binding", "machine", std::slice::from_ref(&first)),
            content("binding", "another machine", std::slice::from_ref(&first)),
            content("binding", "machine", &[row(0, &["week", "day"])]),
            content("binding", "machine", &[row(0, &["day"])]),
            model("model-1", 1),
            model("model-2", 1),
            model("model-2", 2),
            context_setting(1),
            context_setting(2),
            meter_model("4.5"),
            meter_model("4.6"),
            login("user1@example.com"),
            login("user2@example.com"),
        ];
        assert_eq!(
            all.iter().collect::<std::collections::BTreeSet<_>>().len(),
            all.len()
        );
    }

    /// [behaviour] Only a refusal of the content waits, and a round that only
    /// waits keeps the regular pass instead of the short retry.
    #[test]
    #[serial_test::serial(status_refusal_wait)]
    fn only_a_refusal_of_the_content_waits() {
        for status in [401, 403, 408, 409, 425, 429, 500, 503] {
            let class = FailureClass::for_test(status);
            assert_eq!(note_failure(SnapshotSource::Pi, 1, class), None, "{status}");
        }
        let timeout = FailureClass::of(&anyhow::Error::new(UploadFailureDiagnostics::for_test(
            "agent status upload",
            "agent_status",
            "transport_timeout",
            true,
            false,
        )));
        assert_eq!(note_failure(SnapshotSource::Pi, 1, timeout), None);
        let round = |failures| status_round_outcome(&Err(StatusUploadsFailed(failures).into()));
        let waiting = ("pi", StatusUploadFailure::SameContentRefused);
        let backoff = ("codex", StatusUploadFailure::UploadBackoff);
        assert_eq!(round(vec![waiting]), ("waiting", true));
        assert_eq!(round(vec![waiting, backoff]), ("error", false));
        assert_eq!(status_round_outcome(&Ok(0)), ("ok", true));
    }
}
