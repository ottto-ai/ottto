//! Composition upload receipts from synthetic relay replies.
use crate::context_composition::v2::upload::{UploadOutcome, UploadResult};

fn device() -> ottto_core::LocalDeviceBinding {
    ottto_core::LocalDeviceBinding {
        device_id: "synthetic-device".to_string(),
        machine_id: Some("synthetic-machine".to_string()),
        sources: vec!["claude_code".to_string(), "codex".to_string()],
    }
}

/// [regress] A pass read the pause only when it began, so its later folders
/// still went out. The uploader now says so right before each of them, for its
/// own app only, until Resume.
#[test]
fn the_uploader_reads_a_pause_of_its_own_app() {
    use crate::context_composition::v2::upload::Uploader as _;
    use crate::snapshots::SnapshotSource::{ClaudeCode, Codex};
    let state = crate::test_scratch::private_dir("composition-pause");
    let client = crate::snapshot_client::SnapshotApiClient::new("http://127.0.0.1:9".to_string());
    let (clock, device) = (Default::default(), device());
    let uploader = |source| super::ClientUploader {
        clock: &clock,
        state_dir: &state,
        support_dir: &state,
        source,
        client: &client,
        first: None,
        device: Some(&device),
        relay_token: "synthetic-relay".to_string(),
    };
    let (claude, codex) = (uploader(ClaudeCode), uploader(Codex));
    assert!(claude.source_on() && codex.source_on());
    crate::snapshot_sync::disable_snapshot_source(&state, Codex).unwrap();
    assert!(claude.source_on() && !codex.source_on());
    crate::snapshot_sync::reconnect_snapshot_source(&state, Codex).unwrap();
    crate::snapshot_sync::resume_reconnected_sources(&state);
    assert!(claude.source_on() && codex.source_on());
    std::fs::remove_dir_all(state).unwrap();
}

fn composition_reply(body: &'static str) -> (UploadResult, bool) {
    use crate::context_composition::v2::{
        aggregate::{day_of, Window},
        file::Source,
        scope::{Scope, ScopeInfo},
        upload::{ack_path, upload_scope, UploadTarget},
    };
    let state = crate::test_scratch::private_dir("composition-upload-reply");
    let (client, server) = crate::snapshot_client::config_upload_backend(body);
    let mut uploader = super::ClientUploader {
        clock: &Default::default(),
        state_dir: &state,
        support_dir: &state,
        source: super::SnapshotSource::ClaudeCode,
        client: &client,
        first: None,
        device: Some(&device()),
        relay_token: "synthetic-relay".to_string(),
    };
    let scope = Scope::new(
        "synthetic-scope",
        ScopeInfo {
            workspace_hash: "synthetic-workspace".to_string(),
            workspace_path: String::new(),
            identity: Default::default(),
            common_dir: None,
        },
    );
    let mut target = UploadTarget {
        uploader: &mut uploader,
        machine_id: "synthetic-machine",
        destination: "synthetic-destination",
        policy: Default::default(),
        details_enabled: false,
        names_withheld: false,
        names_first: Some(crate::context_composition::v2::upload::ALL_DAYS),
        start: None,
    };
    let result = upload_scope(
        &state,
        Source::Claude,
        &scope,
        &mut target,
        time::OffsetDateTime::now_utc(),
        Window::ending(day_of(time::OffsetDateTime::now_utc().date())),
    );
    assert!(server
        .join()
        .unwrap()
        .starts_with("POST /api/v1/context-composition/snapshot "));
    let acked = ack_path(&state, Source::Claude, &scope.scope_id).exists();
    std::fs::remove_dir_all(state).unwrap();
    (result, acked)
}

#[test]
fn source_disabled_refusal_is_not_a_receipt() {
    let (result, acked) = composition_reply(r#"{"accepted":false,"reason":"source_disabled"}"#);
    assert_eq!(result.outcome, UploadOutcome::Failed);
    assert!(result.receipt.is_none());
    assert!(!acked);
}

#[test]
fn composition_newer_capture_reply_still_acks() {
    let (result, acked) = composition_reply(r#"{"accepted":false,"daily_rollup_rows_written":0}"#);
    assert_eq!(result.outcome, UploadOutcome::Uploaded);
    assert_eq!(result.receipt.unwrap().rows_written, Some(0));
    assert!(acked);
}

#[test]
fn failed_clock_locks_do_not_discard_a_hint() {
    let dir = crate::test_scratch::private_dir("hint-clock");
    let missing = dir.join("missing");
    let hint = super::fetch_hint(&missing, &Default::default(), || {
        crate::snapshot_client::decode_activity_hint(serde_json::json!({
            "source":"claude_code", "server_time":"1970-01-13T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"1970-01-13T00:05:00Z"
        }))
    })
    .unwrap();
    assert_eq!(hint.source, "claude_code");
    std::fs::remove_dir_all(dir).unwrap();
}

/// The settings answer of one app gives the other app no first day with names.
#[test]
fn an_answer_for_the_other_app_names_no_day() {
    use crate::context_composition::v2::upload::Uploader;
    let state = crate::test_scratch::private_dir("composition-other-app-answer");
    let client = crate::snapshot_client::SnapshotApiClient::new("http://127.0.0.1:9".to_string());
    let answer = crate::snapshot_client::decode_activity_hint(serde_json::json!({
        "source":"codex", "server_time":"2026-01-01T00:00:00Z",
        "record_count_15m":0, "record_count_24h":0,
        "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
        "recommended_scan_after":"2026-01-01T00:05:00Z",
        "names_first_day_state":"from_day", "names_first_day":"2025-12-30",
    }))
    .unwrap();
    let named = |source| {
        let mut uploader = super::ClientUploader {
            clock: &Default::default(),
            state_dir: &state,
            support_dir: &state,
            source,
            client: &client,
            first: Some(Some(answer.clone())),
            device: None,
            relay_token: "synthetic-relay".to_string(),
        };
        uploader.window_hint().unwrap().named()
    };
    assert!(named(super::SnapshotSource::Codex).is_some());
    assert_eq!(named(super::SnapshotSource::ClaudeCode), None);
    let _ = std::fs::remove_dir_all(&state);
}
