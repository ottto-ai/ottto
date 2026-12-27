//! Composition upload receipts from synthetic relay replies.
use crate::context_composition::v2::upload::{DailyNames, UploadOutcome, UploadResult};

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
        daily_names: DailyNames::Wait,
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
        daily_names: DailyNames::Off,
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

/// [behaviour] A pass whose first settings request failed asks for no second
/// answer: its start was read without one, so its session days wait too.
#[test]
fn a_pass_without_an_answer_asks_no_second_time() {
    use crate::context_composition::v2::upload::Uploader as _;
    let state = crate::test_scratch::private_dir("no-second-answer");
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let client = crate::snapshot_client::SnapshotApiClient::new(url);
    let mut uploader = super::ClientUploader {
        clock: &Default::default(),
        state_dir: &state,
        support_dir: &state,
        source: super::SnapshotSource::Codex,
        client: &client,
        first: Some(None),
        daily_names: DailyNames::answered(None),
        device: Some(&device()),
        relay_token: "synthetic-relay".to_string(),
    };
    for _ in 0..2 {
        assert!(uploader.window_hint().is_ok());
        let asked = server.accept().map(|_| ()).map_err(|error| error.kind());
        assert_eq!(asked, Err(std::io::ErrorKind::WouldBlock));
    }
    std::fs::remove_dir_all(state).unwrap();
}

/// The settings answer of Claude Code, as a pass of `source` takes it.
fn answered(
    dir: &std::path::Path,
    source: super::SnapshotSource,
) -> Option<crate::snapshot_client::ActivityHintResponse> {
    super::fetch_hint(dir, &Default::default(), source, || {
        crate::snapshot_client::decode_activity_hint(serde_json::json!({
            "source":"claude_code", "server_time":"1970-01-13T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"1970-01-13T00:05:00Z"
        }))
    })
}

/// The settings of one app say nothing about another: its totals wait.
#[test]
fn an_answer_for_another_app_is_no_answer() {
    use super::SnapshotSource::{ClaudeCode, Codex};
    let dir = crate::test_scratch::private_dir("hint-source");
    assert!(answered(&dir, ClaudeCode).is_some());
    let other = answered(&dir, Codex);
    assert!(other.is_none());
    assert_eq!(DailyNames::answered(other.as_ref()), DailyNames::Wait);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_clock_locks_do_not_discard_a_hint() {
    let dir = crate::test_scratch::private_dir("hint-clock");
    let missing = dir.join("missing");
    let hint = answered(&missing, super::SnapshotSource::ClaudeCode).unwrap();
    assert_eq!(hint.source, "claude_code");
    std::fs::remove_dir_all(dir).unwrap();
}
