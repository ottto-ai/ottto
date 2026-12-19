//! Composition upload receipts from synthetic relay replies.
use crate::context_composition::v2::upload::{UploadOutcome, UploadResult};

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
        state_dir: &state,
        source: super::SnapshotSource::ClaudeCode,
        client: &client,
        first: None,
        device: None,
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
