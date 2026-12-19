//! Adapt the snapshot API client to the composition and session-day uploader.
use super::super::{
    upload::{UploadReceipt, Uploader},
    window_upload,
};
use crate::snapshot_client::SnapshotApiClient;
use crate::snapshots::SnapshotSource;
use anyhow::Result;
use serde_json::Value;

pub(super) struct ClientUploader<'a> {
    pub(super) source: SnapshotSource,
    pub(super) device: Option<&'a ottto_core::LocalDeviceBinding>,
    pub(super) first: Option<Option<crate::snapshot_client::ActivityHintResponse>>,
    pub(super) client: &'a SnapshotApiClient,
    pub(super) relay_token: String,
}

impl Uploader for ClientUploader<'_> {
    fn post_windows(&mut self, body: &[u8]) -> Result<window_upload::Reply> {
        window_upload::post(self.client, &self.relay_token, body)
    }
    fn binding_current(&self, destination: &str) -> bool {
        window_upload::binding_current(self.device, destination)
    }
    fn window_hint(&mut self) -> Result<window_upload::FetchedHint> {
        let Some(h) = self
            .first
            .take()
            .unwrap_or_else(|| self.client.get_activity_hint(&self.relay_token).ok())
            .filter(|h| h.source == self.source.api_slug())
        else {
            return Ok(Default::default());
        };
        window_upload::FetchedHint::live(h)
    }
    fn upload(&mut self, request: &Value) -> Result<UploadReceipt> {
        let body = serde_json::to_vec(request)?;
        let response = self
            .client
            .upload_context_composition_body(&self.relay_token, &body)?;
        Ok(UploadReceipt {
            payload_bytes: body.len() as u64,
            rows_written: response
                .get("daily_rollup_rows_written")
                .and_then(Value::as_u64),
        })
    }
}

#[cfg(test)]
mod tests;
