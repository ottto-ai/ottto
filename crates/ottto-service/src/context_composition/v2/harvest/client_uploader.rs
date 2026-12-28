//! Adapt the snapshot API client to the composition and session-day uploader.
use super::super::{upload::Uploader, window_upload};
use crate::snapshot_client::{ActivityHintResponse, SnapshotApiClient};
use crate::snapshots::SnapshotSource;
use anyhow::Result;
use std::path::Path;
use time::OffsetDateTime;

// Keep the directory lock out of the network call. Even a failed fetch
// brackets a period in which the Mac clock may have moved. An answer for
// another app is no answer.
pub(super) fn fetch_hint(
    dir: &Path,
    clock: &window_upload::PassClock,
    source: SnapshotSource,
    fetch: impl FnOnce() -> Result<ActivityHintResponse>,
) -> Option<ActivityHintResponse> {
    clock.sample_clock(dir, OffsetDateTime::now_utc());
    let hint = fetch().ok();
    clock.sample_clock(dir, OffsetDateTime::now_utc());
    hint.filter(|hint| hint.source == source.api_slug())
}

pub(super) struct ClientUploader<'a> {
    pub(super) clock: &'a window_upload::PassClock,
    pub(super) state_dir: &'a Path,
    pub(super) support_dir: &'a Path,
    pub(super) source: SnapshotSource,
    pub(super) device: Option<&'a ottto_core::LocalDeviceBinding>,
    pub(super) first: Option<Option<ActivityHintResponse>>,
    pub(super) client: &'a SnapshotApiClient,
    pub(super) relay_token: String,
}

impl Uploader for ClientUploader<'_> {
    fn post_windows(&mut self, body: &[u8]) -> Result<window_upload::Reply> {
        window_upload::post(self.client, &self.relay_token, body, &|| self.source_on())
    }
    fn binding_current(&self, destination: &str) -> bool {
        window_upload::binding_current(self.device, destination)
    }
    fn source_on(&self) -> bool {
        self.device.is_some_and(|device| {
            crate::snapshot_sync::snapshot_source_on(device, self.support_dir, self.source)
        })
    }
    fn window_hint(&mut self) -> Result<window_upload::FetchedHint> {
        let hint = match self.first.take() {
            // Without an answer the pass's start may be missing: no later
            // answer lets anything go under it.
            Some(None) => {
                self.first = Some(None);
                None
            }
            Some(first) => first,
            None => fetch_hint(self.state_dir, self.clock, self.source, || {
                self.client.get_activity_hint(&self.relay_token)
            }),
        };
        let Some(h) = hint else {
            return Ok(Default::default());
        };
        window_upload::FetchedHint::live(h)
    }
}

#[cfg(test)]
mod tests;
