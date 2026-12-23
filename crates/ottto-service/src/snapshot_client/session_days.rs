//! Build the authenticated session-day request for one upload attempt.
use super::{credential_timeout_agent, SnapshotApiClient, SNAPSHOT_HTTP_READ_TIMEOUT};

impl SnapshotApiClient {
    /// A fresh connection and no redirects. ureq retries only recycled
    /// sockets, so the session-day sender owns every attempt.
    pub(crate) fn session_day_post(&self, token: &str) -> ureq::Request {
        credential_timeout_agent(SNAPSHOT_HTTP_READ_TIMEOUT)
            .post(&self.api_url("/api/v1/context-composition/session-days"))
            .timeout(SNAPSHOT_HTTP_READ_TIMEOUT)
            .set("Accept", "application/json")
            .set("Authorization", &format!("Bearer {token}"))
            .set("Content-Type", "application/json")
            .set("Content-Encoding", "gzip")
    }
}
