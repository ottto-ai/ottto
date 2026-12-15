//! The relay-token inventory uploads: the Claude auto memory inventory and
//! the Claude desktop scheduled task list, each one already encoded body.

use super::{relay_sent, relay_token_upload_response, SnapshotApiClient};
use anyhow::Result;
use serde_json::Value;

impl SnapshotApiClient {
    /// Upload one `agent_memory_inventory.v1` body (Claude relay token).
    /// `body` is the already encoded JSON request (the collector sizes and
    /// digests it once).
    pub fn upload_agent_memory_inventory(&self, relay_token: &str, body: &[u8]) -> Result<Value> {
        let sent = relay_sent(
            relay_token,
            self.relay_token_post("/api/v1/agent-memory/inventory", relay_token)
                .set("Content-Type", "application/json")
                .send_bytes(body),
        );
        relay_token_upload_response(sent, "memory inventory")
    }

    /// Upload one `scheduled_task_inventory.v1` body (Claude relay token),
    /// already encoded. No status is a shed: a refusal or throttle never
    /// defers the Claude source's snapshot uploads.
    pub fn upload_scheduled_task_inventory(&self, relay_token: &str, body: &[u8]) -> Result<Value> {
        let sent = relay_sent(
            relay_token,
            self.relay_token_post("/api/v1/scheduled-tasks/inventory", relay_token)
                .set("Content-Type", "application/json")
                .send_bytes(body),
        );
        relay_token_upload_response(sent, "scheduled task list")
    }
}
