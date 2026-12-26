//! The replay ledger of the one-time tokens that authorize daily comparison
//! actions on this Mac.

use super::atomic_json_write;
use crate::hex::encode as hex;
use crate::locked_state_dir::{lock_state_file, FileLock};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

const CONTROL_TOKEN_LEDGER_SCHEMA_VERSION: &str = "cloud_session_control_token_uses.v1";
const MAX_CONTROL_TOKEN_USES: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CloudSessionControlTokenUseLedger {
    schema_version: String,
    entries: Vec<CloudSessionControlTokenUse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CloudSessionControlTokenUse {
    token_digest: String,
    expires_at_unix: u64,
}

/// Owner-only, bounded replay ledger for device-bound one-time action tokens.
/// Only SHA-256(jti) and expiry are persisted; the signed token and raw jti are
/// never written to disk.
#[derive(Debug, Clone)]
pub struct CloudSessionControlTokenUseStore {
    path: PathBuf,
}

impl CloudSessionControlTokenUseStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn consume(&self, token_id: &str, expires_at_unix: u64, now_unix: u64) -> Result<()> {
        let token_id = token_id.trim();
        if token_id.is_empty()
            || token_id.len() > 128
            || expires_at_unix <= now_unix
            || expires_at_unix > now_unix.saturating_add(300)
        {
            return Err(anyhow!("cloud-session control token lifetime is invalid"));
        }
        let _lock = self.lock()?;
        let mut ledger = if self.path.exists() {
            serde_json::from_slice::<CloudSessionControlTokenUseLedger>(
                &fs::read(&self.path).context("read cloud-session control token ledger")?,
            )
            .context("decode cloud-session control token ledger")?
        } else {
            CloudSessionControlTokenUseLedger {
                schema_version: CONTROL_TOKEN_LEDGER_SCHEMA_VERSION.to_string(),
                entries: Vec::new(),
            }
        };
        if ledger.schema_version != CONTROL_TOKEN_LEDGER_SCHEMA_VERSION {
            return Err(anyhow!("unsupported cloud-session control token ledger"));
        }
        ledger
            .entries
            .retain(|entry| entry.expires_at_unix > now_unix);
        let token_digest = hex(&Sha256::digest(token_id.as_bytes()));
        if ledger
            .entries
            .iter()
            .any(|entry| entry.token_digest == token_digest)
        {
            return Err(anyhow!("cloud-session control token was already used"));
        }
        // Never evict an unexpired digest to make room: that would make its
        // still-valid action token replayable. A full five-minute window fails
        // closed until expiry pruning creates capacity.
        if ledger.entries.len() >= MAX_CONTROL_TOKEN_USES {
            return Err(anyhow!(
                "cloud-session control token replay ledger is at capacity"
            ));
        }
        ledger.entries.push(CloudSessionControlTokenUse {
            token_digest,
            expires_at_unix,
        });
        ledger.entries.sort_by_key(|entry| entry.expires_at_unix);
        atomic_json_write(&self.path, &ledger)
    }

    fn lock(&self) -> Result<FileLock> {
        lock_state_file(&self.path, "control token ledger")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn control_token_ledger_is_atomic_bounded_and_replay_safe_across_restart() {
        let root = crate::test_scratch::unique_path("control-token-ledger");
        let path = root.join("control-token-uses.json");
        let now = 1_800_000_000;
        let token_id = "apps-control-private-jti";
        let store = Arc::new(CloudSessionControlTokenUseStore::new(&path));
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let attempts = (0..2)
            .map(|_| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    store.consume(token_id, now + 120, now)
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        let results = attempts
            .into_iter()
            .map(|attempt| attempt.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);

        let restarted = CloudSessionControlTokenUseStore::new(&path);
        assert!(restarted.consume(token_id, now + 120, now).is_err());
        assert!(!fs::read_to_string(&path).unwrap().contains(token_id));
        for index in 0..(MAX_CONTROL_TOKEN_USES - 1) {
            restarted
                .consume(&format!("token-{index}"), now + 121 + index as u64, now)
                .unwrap();
        }
        let ledger: CloudSessionControlTokenUseLedger =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(ledger.entries.len(), MAX_CONTROL_TOKEN_USES);
        assert!(restarted.consume("over-cap", now + 240, now).is_err());
        restarted
            .consume("post-expiry", now + 500, now + 400)
            .unwrap();
        let pruned: CloudSessionControlTokenUseLedger =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(pruned.entries.len(), 1);
    }
}
