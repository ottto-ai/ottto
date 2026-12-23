//! Hourly inventory retry while this Mac waits for its first Claude Code or
//! Codex grant. Waiting costs a local read of the device file only; once a
//! grant exists, or on any failure (including a credential failure), the job
//! keeps its 6-hour cadence.

use super::{harvest_all_once, load_snapshot_device_credentials, MCP_HARVEST_INTERVAL};
use crate::snapshots::codex_version::CodexVersionFeed;
use crate::snapshots::SnapshotSource;
use anyhow::Result;
use ottto_core::{FileDeviceStore, LocalDeviceBinding};
use std::path::Path;
use std::time::Duration;

pub(super) enum InventoryOutcome {
    WaitingForGrant,
    Complete,
}

/// One inventory pass with this Mac's device file; returns how long to sleep.
pub(super) fn harvest_once(
    home: &Path,
    support_dir: &Path,
    feed: Option<&CodexVersionFeed>,
) -> Duration {
    let result = harvest_all_once(
        home,
        support_dir,
        feed,
        &FileDeviceStore::default(),
        load_snapshot_device_credentials,
    );
    let interval = inventory_interval(&result);
    if let Err(error) = result {
        eprintln!(
            "mcp inventory harvest skipped: {}",
            crate::snapshot_sync::safe_error(&error)
        );
    }
    interval
}

fn inventory_interval(result: &Result<InventoryOutcome>) -> Duration {
    match result {
        Ok(InventoryOutcome::WaitingForGrant) => {
            let interval = Duration::from_secs(60 * 60);
            eprintln!("mcp_inventory_waiting retry_secs={}", interval.as_secs());
            interval
        }
        Ok(InventoryOutcome::Complete) | Err(_) => MCP_HARVEST_INTERVAL,
    }
}

/// The device and its secret once a grant naming Claude Code or Codex exists
/// and matches the saved credentials; `None` while waiting.
pub(super) fn granted_device(
    devices: &FileDeviceStore,
    credentials: impl FnOnce() -> Result<(LocalDeviceBinding, String)>,
) -> Result<Option<(LocalDeviceBinding, String)>> {
    let Some(grant) = devices.load()? else {
        return Ok(None);
    };
    if !grant.sources.iter().any(|source| {
        source == SnapshotSource::ClaudeCode.api_slug()
            || source == SnapshotSource::Codex.api_slug()
    }) {
        return Ok(None);
    }
    let (device, device_secret) = credentials()?;
    // Registration overtook the local check before any inventory attempt.
    Ok((device == grant).then_some((device, device_secret)))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{cc_device, test_home};
    use super::*;
    use anyhow::anyhow;
    use std::fs;
    #[test]
    fn only_waiting_for_an_inventory_grant_retries_hourly() {
        let home = test_home("inventory-wait");
        let path = home.join("device.json");
        let devices = ottto_core::FileDeviceStore::new(path.clone());
        let local_check = || {
            harvest_all_once(&home, &home, None, &devices, || {
                panic!("unexpected credential read")
            })
        };
        let interval = || inventory_interval(&local_check());
        let hour = Duration::from_secs(3600);
        assert_eq!(interval(), hour);
        let mut device = cc_device("synthetic");
        device.sources = vec!["pi".to_string()];
        devices.save(&device).unwrap();
        assert_eq!(interval(), hour);
        devices.save(&cc_device("original")).unwrap();
        let changed = harvest_all_once(&home, &home, None, &devices, || {
            Ok((cc_device("changed"), String::new()))
        });
        assert_eq!(inventory_interval(&changed), hour);
        let failed = harvest_all_once(&home, &home, None, &devices, || Err(anyhow!("unavailable")));
        assert_eq!(inventory_interval(&failed), 6 * hour);
        fs::write(path, b"{").unwrap();
        assert_eq!(interval(), 6 * hour);
        fs::create_dir_all(home.join("mcp_inventory")).unwrap();
        fs::write(home.join("mcp_inventory/disabled"), b"").unwrap();
        assert!(matches!(local_check(), Ok(InventoryOutcome::Complete)));
        assert_eq!(interval(), 6 * hour);
        fs::remove_dir_all(home).unwrap();
    }
}
