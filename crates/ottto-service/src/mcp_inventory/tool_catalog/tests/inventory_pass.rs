//! The catalog inside a whole MCP inventory pass, against a mock server.

use super::*;
use crate::mcp_inventory::tests::{
    cc_device, inventory_post_count, mock_backend, mock_cc_home, run_harvest, HintMode,
    CATALOG_CONSENT_SINCE,
};
use crate::mcp_inventory::{cache_path, destination_identity};
use crate::upload_policy::remembered_policy;
use std::sync::{Arc, Mutex};

/// [regress] Readable labels turned off between the pass's first settings
/// answer and the catalog's send-time recheck: the recheck stops the whole
/// inventory pass, so no MCP server is launched and no inventory goes, and
/// the newer answer is the one remembered.
#[test]
fn readable_labels_off_at_the_send_time_recheck_stops_the_inventory_pass() {
    let h = Harness::new("catalog-late-names-off");
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return;
    }
    let (home, support_dir) = mock_cc_home("catalog-late-names-off");
    // Token, the pass's hint and the send-time recheck; no catalog or
    // inventory POST.
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let (base, server) = mock_backend(captured.clone(), 3, HintMode::NamesOffAtRecheck);
    let client = SnapshotApiClient::new(base.clone());
    let device = cc_device("device_test");
    let identity = destination_identity(&device, "otm_test", &base);

    // An earlier pass: consent from two hours ago, then the opening read and
    // its list kept pending (that pass's recheck failed).
    let mut open = hint(1, true, true);
    open.mcp_tool_catalog_consent_since = Some(CATALOG_CONSENT_SINCE.to_owned());
    let seen = Seen {
        support_dir: &support_dir,
        source: SnapshotSource::ClaudeCode,
        device: &device,
        identity: &identity,
        authority: authority(&support_dir),
    };
    let root = h.dir.join("projects");
    let roots = move || -> Result<Vec<PathBuf>> { Ok(vec![root.clone()]) };
    let fetch_hint =
        || -> Result<(ActivityHintResponse, SystemTime)> { anyhow::bail!("hint outage") };
    let post = |_: &[u8]| -> Result<Option<Value>> { panic!("no catalog POST") };
    let io = Io {
        roots: &roots,
        fetch_hint: &fetch_hint,
        post: &post,
    };
    let opened = SystemTime::now() - Duration::from_secs(2 * 3600);
    tick(&seen, &io, &open, SystemTime::now(), opened);
    let end = h.last_birth.get() + 1_000_000;
    let settled = UNIX_EPOCH + Duration::from_nanos(u64::try_from(end).unwrap()) + SETTLE;
    let read = tick(&seen, &io, &open, SystemTime::now(), settled);
    assert_eq!((read.files, read.post_failed, read.pending), (1, 1, 1));

    run_harvest(&client, &device, &base, &home, &support_dir)
        .expect("the late Off ends the pass quietly");

    server.join().expect("server thread");
    let requests = captured.lock().unwrap().clone();
    let hints = requests
        .iter()
        .filter(|request| request.contains("/activity-hints"))
        .count();
    assert_eq!(
        hints, 2,
        "the catalog rechecked the settings before sending"
    );
    assert!(!requests
        .iter()
        .any(|request| request.contains("/mcp/tool-catalog")));
    assert_eq!(inventory_post_count(&requests), 0);
    assert!(!cache_path(&support_dir, SnapshotSource::ClaudeCode).exists());
    assert!(!remembered_policy(&support_dir, &identity, None).names());
    let _ = std::fs::remove_dir_all(&home);
}
