//! The catalog inside a whole MCP inventory pass, against a mock server.

use super::*;
use crate::mcp_inventory::tests::{
    cc_device, inventory_post_count, mock_backend_with, mock_cc_home, run_harvest, HintMode,
    OnHint, CATALOG_CONSENT_SINCE,
};
use crate::mcp_inventory::{cache_path, destination_identity, org_disabled_marker_path};
use crate::upload_policy::{harvest_allowed, remembered_policy};
use std::sync::{Arc, Mutex};

/// What one pass did, seen from the mock server and the support folder.
struct PassSeen {
    requests: Vec<String>,
    /// The mock MCP server was started.
    launched: bool,
    /// The remembered upload policy allows names.
    names: bool,
    /// The saved harvest switch, read as a failed hint would read it.
    harvest: bool,
    cached: bool,
}

impl PassSeen {
    fn count(&self, path: &str) -> usize {
        self.requests
            .iter()
            .filter(|request| request.contains(path))
            .count()
    }
}

/// An earlier pass left consent and one pending list (its recheck failed)
/// with Readable labels remembered On and a saved harvest grant; then one inventory pass runs whose
/// first answer is open and whose recheck answers `recheck`. The mock
/// server must take exactly `requests` requests. `None` where the platform
/// reports no file birth.
fn late_pass(
    name: &str,
    recheck: HintMode,
    requests: usize,
    on_hint: impl Fn(&Path, &LocalDeviceBinding, usize) + Send + 'static,
) -> Option<PassSeen> {
    let h = Harness::new(name);
    if !h.transcript("s1", &["mcp__docs__fetch"]) {
        return None;
    }
    let (home, support_dir) = mock_cc_home(name);
    let device = cc_device("device_test");
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let hook: OnHint = {
        let (support_dir, device) = (support_dir.clone(), device.clone());
        Box::new(move |n| on_hint(&support_dir, &device, n))
    };
    let (base, server) = mock_backend_with(captured.clone(), requests, recheck, Some(hook));
    let client = SnapshotApiClient::new(base.clone());
    let identity = destination_identity(&device, "otm_test", &base);

    let mut open = hint(1, true, true);
    open.mcp_tool_catalog_consent_since = Some(CATALOG_CONSENT_SINCE.to_owned());
    assert!(remembered_policy(&support_dir, &identity, Some(&open)).names());
    // A saved harvest grant, so a stop that saves the opt-out shows.
    let marker = org_disabled_marker_path(&support_dir, SnapshotSource::ClaudeCode);
    assert!(harvest_allowed(&marker, &identity, Some(true)));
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
        current: &|| true,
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

    run_harvest(&client, &device, &base, &home, &support_dir).expect("the pass ends quietly");

    // A pass that stops early leaves the mock waiting: fail, never hang.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !server.is_finished() {
        let got = captured.lock().unwrap().len();
        assert!(
            Instant::now() < deadline,
            "{name}: the mock server saw {got} of {requests} requests"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    server.join().expect("server thread");
    let pass = PassSeen {
        requests: captured.lock().unwrap().clone(),
        launched: home.join("mock_mcp.sh.started").exists(),
        names: remembered_policy(&support_dir, &identity, None).names(),
        harvest: harvest_allowed(
            &org_disabled_marker_path(&support_dir, SnapshotSource::ClaudeCode),
            &identity,
            None,
        ),
        cached: cache_path(&support_dir, SnapshotSource::ClaudeCode).exists(),
    };
    let _ = std::fs::remove_dir_all(&home);
    Some(pass)
}

fn no_hook(_: &Path, _: &LocalDeviceBinding, _: usize) {}

/// Asserts the pass stopped at the recheck: token, the pass's hint and the
/// recheck, and nothing launched or sent.
fn stopped_at_the_recheck(pass: &PassSeen) {
    assert_eq!(pass.requests.len(), 3);
    assert_eq!(pass.count("/activity-hints"), 2, "the catalog rechecked");
    assert_eq!(pass.count("/mcp/tool-catalog"), 0);
    assert_eq!(inventory_post_count(&pass.requests), 0);
    assert!(!pass.launched, "no MCP server starts");
    assert!(!pass.cached);
}

/// Control: a recheck that keeps both switches On lets the pass launch the
/// server and send the inventory, so the stops below are the recheck's.
#[test]
fn an_unchanged_recheck_lets_the_inventory_pass_run() {
    let recheck = HintMode::CatalogRecheck {
        names: true,
        harvest: true,
    };
    // Token, hint, recheck, catalog POST, inventory POST.
    let Some(pass) = late_pass("catalog-recheck-on", recheck, 5, no_hook) else {
        return;
    };
    assert_eq!(pass.count("/activity-hints"), 2);
    assert_eq!(pass.count("/mcp/tool-catalog"), 1);
    assert_eq!(inventory_post_count(&pass.requests), 1);
    assert!(pass.launched);
    assert!(pass.names && pass.harvest);
}

/// [regress] Readable labels turned off between the pass's first answer and
/// the catalog's send-time recheck stops the whole inventory pass, and
/// labels Off is what is remembered.
#[test]
fn readable_labels_off_at_the_send_time_recheck_stops_the_inventory_pass() {
    let recheck = HintMode::CatalogRecheck {
        names: false,
        harvest: true,
    };
    let Some(pass) = late_pass("catalog-recheck-names-off", recheck, 3, no_hook) else {
        return;
    };
    stopped_at_the_recheck(&pass);
    assert!(!pass.names, "labels Off is remembered, not the earlier On");
    assert!(pass.harvest);
}

/// [regress] A recheck with both switches Off saves the harvest opt-out and
/// remembers labels Off too.
#[test]
fn both_switches_off_at_the_recheck_remember_labels_off() {
    let recheck = HintMode::CatalogRecheck {
        names: false,
        harvest: false,
    };
    let Some(pass) = late_pass("catalog-recheck-all-off", recheck, 3, no_hook) else {
        return;
    };
    stopped_at_the_recheck(&pass);
    assert!(
        !pass.names,
        "labels Off is remembered before the opt-out stops the pass"
    );
    assert!(!pass.harvest, "the opt-out replaces the saved grant");
}

/// [regress] An Off seen elsewhere while the recheck is in flight: the
/// recheck's older On cannot let the pass go on.
#[test]
fn a_recheck_older_than_an_off_seen_meanwhile_stops_the_inventory_pass() {
    let recheck = HintMode::CatalogRecheck {
        names: true,
        harvest: true,
    };
    let off = |support: &Path, device: &LocalDeviceBinding, n: usize| {
        if n == 2 {
            let later = SystemTime::now() + Duration::from_secs(60);
            observe_hint(
                support,
                SnapshotSource::ClaudeCode,
                device,
                &hint(1, true, false),
                later,
            );
        }
    };
    let Some(pass) = late_pass("catalog-recheck-stale", recheck, 3, off) else {
        return;
    };
    stopped_at_the_recheck(&pass);
}
