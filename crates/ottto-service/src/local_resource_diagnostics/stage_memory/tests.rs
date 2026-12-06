use super::*;
use crate::local_resource_diagnostics::{capture, pass_ended, source_prepare};
use serde_json::json;

/// What the shared prepare path does: one scope per prepare, reported and
/// closed by its `source_prepare` row.
fn prepare<T>(source: SnapshotSource, inner: impl FnOnce() -> T) -> T {
    let _scope = open(source);
    let result = source_prepare(source.api_slug(), inner, |_| false);
    pass_ended(source.api_slug());
    result
}
fn prepare_rows(rows: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    rows.iter()
        .filter(|row| row["stage"] == "source_prepare")
        .collect()
}
fn stages(row: &serde_json::Value) -> Vec<String> {
    row["counts"]["stage_memory"]
        .as_object()
        .map(|stages| stages.keys().cloned().collect())
        .unwrap_or_default()
}

/// [behaviour] Consecutive Claude, Codex and Pi prepares on one thread each
/// report their own source with only the stages and gauges they reached.
#[test]
fn consecutive_sources_report_only_their_own_stages() {
    let (_, rows) = capture(|| {
        prepare(SnapshotSource::ClaudeCode, || {
            drop(interval(Stage::RpcStatus));
            let _hydrate = interval(Stage::Hydrate);
            gauge(Gauge::ClaudeCensusHashes, 7);
        });
        prepare(SnapshotSource::Codex, || {
            drop(interval(Stage::RpcStatus));
            let _scan_setup = interval(Stage::ScanSetup);
            drop(interval(Stage::Select));
            gauge(Gauge::CodexSidecarReloadBytes, 11);
            gauge(Gauge::CodexSidecarReloadBytes, 5);
        });
        prepare(SnapshotSource::Pi, || drop(interval(Stage::RpcStatus)));
    });
    let rows = prepare_rows(&rows);
    assert_eq!(
        rows.iter()
            .map(|row| row["source"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["claude_code", "codex", "pi"]
    );
    assert_eq!(stages(rows[0]), ["hydrate", "rpc_status"]);
    assert_eq!(stages(rows[1]), ["rpc_status", "scan_setup", "select"]);
    assert_eq!(stages(rows[2]), ["rpc_status"]);
    assert_eq!(
        rows[0]["counts"]["stage_gauges"],
        json!({"claude_census_hashes": 7})
    );
    assert_eq!(
        rows[1]["counts"]["stage_gauges"],
        json!({"codex_sidecar_reload_heap_bytes": 11})
    );
    assert!(rows[2]["counts"].get("stage_gauges").is_none());
    let select = &rows[1]["counts"]["stage_memory"]["select"];
    assert_eq!(select["within"], "scan_setup");
    for row in &rows {
        for (name, stage) in row["counts"]["stage_memory"].as_object().unwrap() {
            assert_eq!(stage["intervals"], 1, "{name}");
            assert!(stage["coverage_pct"].as_u64().unwrap() <= 100, "{name}");
            assert!(stage["wall_us"].is_u64() && stage["footprint_samples"].is_u64());
            let bytes =
                ["start", "peak", "end"].map(|at| stage[format!("{at}_footprint_bytes")].as_u64());
            if let [Some(start), Some(peak), Some(end)] = bytes {
                assert!(peak >= start && peak >= end, "{name}");
            }
        }
    }
    assert_eq!(source_or(None), None);
}

/// [behaviour] A skipped, refused or failed prepare reports only the stages
/// it reached; an unwound one reports nothing; none leaves anything behind.
#[test]
fn early_exits_close_the_scope_and_leave_nothing_stale() {
    let (_, rows) = capture(|| {
        let skipped = prepare(SnapshotSource::Codex, || {
            drop(interval(Stage::RpcStatus));
            None::<()>
        });
        assert!(skipped.is_none());
        let refused = prepare(SnapshotSource::ClaudeCode, || {
            let _hydrate = interval(Stage::Hydrate);
            checkpoint(Checkpoint::HydrateRouteEntry);
            Err::<(), _>(anyhow::anyhow!("synthetic refusal"))
        });
        assert!(refused.is_err());
        let unwound = std::panic::catch_unwind(|| {
            prepare(SnapshotSource::Pi, || {
                let _claims = interval(Stage::Claims);
                gauge(Gauge::LedgerBytes, 5);
                checkpoint(Checkpoint::HydrateExit);
                panic!("synthetic prepare failure");
            })
        });
        assert!(unwound.is_err());
        pass_ended(SnapshotSource::Pi.api_slug());
        assert_eq!(source_or(None), None);
        // Outside a scope nothing is recorded or kept for the next one.
        assert!(interval(Stage::Select).is_none());
        gauge(Gauge::SelectedFiles, 3);
        checkpoint(Checkpoint::HydrateExit);
        prepare(SnapshotSource::Pi, || ());
    });
    let rows = prepare_rows(&rows);
    assert_eq!(
        rows.iter()
            .map(|row| row["source"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["codex", "claude_code", "pi"]
    );
    assert_eq!(stages(rows[0]), ["rpc_status"]);
    assert_eq!(stages(rows[1]), ["hydrate"]);
    let entry = &rows[1]["counts"]["stage_checkpoints"]["hydrate_route_entry"];
    assert_eq!(entry["within"], "hydrate");
    assert_eq!(entry["count"], 1);
    assert_eq!(rows[2]["counts"], json!({}));
}

/// [behaviour] Storage events take the open prepare's source, else the
/// innermost route tag; a route tag ends with its guard.
#[test]
fn events_take_the_prepare_source_then_the_route() {
    assert_eq!(source_or(None), None);
    let codex = route(SnapshotSource::Codex);
    assert_eq!(source_or(None), Some(SnapshotSource::Codex));
    {
        let _pi = route(SnapshotSource::Pi);
        assert_eq!(source_or(None), Some(SnapshotSource::Pi));
        let _scope = open(SnapshotSource::ClaudeCode);
        assert_eq!(
            source_or(Some(SnapshotSource::Pi)),
            Some(SnapshotSource::ClaudeCode)
        );
    }
    assert_eq!(source_or(None), Some(SnapshotSource::Codex));
    assert_eq!(
        source_or(Some(SnapshotSource::Pi)),
        Some(SnapshotSource::Pi)
    );
    drop(codex);
    assert_eq!(source_or(None), None);
}
