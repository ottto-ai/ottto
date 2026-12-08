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
            adapter_count("claude_census_hashes", 7);
        });
        prepare(SnapshotSource::Codex, || {
            drop(interval(Stage::RpcStatus));
            let _scan_setup = interval(Stage::ScanSetup);
            drop(interval(Stage::Select));
            adapter_count("codex_sidecar_reload_heap_bytes", 11);
            adapter_count("codex_sidecar_reload_heap_bytes", 5);
            adapter_label("codex_sidecar_reload_cause", "stamp_changed");
            gauges([(Gauge::SelectedFiles, 2), (Gauge::ScanRoots, 3)]);
            gauge_with(Gauge::DecoderContextBytes, || 9);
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
        rows[0]["counts"]["stage_adapter"],
        json!({"claude_census_hashes": 7})
    );
    assert!(rows[0]["counts"].get("stage_gauges").is_none());
    assert_eq!(
        rows[1]["counts"]["stage_adapter"],
        json!({
            "codex_sidecar_reload_heap_bytes": 11,
            "codex_sidecar_reload_cause": "stamp_changed",
        })
    );
    assert_eq!(
        rows[1]["counts"]["stage_gauges"],
        json!({"selected_files": 2, "scan_roots": 3, "decoder_context_high_water_bytes": 9})
    );
    for row in [rows[0], rows[2]] {
        assert!(row["counts"].get("stage_gauges").is_none());
    }
    assert!(rows[2]["counts"].get("stage_adapter").is_none());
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
    assert_eq!(source(), None);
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
            checkpoint(Checkpoint::RouteEntry, StateV2Memory::default());
            Err::<(), _>(anyhow::anyhow!("synthetic refusal"))
        });
        assert!(refused.is_err());
        let unwound = std::panic::catch_unwind(|| {
            prepare(SnapshotSource::Pi, || {
                let _claims = interval(Stage::Claims);
                gauge(Gauge::LedgerBytes, 5);
                checkpoint(Checkpoint::Exit, StateV2Memory::default());
                panic!("synthetic prepare failure");
            })
        });
        assert!(unwound.is_err());
        pass_ended(SnapshotSource::Pi.api_slug());
        assert_eq!(source(), None);
        // Outside a scope nothing is recorded, computed or kept for the next one.
        assert!(!active() && interval(Stage::Select).is_none());
        gauge(Gauge::SelectedFiles, 3);
        gauge_with(Gauge::DecoderContextBytes, || unreachable!("no open scope"));
        adapter_count("claude_census_hashes", 3);
        checkpoint(Checkpoint::Exit, StateV2Memory::default());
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
    assert_eq!(source(), None);
    let codex = route(SnapshotSource::Codex);
    assert_eq!(source(), Some(SnapshotSource::Codex));
    {
        let _pi = route(SnapshotSource::Pi);
        assert_eq!(source(), Some(SnapshotSource::Pi));
        let _scope = open(SnapshotSource::ClaudeCode);
        assert_eq!(source(), Some(SnapshotSource::ClaudeCode));
    }
    assert_eq!(source(), Some(SnapshotSource::Codex));
    drop(codex);
    assert_eq!(source(), None);
}

/// [behaviour] A top-level stage started while another is still open names
/// it as `within` and hands it back when it ends; adapter fields beyond the
/// fixed slots are not recorded.
#[test]
fn overlapping_stages_and_adapter_fields_are_bounded() {
    let (_, rows) = capture(|| {
        prepare(SnapshotSource::Codex, || {
            let progress = interval(Stage::Progress);
            drop(interval(Stage::ProgressImport));
            drop(interval(Stage::Select));
            drop(progress);
            for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i"] {
                adapter_count(name, 1);
            }
        });
    });
    let rows = prepare_rows(&rows);
    let stages = &rows[0]["counts"]["stage_memory"];
    assert_eq!(stages["progress_import"]["within"], "progress");
    assert_eq!(stages["select"]["within"], "progress");
    assert!(stages["progress"].get("within").is_none());
    assert_eq!(
        rows[0]["counts"]["stage_adapter"]
            .as_object()
            .unwrap()
            .len(),
        ADAPTER_FIELDS
    );
}

/// [behaviour] An interval that straddles a sampler tick covers at most its
/// own wall time: two 2 ms intervals, one claiming three 50 ms ticks, read
/// as half covered, not fully. Fixed wall times; no clock is read.
#[test]
fn coverage_is_capped_per_interval() {
    let span = |covered_us: u64| footprint::Span {
        samples: covered_us / 50_000,
        covered_us,
        ..Default::default()
    };
    let first = Row::merge(None, span(150_000), 2_000, Some(Stage::Claims));
    assert_eq!((first.covered_us, first.coverage_pct), (2_000, 100));
    let both = Row::merge(Some(first), span(0), 2_000, None);
    assert_eq!(
        (
            both.wall_us,
            both.covered_us,
            both.coverage_pct,
            both.intervals
        ),
        (4_000, 2_000, 50, 2)
    );
    assert_eq!(both.footprint_samples, 3);
    assert_eq!(both.within, Some("claims"));
}

/// [behaviour] An interval left open across a reopened scope records into
/// neither scope, and the replaced scope's guard leaves the new one open.
#[test]
fn a_stale_interval_records_only_into_its_own_scope() {
    let first = open(SnapshotSource::Codex);
    let stale = interval(Stage::Claims);
    assert!(stale.is_some());
    let second = open(SnapshotSource::Codex);
    drop(stale);
    drop(first);
    assert!(active());
    let counts = take(SnapshotSource::Codex.api_slug()).expect("the reopened scope");
    assert_eq!(serde_json::to_value(&counts).unwrap(), json!({}));
    drop(second);
    assert!(!active());
}
