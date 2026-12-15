//! The Claude source adapter of a finish: the usage-authority fold over Claude's
//! request and telemetry evidence, run before the shared finish settles and
//! uploads. Codex and Pi supply usage through their own ledgers and skip it.

use super::{
    apply_claude_local_evidence_to_scan_with_ledger_and_budget, identity_cache_wire_reserve,
    FinishEnv, Instant, Result, ScanIndex, SnapshotItem, SnapshotUploadProgress, SourceScanResult,
};

/// Folds Claude's local request and telemetry evidence into this pass's bodies:
/// root accounts, the telemetry seed and accepted identity rows, the evidence
/// fold with its side-call re-read queue and the copy-derived ledger save. Returns
/// the usage-authority disposition and whether the census withheld a body.
pub(super) fn fold_usage_authority(
    env: &FinishEnv<'_>,
    index: &mut ScanIndex,
    scan_result: &mut SourceScanResult,
    upload_progress: &mut SnapshotUploadProgress,
) -> Result<(crate::snapshots::ClaudeUsageAuthorityDisposition, bool)> {
    let FinishEnv {
        machine_id,
        support_dir,
        activity_hint,
        receipt_window_days,
        upload_progress_path,
        claude_scan_roots,
        cache_observations_enabled,
        cache_full_replacement,
        identity_item_cap,
        ..
    } = *env;

    let evidence_started = Instant::now();
    crate::snapshots::claude_request_identity::retain_root_accounts(
        &mut scan_result.snapshots,
        index,
        machine_id,
    );
    let telemetry_window = upload_progress.seed_telemetry(
        support_dir,
        activity_hint,
        scan_result,
        index,
        upload_progress_path,
    )?;
    upload_progress.load_identity(
        (scan_result.snapshots.iter()).map(|item| item.source_session_id.as_str()),
    )?;
    let mut telemetry_ledger = upload_progress.telemetry_only.take();
    let reserve_cache_bytes = |item: &SnapshotItem| {
        if cache_observations_enabled || item.evidence_basis == Some("otel_only") {
            identity_cache_wire_reserve(item, upload_progress, cache_full_replacement)
        } else {
            0
        }
    };
    let (mut disposition, census_withheld, stats) =
        apply_claude_local_evidence_to_scan_with_ledger_and_budget(
            support_dir,
            scan_result,
            index,
            Some(&upload_progress.accepted_identity_buckets),
            crate::snapshots::claude_request_identity::WireBudget {
                max_item_bytes: identity_item_cap,
                reservation: Some(&reserve_cache_bytes),
            },
            telemetry_window.zip(telemetry_ledger.as_deref_mut()),
        );
    upload_progress.telemetry_only = telemetry_ledger;
    scan_result.queue_side_call_hints(
        index,
        claude_scan_roots.as_deref().unwrap_or_default(),
        receipt_window_days,
        &mut disposition,
    );
    // Copy-derived rows: the bodies just built treat these
    // rows as never accepted; the ledger records that durably before any
    // upload, so a lost reply or restart cannot restore their proof.
    if upload_progress
        .accepted_identity_buckets
        .invalidate_copy_derived(&std::mem::take(&mut disposition.copy_invalidated))
    {
        upload_progress.save(upload_progress_path)?;
    }
    if let Ok(counts) = serde_json::to_string(&stats) {
        eprintln!(
            "local snapshot sync: claude local evidence duration_ms={} cache_creation_rejected_interpretations_total={} counts={counts}",
            evidence_started.elapsed().as_millis(),
            crate::snapshots::claude_api_cache_creation_rejection_count(),
        );
    }
    if let Ok(counts) = serde_json::to_string(&stats.context_file_birth) {
        eprintln!("local snapshot sync: claude context basis counts={counts}");
    }
    Ok((disposition, census_withheld))
}
