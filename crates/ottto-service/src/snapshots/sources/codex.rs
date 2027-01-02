//! Codex: runtime config defaults, rollout and creator identity helpers, the
//! usage readers of one rollout line, the recovery capture settlement, the
//! rollout header checks and the sidecar title metadata rows.

use super::claude::ClaudePrepare;
use super::SelectionMetadata;
use crate::codex_prelude_footprint::CodexPreludeFeed;
use crate::context_footprint::CwdProjection;
use crate::snapshots::sampled_scan::SharedCache;
use crate::snapshots::{ClaudeTitleMetadata, CodexTitleMetadata, OwnedSourceScan, ScanIndex};
use crate::transcript_acquisition::Scope;
use std::path::PathBuf;
use std::sync::Arc;

pub(in crate::snapshots) mod config_defaults;
pub(in crate::snapshots) mod context_size;
pub(in crate::snapshots) mod counting;
pub(crate) mod dictionary_slots;
pub(crate) mod eof_fragment;
pub(in crate::snapshots) mod identity;
pub(in crate::snapshots) mod line;
pub(crate) mod mcp_version;
pub(in crate::snapshots) mod recovery_capture;
pub(in crate::snapshots) mod rollout_header;
pub(crate) mod root_copies;
pub(in crate::snapshots) mod sidecar;
pub(crate) mod sqlite_read;
#[cfg(test)]
pub(in crate::snapshots) mod tests;

/// The Codex source: a marker type, never a value.
pub(in crate::snapshots) enum Codex {}

impl Codex {
    pub(in crate::snapshots) const CLAUDE_PREPARE: Option<ClaudePrepare> = None;

    pub(in crate::snapshots) fn selection_metadata(
        roots: &[PathBuf],
        index: &mut ScanIndex,
        _collected_at: &str,
        carry_cache: Option<(&SharedCache, &Scope)>,
    ) -> SelectionMetadata {
        let mut metadata = carry_cache.map_or_else(
            || CodexTitleMetadata::load_from_roots(roots),
            |(cache, scope)| {
                cache.with_codex_sidecars(scope, |facts| {
                    CodexTitleMetadata::load_reused(roots, facts)
                })
            },
        );
        if index.admission.has_exclusions() {
            metadata.admission = Some(Box::new(index.admission.clone()));
        }
        metadata.scope_created_thread_census(index, roots);
        metadata.record_stage_fields();
        SelectionMetadata {
            claude: ClaudeTitleMetadata::default(),
            codex: metadata,
            sidecar_restart: false,
        }
    }

    pub(in crate::snapshots) fn attach_observer(
        scan: OwnedSourceScan,
        _cwds: &Arc<CwdProjection>,
        preludes: &Arc<CodexPreludeFeed>,
        roots: &[PathBuf],
        scope: &crate::snapshot_roots::confirmed::Scope,
    ) -> OwnedSourceScan {
        let legacy = scan.index.legacy_root_count().unwrap_or(roots.len());
        scan.with_line_observer(
            "codex_prelude",
            preludes.observer_for_folders(roots, legacy, Some(scope)),
        )
    }
}

mod native_lines {
    use super::{line::apply_codex_line_with_raw, Codex};
    use crate::snapshots::{
        codex_archive_path, codex_total_usage, CodexTitleMetadata, FinishCapture, FinishFacts,
        FinishInputs, NativeLines, OpenFacts, ScanIndex, SnapshotAccumulator, UsageEvidence,
        UsageShape,
    };
    use serde_json::Value;
    use std::fs::File;
    use std::path::Path;

    impl Codex {
        /// Exclude provider bookkeeping files that can never be sessions.
        /// Codex has no such files under its transcript roots.
        pub(in crate::snapshots) fn excludes_transcript(_path: &Path) -> bool {
            false
        }

        /// Withdraws what an earlier read of this file proved. The scan calls it
        /// where a failed or refused read makes that proof invalid.
        /// Codex keeps no separate request census record for the file.
        pub(in crate::snapshots) fn withdraw_read_evidence(_index: &mut ScanIndex, _path: &Path) {}

        /// Codex launch workers use lowercase UUIDs because UUID case is insignificant.
        /// Other parsed session IDs keep their exact spelling.
        pub(in crate::snapshots) fn launch_worker_id(id: &str) -> String {
            super::identity::resolve_codex_identity(id)
        }

        /// A rollout path alone cannot rule out a launch event for its session.
        pub(in crate::snapshots) fn skips_launch_lookup(_path: &Path) -> bool {
            false
        }

        pub(in crate::snapshots) fn usage_shape(value: &Value) -> UsageShape {
            let recognized = value
                .pointer("/token_count/info/total_token_usage")
                .is_some()
                || value.pointer("/payload/info/total_token_usage").is_some()
                || value.pointer("/payload/total_token_usage").is_some()
                || value.pointer("/total_token_usage").is_some();
            let dropped = recognized && codex_total_usage(value).is_none();
            let positive = codex_total_usage(value)
                .map(|usage| !usage.is_zero())
                .unwrap_or(false);
            UsageShape { dropped, positive }
        }
    }

    impl NativeLines for Codex {
        /// 2 appends the counted requests to the trailer. A revision-1 head reads
        /// with them unknown, and they stay unknown as that file continues.
        const REVISION: u32 = 2;

        type Open<'a> = Option<&'a CodexTitleMetadata>;

        fn prepare_open(
            acc: &mut SnapshotAccumulator,
            held: &File,
            path: &Path,
            title: Self::Open<'_>,
        ) -> std::io::Result<OpenFacts> {
            acc.session_start.enable_mcp_roster();
            if let Some(metadata) = title {
                acc.seed_codex_sidecar_parent(path, &held.metadata()?, metadata);
            }
            Ok(OpenFacts::default())
        }

        /// A complete row the start never sees (bad JSON or bytes) cannot be
        /// ruled out as request-1 evidence.
        fn bad_row(acc: &mut SnapshotAccumulator) {
            let first_turn = acc.first_turn_context_tokens;
            acc.session_start.note_codex_bad_row(first_turn);
            acc.codex_active = None;
        }

        /// Every line is this file's evidence: an inherited prefix is decided
        /// at finish.
        fn apply_line(
            value: &Value,
            raw: &str,
            acc: &mut SnapshotAccumulator,
            evidence: &mut UsageEvidence<'_>,
        ) {
            evidence.observe(value, Self::usage_shape(value));
            apply_codex_line_with_raw(value, acc, Some(raw));
        }

        type Finish<'a> = Option<&'a CodexTitleMetadata>;

        fn finish_facts(
            acc: &mut SnapshotAccumulator,
            mut input: FinishInputs<'_, Self::Finish<'_>>,
        ) -> (FinishFacts, FinishCapture) {
            if let Some(metadata) = input.source {
                acc.apply_codex_title_metadata(input.path, metadata);
            }
            acc.apply_first_prompt_fallback();
            let drops = input.add_final_drops(acc);
            let report = input.report;
            // A parentless created thread is proven only by its complete physical
            // stream. Record an unread line before the ownership decision so the file
            // is held as ownership-incomplete (the generic marking below is too late).
            // A withheld final record is unread too: the prefix is not that stream.
            if (!report.complete() || input.sealed_fragment)
                && acc.codex_parentless_created_thread()
            {
                acc.codex_creator_evidence_conflicted = true;
            }
            // A closed archive whose whole exact stream is inherited parent prefix
            // owns provably zero usage: confirmed-empty, and its inherited usage is
            // no evidence. A plain file may still be live, so it keeps the hold.
            let prefix_only_closed = codex_archive_path(input.path)
                && report.complete()
                && report.over_line_cap_count == 0
                && !input.sealed_fragment
                && acc.codex_ordinal_prefix_only(report.parsed_json_line_count);
            // Keep the candidate retryable even when the ambiguous/incomplete
            // rollout contains no recognized positive usage. Otherwise it could be
            // indexed as confirmed-empty and fall through to inclusive SQLite state
            // on the next scan generation.
            let ownership_incomplete =
                usize::from(!acc.codex_usage_accounting_complete() && !prefix_only_closed);
            let capture = input.capture_common(acc);
            if !report.complete()
                || report.over_line_cap_count != 0
                || input.sealed_fragment
                || drops != 0
            {
                acc.codex_active = None;
            }
            // An unread physical record could contain an earlier/copied/conflicting
            // header. Preserve legacy partial usage behavior, but do not certify the
            // optional original creator witness from an incomplete physical stream.
            if !report.complete() {
                acc.codex_creator_evidence_conflicted = true;
            }
            let facts = FinishFacts {
                active_seconds: None,
                host_dispatch: input.source.and_then(|metadata| {
                    acc.t3_dispatch(input.path, metadata.t3_dispatch.as_deref())
                }),
                ownership_incomplete,
                inherited_empty: prefix_only_closed,
                pi_allow_zero: false,
            };
            (facts, capture)
        }
    }
}
