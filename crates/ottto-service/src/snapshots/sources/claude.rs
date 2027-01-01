//! Claude Code: context posture, settings defaults, the usage census,
//! desktop session titles, subagent identity, agent metadata and the
//! usage-field readers of one transcript record.

use super::SelectionMetadata;
use crate::codex_prelude_footprint::CodexPreludeFeed;
use crate::context_footprint::CwdProjection;
use crate::snapshots::sampled_scan::SharedCache;
use crate::snapshots::{ClaudeTitleMetadata, CodexTitleMetadata, OwnedSourceScan, ScanIndex};
use crate::transcript_acquisition::Scope;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(in crate::snapshots) mod account;
pub(crate) mod billed_line;
pub(in crate::snapshots) mod cache_reasons;
pub(in crate::snapshots) mod census;
pub(crate) mod context_file_birth;
pub(in crate::snapshots) mod context_posture;
pub(crate) mod cross_root_evidence;
pub(in crate::snapshots) mod desktop_titles;
pub(in crate::snapshots) mod line;
pub(crate) mod request_accounts;
pub(crate) mod response_records;
pub(in crate::snapshots) mod settings_defaults;
pub(in crate::snapshots) mod subagent_identity;
#[cfg(test)]
pub(in crate::snapshots) mod tests;

/// The Claude Code source: a marker type, never a value.
pub(in crate::snapshots) enum Claude {}

/// Only Claude prepare applies the witness and copy-prefix rules.
#[derive(Clone, Copy)]
pub(crate) struct ClaudePrepare(());

impl ClaudePrepare {
    pub(crate) fn apply_witness_rules(self, index: &mut ScanIndex, support_dir: &Path) {
        index.adopt_effective_upload_body_witness_revision_monotonically();
        index.load_claude_reemission_exclusions(support_dir);
        crate::snapshots::claude_request_money::e2::apply_money_rules(index);
        // Observe the always-on contract BEFORE the committed baseline, so an
        // unaccepted/shed page keeps it and its latch. It re-owes no history.
        index.observe_claude_request_identity_contract(true);
    }

    pub(crate) fn copy_priority(
        self,
        index: &mut ScanIndex,
        support_dir: &Path,
        roots: &[PathBuf],
        collected_at: &str,
        window_days: u64,
    ) -> Vec<PathBuf> {
        match crate::snapshots::claude_copy_prefix_reread::prepare(
            index,
            support_dir,
            roots,
            collected_at,
            window_days,
        ) {
            Ok(paths) => paths,
            Err(_) => {
                eprintln!("local Claude copy-prefix re-read: request_refused=1");
                Vec::new()
            }
        }
    }
}

impl Claude {
    pub(in crate::snapshots) const CLAUDE_PREPARE: Option<ClaudePrepare> = Some(ClaudePrepare(()));

    pub(in crate::snapshots) fn selection_metadata(
        roots: &[PathBuf],
        index: &mut ScanIndex,
        collected_at: &str,
        carry_cache: Option<(&SharedCache, &Scope)>,
    ) -> SelectionMetadata {
        let codex = CodexTitleMetadata::default();
        let claude_identity_census_was_complete = index.claude_desktop_identity_census_complete;
        let claude_sidecar_was_incomplete = index
            .claude_desktop_store_retry_not_before_unix_seconds
            .is_some()
            || index.claude_desktop_store_cursor.is_some()
            || index.claude_desktop_store_sweep_had_errors;
        let mut claude_title_metadata = {
            let mut load = |facts: &mut _| {
                ClaudeTitleMetadata::load_from_roots_reusing(
                    index.admission.desktop(roots),
                    index,
                    collected_at,
                    facts,
                )
            };
            if let Some((cache, _)) = carry_cache {
                cache.with_desktop_titles(load)
            } else {
                load(&mut Default::default())
            }
        };
        if !claude_identity_census_was_complete
            && !claude_title_metadata.original_identity_census_incomplete
        {
            // Attribute the existing account-held retry reads to their recovered
            // metadata proof. This does not select, rearm or authorize any file.
            claude_title_metadata.note_completed_account_holds(index);
        }
        let sidecar_restart = (claude_sidecar_was_incomplete
            && !claude_title_metadata.sidecar_census_incomplete)
            || (claude_identity_census_was_complete
                && claude_title_metadata.original_identity_census_incomplete);
        SelectionMetadata {
            claude: claude_title_metadata,
            codex,
            sidecar_restart,
        }
    }

    pub(in crate::snapshots) fn attach_observer(
        scan: OwnedSourceScan,
        cwds: &Arc<CwdProjection>,
        _preludes: &Arc<CodexPreludeFeed>,
        _roots: &[PathBuf],
        _scope: &crate::snapshot_roots::confirmed::Scope,
    ) -> OwnedSourceScan {
        scan.with_line_observer("footprint", cwds.observer())
    }
}

mod native_lines {
    use super::Claude;
    use crate::snapshots::{
        apply_claude_code_line, claude_code_delta_usage, claude_fork_line_provenance,
        claude_request_census, claude_request_money, claude_subagent_identity, scan,
        ClaudeFileBirth, ClaudeFinish, ClaudeForkLineProvenance, FinishCapture, FinishFacts,
        FinishInputs, NativeLines, OpenFacts, ScanIndex, SnapshotAccumulator, UsageEvidence,
        UsageShape,
    };
    use serde_json::Value;
    use std::fs::{self, File};
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    #[cfg(unix)]
    use std::time::UNIX_EPOCH;

    impl Claude {
        /// The Workflow journal under Claude Code's roots is bookkeeping and never a session.
        pub(in crate::snapshots) fn excludes_transcript(path: &Path) -> bool {
            super::subagent_identity::claude_transcript_excluded_from_snapshots(path)
        }

        /// Withdraws what an earlier read of this file proved. The scan calls it
        /// where a failed or refused read makes that proof invalid.
        /// Claude Code keeps that evidence in the file's request census record.
        pub(in crate::snapshots) fn withdraw_read_evidence(index: &mut ScanIndex, path: &Path) {
            claude_request_census::invalidate_claude_request_census(index, path);
        }

        /// Top-level Claude sessions use their parsed session ID as the launch worker ID.
        pub(in crate::snapshots) fn launch_worker_id(id: &str) -> String {
            id.to_owned()
        }

        /// `into_items` replaces the parent ID in a subagent file with a path-based
        /// ID that is never a UUID. Launch events can only name workers by UUID.
        pub(in crate::snapshots) fn skips_launch_lookup(path: &Path) -> bool {
            claude_subagent_identity(path).is_some()
        }

        pub(in crate::snapshots) fn usage_shape(value: &Value) -> UsageShape {
            let dropped = (value.pointer("/message/usage").is_some()
                || value.pointer("/usage").is_some()
                || value.pointer("/payload/usage").is_some())
                && claude_code_delta_usage(value).is_none();
            let positive = claude_code_delta_usage(value)
                .map(|usage| !usage.is_zero())
                .unwrap_or(false);
            UsageShape { dropped, positive }
        }
    }

    impl NativeLines for Claude {
        const REVISION: u32 = 1;

        type Open<'a> = ();

        fn prepare_open(
            acc: &mut SnapshotAccumulator,
            held: &File,
            path: &Path,
            _title: Self::Open<'_>,
        ) -> std::io::Result<OpenFacts> {
            acc.session_start.enable_mcp_roster();
            // Birth of the opened object itself; a later path lookup could
            // describe a replacement file. One read, shared by the birth rule
            // (this open only) and the ledger (first-seen birth).
            let opened = held.metadata().ok();
            acc.claude_file_birth = ClaudeFileBirth::observe(path, opened.as_ref());
            Ok(OpenFacts {
                claude_opened_birth: opened.as_ref().and_then(opened_file_birth),
            })
        }

        /// A proved inherited fork line is no evidence of this file's usage.
        fn apply_line(
            value: &Value,
            _raw: &str,
            acc: &mut SnapshotAccumulator,
            evidence: &mut UsageEvidence<'_>,
        ) {
            if claude_fork_line_provenance(value) != ClaudeForkLineProvenance::Inherited {
                evidence.observe(value, Self::usage_shape(value));
            }
            apply_claude_code_line(value, acc);
        }

        type Finish<'a> = ClaudeFinish<'a>;

        fn finish_facts(
            acc: &mut SnapshotAccumulator,
            mut input: FinishInputs<'_, Self::Finish<'_>>,
        ) -> (FinishFacts, FinishCapture) {
            let money_context = input.source.money_context.take();
            let active_seconds = claude_request_money::e2::timed("claude.finalize", || {
                acc.finalize_claude_responses_e2(money_context)
            });
            if let Some(metadata) = input.source.title {
                acc.apply_claude_title_metadata(input.path, metadata);
            }
            // A subagent transcript's "first user prompt" is the Task/Workflow
            // prompt BODY the parent injected, not a human-authored title. Agent
            // sessions are named from label material only (`agent_label` above);
            // prompt content must never become their display name. The captured
            // first-prompt MATERIAL still feeds attribution grouping unchanged.
            if claude_subagent_identity(input.path).is_none() {
                acc.apply_first_prompt_fallback();
            }
            let recognized_usage_drop_count = input.add_final_drops(acc);
            let capture = input.capture_common(acc);
            if !input.report.complete() || recognized_usage_drop_count > 0 {
                if let Some(evidence) = &mut acc.claude_desktop_identity {
                    if evidence.identity_disposition == Some("complete") {
                        evidence.identity_disposition = Some("missing");
                    }
                }
            }
            let host_dispatch = input
                .source
                .title
                .and_then(|metadata| acc.t3_dispatch(input.path, metadata.t3_dispatch.as_deref()))
                .or_else(|| acc.conductor_claude(input.path));
            (
                FinishFacts {
                    active_seconds: active_seconds.filter(|_| {
                        acc.cache_requests_complete
                            && recognized_usage_drop_count == 0
                            && input.report.over_line_cap_count == 0
                    }),
                    host_dispatch,
                    ..Default::default()
                },
                capture,
            )
        }
    }

    /// `created()` of an opened file with its device and inode, or None when the
    /// file system cannot report it. Never a default (0, mtime or now).
    fn opened_file_birth(
        metadata: &fs::Metadata,
    ) -> Option<claude_request_census::ClaudeRequestBirth> {
        #[cfg(unix)]
        {
            let created = metadata.created().ok()?.duration_since(UNIX_EPOCH).ok()?;
            Some(claude_request_census::ClaudeRequestBirth {
                unix_seconds: scan::lines::parser::claude_birth_seconds(created.as_secs())?,
                device: metadata.dev(),
                inode: metadata.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            None
        }
    }
}
