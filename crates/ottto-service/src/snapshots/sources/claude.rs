//! Claude Code: context posture, settings defaults, the usage census,
//! desktop session titles, subagent identity, agent metadata and the
//! usage-field readers of one transcript record.

pub(in crate::snapshots) mod account;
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

mod native_lines {
    use super::Claude;
    use crate::snapshots::{
        apply_claude_code_line, claude_code_delta_usage, claude_fork_line_provenance,
        claude_request_census, claude_request_money, claude_subagent_identity, scan,
        ClaudeFileBirth, ClaudeForkLineProvenance, CodexTitleMetadata, FinishCapture, FinishFacts,
        FinishInputs, NativeLines, SnapshotAccumulator, UsageEvidence, UsageShape,
    };
    use serde_json::Value;
    use std::fs::{self, File};
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    #[cfg(unix)]
    use std::time::UNIX_EPOCH;

    impl Claude {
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

        fn prepare_open(
            acc: &mut SnapshotAccumulator,
            held: &File,
            path: &Path,
            _title: Option<&CodexTitleMetadata>,
        ) -> std::io::Result<Option<claude_request_census::ClaudeRequestBirth>> {
            acc.session_start.enable_mcp_roster();
            // Birth of the opened object itself; a later path lookup could
            // describe a replacement file. One read, shared by the birth rule
            // (this open only) and the ledger (first-seen birth).
            let opened = held.metadata().ok();
            acc.claude_file_birth = ClaudeFileBirth::observe(path, opened.as_ref());
            Ok(opened.as_ref().and_then(opened_file_birth))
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

        fn finish_facts(
            acc: &mut SnapshotAccumulator,
            mut input: FinishInputs<'_>,
        ) -> (FinishFacts, FinishCapture) {
            let money_context = input.money_context.take();
            claude_request_money::e2::timed("claude.finalize", || {
                acc.finalize_claude_responses_e2(money_context)
            });
            if let Some(metadata) = input.claude_title_metadata {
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
            (FinishFacts::default(), capture)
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
