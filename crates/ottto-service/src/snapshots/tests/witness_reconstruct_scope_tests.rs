// An idle member can bind its own census entry for context posture.
use super::*;

/// How an idle (unread) family member's census record and index entry stand.
/// Every case but `none` stores an unverified record at revision `e`.
const IDLE_CASES: [&str; 5] = ["none", "verified", "tagged", "mismatch", "missing"];

/// Stage an idle member of `root`'s family: it is not in the page, so only
/// its own index entry can bind its unverified census record.
fn stage_idle_member(index: &mut ScanIndex, dir: &Path, root: &str, case: &str) {
    use crate::snapshots::claude_request_census::{
        claude_request_hash, ClaudeRequestCensusRecord, ClaudeRequestCensusShape,
    };
    let key = local_index_key(&dir.join(root).join("subagents/agent-idle.jsonl"));
    if case != "missing" {
        let mut entry = manifest_index_entry(None);
        entry.source_file_fingerprint = hex64(if case == "mismatch" { 'f' } else { 'e' });
        if case == "tagged" {
            entry.scan_identity_version = Some(format!(
                "{}+sampled_unverified:v2:0:p",
                crate::snapshots::LOCAL_SCAN_INDEX_IDENTITY_VERSION
            ));
        }
        assert_eq!(entry.has_sampled_tag(), case == "tagged");
        index.files.insert(key.clone(), entry);
    }
    if case != "none" {
        let record = ClaudeRequestCensusRecord::synthetic_for_test(
            &hex64('e'),
            1,
            ClaudeRequestCensusShape::Exact,
            vec![claude_request_hash("req_idle")],
        )
        .with_unverified_for_test(true);
        index
            .claude_request_census_mut_for_test()
            .insert_for_test(&key, record);
    }
}

fn context_posture(item: &SnapshotItem) -> [Option<u64>; 4] {
    [
        item.first_turn_context_tokens,
        item.peak_context_fill_tokens,
        item.last_turn_context_tokens,
        item.compaction_count,
    ]
}

/// The page as the strict (pre-binding) gate leaves it: posture cleared and
/// withheld as unknown birth. Everything else must already be equal.
fn posture_withheld(items: &[SnapshotItem]) -> serde_json::Value {
    let items = items
        .iter()
        .cloned()
        .map(|mut item| {
            clear_claude_context_posture(&mut item);
            item.claude_file_birth_verdict = Some(ClaudeFileBirthVerdict::UnknownBirth);
            item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
            item
        })
        .collect::<Vec<_>>();
    serde_json::to_value(items).unwrap()
}

/// [money] An idle subagent whose own index entry is verified at its census
/// revision no longer clears its family's context posture. A sealed-prefix
/// tag, a fingerprint mismatch or no entry still clears it, and the cache rows
/// stay on the strict in-batch rule.
#[test]
fn idle_verified_member_keeps_family_context_posture() {
    let mut withheld = BTreeMap::new();
    for case in IDLE_CASES {
        let (dir, parent, mut items) = claude_account_family_fixture(true);
        let child_agent = "a4d1585d310070d0f";
        let api_rows = (1..=5)
            .map(|n| {
                complete_api_row(
                    &parent,
                    &format!("req_{n}"),
                    n,
                    10,
                    if n == 5 { 1 } else { 10 },
                    0,
                )
            })
            .collect::<Vec<_>>();
        let trace_rows = (1..=5)
            .map(|n| {
                complete_trace_row(
                    &parent,
                    &format!("req_{n}"),
                    if n == 5 { child_agent } else { "" },
                )
            })
            .collect::<Vec<_>>();
        let api_report = crate::claude_local_otel::ClaudeLocalOtelLoadReport {
            evidence: BTreeMap::from([(parent.clone(), api_rows)]),
            health: Default::default(),
        };
        let trace_report = crate::claude_local_otel::ClaudeTraceOwnershipLoadReport {
            evidence: BTreeMap::from([(parent.clone(), trace_rows)]),
            ..Default::default()
        };
        let mut index =
            crate::snapshots::e2_pipeline_scan_fixture::ordinary_index(ScanIndex::default());
        for path in [
            dir.join(format!("{parent}.jsonl")),
            dir.join(&parent)
                .join(format!("subagents/agent-{child_agent}.jsonl")),
        ] {
            index
                .files
                .insert(local_index_key(&path), manifest_index_entry(None));
        }
        stage_idle_member(&mut index, &dir, &parent, case);

        let disposition = apply_claude_reported_usage_with_index(
            &mut items,
            &api_report,
            &trace_report,
            &mut index,
        );

        let child = &items[1];
        let kept = matches!(case, "none" | "verified");
        assert_eq!(
            context_posture(child),
            if kept {
                [Some(10), Some(10), Some(10), Some(0)]
            } else {
                [None; 4]
            },
            "{case}"
        );
        assert_eq!(
            child.claude_file_birth_verdict(),
            Some(if kept {
                ClaudeFileBirthVerdict::Admitted
            } else {
                ClaudeFileBirthVerdict::UnknownBirth
            }),
            "{case}"
        );
        // Cache rows keep the strict rule: only the unpoisoned family ships them.
        assert_eq!(child.cache_observations.is_some(), case == "none", "{case}");
        assert!(
            disposition.quarantined_source_session_ids.is_empty(),
            "{case}"
        );
        if matches!(case, "verified" | "tagged") {
            withheld.insert(case, posture_withheld(&items));
        }
        let _ = fs::remove_dir_all(dir);
    }
    // Same index fingerprints, only the entry's sealed-prefix tag differs:
    // the bodies are equal except the posture fields.
    assert_eq!(withheld["verified"], withheld["tagged"]);
}
