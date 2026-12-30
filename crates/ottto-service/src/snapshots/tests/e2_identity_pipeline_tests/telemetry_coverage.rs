//! Session coverage across Claude evidence pages.

use super::*;

/// [regress] A session's coverage, fingerprint, tokens and cost are the same
/// whether or not the page also holds the other sessions of its family.
#[test]
fn telemetry_coverage_follows_each_session_across_pages() {
    for (child_matches, zero_parent_usage) in [(true, false), (false, false), (true, true)] {
        let (dir, root, _) = claude_account_family_fixture(false);
        let support = dir.join("support");
        let (mut api, trace) = e2_family_evidence(&root);
        if zero_parent_usage {
            // The occurrence still holds the request ID but has no estimated grain.
            let path = dir.join(format!("{root}.jsonl"));
            let text = fs::read_to_string(&path).unwrap();
            let (first, rest) = text.split_once('\n').unwrap();
            let mut row: Value = serde_json::from_str(first).unwrap();
            row["message"]["usage"] = json!({"input_tokens":0,"output_tokens":0});
            fs::write(path, format!("{row}\n{rest}")).unwrap();
        } else {
            api[0].input_tokens += 1;
            e2_resign(&mut api[0]);
        }
        api[4].output_tokens += 1;
        if !child_matches {
            api[4].input_tokens += 1;
        }
        e2_resign(&mut api[4]);
        e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
        e2_write_rows(
            &support,
            "local-otel/claude-code-trace-ownership",
            &root,
            &trace,
        );

        // Keep the same census and sidecars when a member is off the page.
        let page = |only: Option<&str>| {
            let mut index = ScanIndex::default();
            let mut scan = scan_source_roots_with_test_limit(
                SnapshotSource::ClaudeCode,
                std::slice::from_ref(&dir),
                &mut index,
                "2026-08-02T07:10:00Z",
                7,
                100,
            )
            .unwrap();
            if let Some(id) = only {
                scan.snapshots.retain(|item| item.source_session_id == id);
            }
            crate::snapshot_sync::apply_claude_local_evidence_to_scan(
                &support, &mut scan, &mut index,
            );
            scan.snapshots
        };
        let together = page(None);
        assert_eq!(together.len(), 2);
        for item in together {
            let alone = page(Some(&item.source_session_id));
            assert_eq!(alone.len(), 1);
            let solo = &alone[0];
            let covered = item.source_session_id != root && child_matches;
            if item.source_session_id != root {
                assert_eq!(item.output_tokens, if child_matches { 2 } else { 1 });
            }
            assert_eq!(solo.telemetry_owned_complete, Some(covered));
            assert_eq!(item.telemetry_owned_complete, Some(covered));
            assert_eq!(item.snapshot_fingerprint, solo.snapshot_fingerprint);
            assert_eq!(item.request_count, solo.request_count);
            assert_eq!(item.input_tokens, solo.input_tokens);
            assert_eq!(item.output_tokens, solo.output_tokens);
            assert_eq!(item.cost, solo.cost);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
