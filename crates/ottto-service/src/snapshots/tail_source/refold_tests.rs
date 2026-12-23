//! A late-evidence re-fold from stored state is the body a
//! fresh native read sends now, byte for byte. It goes as an ordinary update,
//! with no rescan claim, counted by its reason (the row is
//! `oracle_tests::differing_stored_body_is_sent_as_the_cold_full_body`). A
//! body waiting on a server retry re-folds too. Stored state that is
//! incomplete for the file, or a session that owes a head-CAS answer, reads
//! natively instead. The scan-level sidecar rows
//! (`claude_tail_money_tests`: `quiet_sidecar_growth`, `side_owner`, ...)
//! compare the same re-fold's upload with a cold Full on real evidence.
use super::super::claude::tests::lines;
use super::super::seam::tests::{route, Route};
use super::settlement_tests::stored_finish;
use super::tests::{append, cold, cold_accumulator, committed, counted, loaded, read};
use super::*;
use crate::snapshots::sampled_jsonl::durable::test_finish_items;
use crate::transcript_acquisition::ReadMode;

/// The late-evidence selections: they re-fold an unchanged transcript.
const LATE: [CandidateParseReason; 5] = [
    CandidateParseReason::SourceChanged,
    CandidateParseReason::Rearmed,
    CandidateParseReason::ForcedFamily,
    CandidateParseReason::AuthorityQuarantine,
    CandidateParseReason::ActivityOrQuarantineRetry,
];

/// Each item's wire body and semantic envelope (component hashes, revision
/// v2, content hash), as serialized bytes.
fn wire(items: &[SnapshotItem]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|item| {
            let mut item = item.clone();
            item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
            let envelope = snapshot_semantic_envelope(
                SnapshotSource::ClaudeCode,
                &item,
                SnapshotUploadPolicy::default(),
            );
            (
                serde_json::to_string(&item).unwrap(),
                serde_json::to_string(&envelope).unwrap(),
            )
        })
        .collect()
}

/// A fresh native read of `path` now: no stored state, a Full from byte 0.
fn fresh(route: &Route, path: &Path) -> Vec<SnapshotItem> {
    let (parser, mode, start) = read(route, path, None);
    assert!(matches!(mode, ReadMode::Full(_)) && start == 0);
    let (_, native) = route.finish(path, parser, None, |_| {});
    native.unwrap().snapshots
}

/// [behaviour] A rewritten boundary keeps its old clock but lands after more
/// responses. Full and restored reads keep both positions and count it once.
#[test]
fn compaction_replays_across_tail_pages() {
    fn owned(item: &SnapshotItem) -> SnapshotItem {
        let mut result = item.clone();
        set_claude_compaction_scalars(
            &mut result,
            &item.claude_context_curve_boundaries,
            item.claude_usage_occurrences.values(),
            false,
            |_| true,
        );
        result
    }

    let totals = |row: &SnapshotItem| {
        [
            row.compaction_total_pre_tokens,
            row.compaction_total_post_tokens,
            row.compaction_total_cumulative_dropped_tokens,
            row.compaction_total_duration_ms,
        ]
    };
    let at = Some("2026-10-20T10:00:30Z");
    for (name, timestamp, paired, extra, second_pre, count) in [
        ("replay", at, false, 0, 900, 1),
        ("linked", at, true, 0, 900, 1),
        ("paged", at, false, 64, 900, 65),
        ("distinct", at, false, 0, 901, 2),
        ("untimed", None, false, 0, 900, 2),
    ] {
        let markers = |pre: u64| {
            let mut rows = vec![json!({
                "type":"system", "subtype":"compact_boundary", "uuid":format!("b-{pre}"),
                "timestamp":timestamp, "compactMetadata":{"preTokens":pre, "postTokens":80,
                    "cumulativeDroppedTokens":820, "durationMs":17}
            })
            .to_string()];
            if paired {
                rows.push(
                    json!({
                        "type":"user", "isCompactSummary":true, "parentUuid":"b-900",
                        "uuid":"summary", "timestamp":"2026-10-20T10:00:31Z"
                    })
                    .to_string(),
                );
            }
            rows
        };
        // lines adds one other boundary per four responses. The paged case
        // stores the original on page one and a replay on page two.
        let mut prefix = lines(2 + 4 * extra);
        prefix.splice(2..2, markers(900));
        let mut route = route();
        let (_, control) = route.complete("control.jsonl", &prefix, None, |_| {});
        let original = owned(&control.unwrap().snapshots[0]);
        let expected = if second_pre == 901 {
            [1801, 160, 1640, 34].map(Some)
        } else {
            totals(&original)
        };
        if extra > 0 {
            prefix.extend(markers(900));
        }
        let (path, key) = super::tests::committed_lines(&mut route, "a.jsonl", &prefix);
        let appended = markers(second_pre);
        let suffix = appended.join("\n") + "\n";
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(suffix.as_bytes())
            .unwrap();
        let (restored, bytes) = stored_finish(&route, &path, &key);
        assert_eq!(bytes, suffix.len() as u64, "{name}");
        let full = fresh(&route, &path);
        assert_eq!(wire(&restored), wire(&full), "{name}");
        for item in [&full[0], &restored[0]] {
            let folded = owned(item);
            assert_eq!(
                folded.compaction_events, original.compaction_events,
                "{name}"
            );
            assert_eq!(
                folded.claude_context_curve_boundaries.len(),
                original.claude_context_curve_boundaries.len()
                    + usize::from(extra > 0)
                    + appended.len(),
                "{name}"
            );
            for result in [item, &folded] {
                assert_eq!(
                    result.compaction_timestamps, original.compaction_timestamps,
                    "{name}"
                );
                assert_eq!(result.compaction_count, Some(count), "{name}");
                assert_eq!(totals(result), expected, "{name}");
            }
        }
    }
}

/// [money] Golden: every selection that continues an unchanged
/// file from stored state reads no transcript byte, and its wire bodies and
/// envelopes equal a fresh native read's, byte for byte. A grown file selected
/// by a quarantine retry reads only past the sealed offset, and its body and
/// money fold equal the cold Full's.
#[test]
fn a_refold_is_byte_equal_to_a_fresh_native_read() {
    let mut route = route();
    for (name, responses) in [("short.jsonl", 3), ("paged.jsonl", 300)] {
        let (path, key) = committed(&mut route, name, responses);
        let native = wire(&fresh(&route, &path));
        assert!(!native.is_empty());
        // The reason reaches only eligibility: one re-fold serves them all.
        let unchanged = LATE
            .into_iter()
            .chain([CandidateParseReason::UnknownOutcome]);
        for reason in unchanged {
            assert!(
                reuses_stored(&route.index, &key, Some(reason), false, false),
                "{reason:?}"
            );
        }
        let (refold, native_bytes) = stored_finish(&route, &path, &key);
        assert_eq!(native_bytes, 0, "{name}");
        assert_eq!(wire(&refold), native, "{name}");
    }

    let (path, key) = committed(&mut route, "grown.jsonl", 300);
    append(&path, 300);
    let retry = Some(CandidateParseReason::ActivityOrQuarantineRetry);
    assert!(reuses_stored(&route.index, &key, retry, true, false));
    let (Load::Reused(taken, Some(base)), _) = loaded(&route, &path, &key) else {
        panic!("the committed head is reused");
    };
    let (parser, mode, _) = read(&route, &path, Some(taken));
    assert!(matches!(mode, ReadMode::Tail));
    let (_, refold) = route.finish(&path, parser, Some(base), |_| {});
    assert_eq!(
        wire(&refold.unwrap().snapshots),
        wire(&fresh(&route, &path))
    );
    let (Load::Reused(taken, _), _) = loaded(&route, &path, &key) else {
        panic!("the committed head is reused");
    };
    let (parser, _, _) = read(&route, &path, Some(taken));
    let money = test_finish_items(parser, &path, SnapshotSource::ClaudeCode);
    assert_eq!(money, cold(&route, &path));
}

/// [money] A body that waits on a server retry with no head-CAS
/// answer owed re-folds from stored state for every late-evidence selection:
/// an identity deferral (503), a non-permanent rejection and a refusal
/// re-offer lease each resend the same body, so the re-fold reads no
/// transcript byte and is byte-equal to a fresh native read.
#[test]
fn a_retry_pending_body_refolds_from_tail() {
    let mut route = route();
    let (path, key) = committed(&mut route, "a.jsonl", 3);
    let native = wire(&fresh(&route, &path));
    let fingerprint = "c".repeat(64);
    let body = "d".repeat(64);
    route
        .index
        .file_snapshot_fingerprints
        .insert(key.clone(), [fingerprint.clone()].into());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // The index's view of each kind: the record carries no cause.
    let deferred = SnapshotQuarantineRecord {
        upload_body_witness: Some(body.clone()),
        retry_after_unix_seconds: now,
        ..snapshot_quarantine_record(SnapshotSource::ClaudeCode)
    };
    let rejected = SnapshotQuarantineRecord {
        upload_body_witness: Some(body.clone()),
        ..snapshot_quarantine_record(SnapshotSource::ClaudeCode)
    };
    type Kind = fn(&mut ScanIndex, &str, &SnapshotQuarantineRecord, &SnapshotQuarantineRecord);
    let kinds: [(&str, Kind); 3] = [
        ("identity_deferred", |index, fp, deferred, _| {
            index
                .quarantined_snapshot_fingerprints
                .insert(fp.to_owned(), deferred.clone());
        }),
        ("non_permanent_rejection", |index, fp, _, rejected| {
            index
                .quarantined_snapshot_fingerprints
                .insert(fp.to_owned(), rejected.clone());
        }),
        ("reoffer_lease", |index, fp, _, _| {
            index
                .reason_reoffer_retries
                .insert(fp.to_owned(), "d".repeat(64));
        }),
    ];
    for (kind, setup) in kinds {
        route.index.quarantined_snapshot_fingerprints.clear();
        route.index.reason_reoffer_retries.clear();
        setup(&mut route.index, &fingerprint, &deferred, &rejected);
        for reason in LATE {
            assert!(
                reuses_stored(&route.index, &key, Some(reason), false, false),
                "{kind}: {reason:?}"
            );
        }
        let (refold, native_bytes) = stored_finish(&route, &path, &key);
        assert_eq!(native_bytes, 0, "{kind}");
        assert_eq!(wire(&refold), native, "{kind}");
    }
}

/// [money] A file whose session owes a head-CAS answer never
/// continues from stored state, whatever its selection: late evidence, a
/// change and a grown file all read a native Full from byte 0, so the answer
/// rides only a real Full. The read counts under `head_conflict`.
#[test]
fn a_conflict_owed_session_reads_native_full() {
    use crate::local_resource_diagnostics::change_reason as counts;
    let mut route = route();
    let (path, key) = committed(&mut route, "a.jsonl", 3);
    let session = cold_accumulator(&route, &path)
        .wire_source_session_id(&path)
        .unwrap();
    let owed = crate::snapshot_sync::cache_session_key(&session);
    let twin =
        crate::snapshots::claude_request_census::ClaudeRequestCensusRecord::synthetic_for_test(
            &"a".repeat(64),
            7,
            crate::snapshots::claude_request_census::ClaudeRequestCensusShape::Exact,
            vec![1],
        )
        .with_twin_for_test(true);
    route
        .index
        .claude_request_census_mut_for_test()
        .insert_for_test(&key, twin);
    assert!(
        !crate::snapshots::claude_request_census::forced_member_needs_native(&route.index, &key)
    );
    // Another session's challenge is not this file's.
    route
        .index
        .activate_head_conflict_sessions(["e".repeat(64)].into());
    assert!(matches!(loaded(&route, &path, &key).0, Load::Reused(..)));
    route
        .index
        .activate_head_conflict_sessions([owed.clone()].into());
    let changed = Some(CandidateParseReason::TranscriptChanged);
    let retry = Some(CandidateParseReason::ActivityOrQuarantineRetry);
    for (grew, reasons) in [
        (false, LATE.map(Some).to_vec()),
        (false, vec![changed, None]),
        (true, vec![changed, retry]),
    ] {
        if grew {
            append(&path, 3);
        }
        for reason in reasons {
            // The selection may continue; the load refuses on the head.
            assert!(reuses_stored(&route.index, &key, reason, grew, false));
            let (load, counted_load) = loaded(&route, &path, &key);
            assert!(matches!(load, Load::Cold(None)), "{reason:?} grew={grew}");
            assert_eq!(counted(&counted_load), ("miss".into(), vec![]));
            let (_, mode, start) = read(&route, &path, None);
            assert!(matches!(mode, ReadMode::Full(_)) && start == 0);
        }
    }
    // The conflict-owed Full counts under the existing `head_conflict` row,
    // through the selection note the scan makes after the load.
    let _ = counts::drain("claude_code");
    let _ = loaded(&route, &path, &key);
    route.index.note_change_reason_selected(
        SnapshotSource::ClaudeCode,
        &super::settlement_tests::candidate(&path),
        Some(CandidateParseReason::ForcedFamily),
        None,
    );
    counts::read(
        "claude_code",
        &key,
        ReadMode::Full(crate::transcript_acquisition::FullReason::StateMissing),
        7,
        0,
    );
    let page = serde_json::to_value(counts::drain("claude_code").unwrap()).unwrap();
    assert_eq!(page["read"]["head_conflict"]["files"], 1);
    assert_eq!(page["read"]["head_conflict"]["native_bytes"], 7);
    assert!(page["read"].get("copy_ownership").is_none());
}

/// [money] Once the session's challenge clears (an ordinary accept or an
/// unchanged ACK removes it from the ledger, and the next prepare mirrors no
/// open challenge), its file continues from the Tail again: no
/// `ConflictOwed` miss and no Full. An unchanged file re-folds reading no
/// transcript byte for every late-evidence selection, including a member the
/// family pull brings in (`ForcedFamily`); a grown file reads only past the
/// sealed offset. Only the post-clear pass is asserted here.
#[test]
fn a_cleared_challenge_continues_from_the_tail() {
    let mut route = route();
    let (path, key) = committed(&mut route, "a.jsonl", 3);
    let session = cold_accumulator(&route, &path)
        .wire_source_session_id(&path)
        .unwrap();
    let owed = crate::snapshot_sync::cache_session_key(&session);
    route.index.activate_head_conflict_sessions([owed].into());
    assert!(
        matches!(loaded(&route, &path, &key).0, Load::Cold(None)),
        "positive control: an owed answer reads Full"
    );
    route
        .index
        .activate_head_conflict_sessions(Default::default());
    let native = wire(&fresh(&route, &path));
    assert!(LATE.contains(&CandidateParseReason::ForcedFamily));
    for reason in LATE {
        assert!(reuses_stored(
            &route.index,
            &key,
            Some(reason),
            false,
            false
        ));
        let (load, counted_load) = loaded(&route, &path, &key);
        assert!(matches!(load, Load::Reused(..)), "{reason:?}");
        assert_eq!(counted(&counted_load), ("hit".into(), vec![]));
    }
    let (refold, native_bytes) = stored_finish(&route, &path, &key);
    assert_eq!(native_bytes, 0, "no transcript byte is read");
    assert_eq!(wire(&refold), native);

    append(&path, 3);
    for reason in [
        CandidateParseReason::TranscriptChanged,
        CandidateParseReason::ActivityOrQuarantineRetry,
    ] {
        assert!(reuses_stored(&route.index, &key, Some(reason), true, false));
    }
    let (Load::Reused(taken, Some(base)), counted_load) = loaded(&route, &path, &key) else {
        panic!("the committed head is reused after the clear");
    };
    assert_eq!(counted(&counted_load), ("hit".into(), vec![]));
    let (parser, mode, start) = read(&route, &path, Some(taken));
    assert!(matches!(mode, ReadMode::Tail), "a grown file reads Tail");
    assert!(start > 0, "past the sealed offset");
    let (_, grown) = route.finish(&path, parser, Some(base), |_| {});
    assert_eq!(wire(&grown.unwrap().snapshots), wire(&fresh(&route, &path)));
}

/// [money] Stored state incomplete for the file never re-folds.
/// A set-aside file reads natively for late evidence (an append still resumes
/// from its head); a file with no head is a counted bootstrap Full.
#[test]
fn incomplete_stored_state_never_refolds() {
    let mut route = route();
    let (path, key) = committed(&mut route, "a.jsonl", 3);
    for reason in LATE {
        assert!(reuses_stored(
            &route.index,
            &key,
            Some(reason),
            false,
            false
        ));
    }
    append(&path, 3);
    let (Load::Reused(taken, Some(base)), _) = loaded(&route, &path, &key) else {
        panic!("the committed head is reused");
    };
    let (parser, _, _) = read(&route, &path, Some(taken));
    let (tail, native) = route.finish(&path, parser, Some(base), |acc| {
        acc.account_identifier_hash = Some("a".repeat(64));
    });
    assert!(!tail.publish(&native));
    route.save(false);
    assert!(set_aside(&route.index, &key));
    for reason in LATE {
        assert!(
            !reuses_stored(&route.index, &key, Some(reason), false, false),
            "{reason:?}"
        );
    }
    let changed = Some(CandidateParseReason::TranscriptChanged);
    assert!(reuses_stored(&route.index, &key, changed, true, false));

    let path = route.dir.join("new.jsonl");
    std::fs::write(&path, lines(3).join("\n") + "\n").unwrap();
    let (load, _) = loaded(&route, &path, &local_index_key(&path));
    assert!(matches!(load, Load::Cold(None)));
}

/// A same-size touch: the mtime moves, no byte is written.
fn touch_same_size(path: &Path) {
    let modified = std::fs::metadata(path).unwrap().modified().unwrap();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(modified + std::time::Duration::from_secs(2))
        .unwrap();
}

/// A committed file under `hold`, then touched at its size, read for
/// `reason` with and without write generation counts. Every read sends a
/// fresh native read's wire bodies byte for byte (what a build without counts
/// sends for the touch), and leaves the withheld-account holds and copy
/// removals as `hold` set them; returns whether each continued from stored
/// state, without counts first.
fn touched_under_hold(
    hold: impl Fn(&mut Route, &Path, &str),
    reason: Option<CandidateParseReason>,
) -> [bool; 2] {
    use crate::transcript_acquisition::{Generations, UseGenerations};
    [Generations::Off, Generations::Simulated].map(|generations| {
        let _counts = UseGenerations::new(generations);
        let mut route = route();
        let (path, key) = committed(&mut route, "a.jsonl", 3);
        hold(&mut route, &path, &key);
        let holds = |index: &ScanIndex| {
            format!(
                "{:?} {:?}",
                index.claude_account_deferred_holds, index.claude_copy_removals
            )
        };
        let held = holds(&route.index);
        touch_same_size(&path);
        let native = wire(&fresh(&route, &path));
        if !reuses_stored(&route.index, &key, reason, false, false) {
            return false;
        }
        let continued = match loaded(&route, &path, &key).0 {
            Load::Reused(..) => {
                let (items, native_bytes) = stored_finish(&route, &path, &key);
                assert_eq!(native_bytes, 0, "{generations:?}");
                assert_eq!(wire(&items), native, "{generations:?}");
                true
            }
            Load::Cold(_) => false,
            Load::Held(_) => panic!("{generations:?}: a touch never holds"),
        };
        assert_eq!(holds(&route.index), held, "{generations:?}: the hold stays");
        continued
    })
}

/// [money] A session that owes a head-CAS answer, touched: the load refuses
/// before any count is compared, so the file reads a native Full (counted
/// under `head_conflict`) with counts as without.
#[test]
fn a_touched_conflict_owed_session_reads_native_full_with_counts() {
    let continued = touched_under_hold(
        |route, path, _| {
            let session = cold_accumulator(route, path)
                .wire_source_session_id(path)
                .unwrap();
            route.index.activate_head_conflict_sessions(
                [crate::snapshot_sync::cache_session_key(&session)].into(),
            );
        },
        Some(CandidateParseReason::TranscriptChanged),
    );
    assert_eq!(continued, [false, false]);
}

/// [money] A withheld account key, touched: the hold stays, and the read
/// sends the native body byte for byte; the count only lets it continue from
/// stored state instead of a Full.
#[test]
fn a_touched_withheld_account_key_sends_the_native_body() {
    let continued = touched_under_hold(
        |route, _, key| {
            route
                .index
                .claude_account_deferred_holds
                .insert(key.to_owned(), "synthetic-account".to_owned());
        },
        Some(CandidateParseReason::TranscriptChanged),
    );
    assert_eq!(continued, [false, true]);
}

/// [money] A terminal disposition selection of a touched file at its size
/// never loads stored state: a native Full with counts as without.
#[test]
fn a_touched_terminal_disposition_reads_native_full_with_counts() {
    let continued = touched_under_hold(
        |_, _, _| {},
        Some(CandidateParseReason::TerminalDisposition),
    );
    assert_eq!(continued, [false, false]);
}

/// [money] A copy whose removal is pending, touched: it stays pending and its
/// selection (`SourceChanged`, as the scan selects a pending copy) sends the
/// native body byte for byte; the count only lets it continue from stored
/// state instead of a Full.
#[test]
fn a_touched_copy_with_a_pending_removal_sends_the_native_body() {
    use crate::snapshots::claude_money_birth_store::location_key;
    let continued = touched_under_hold(
        |route, _, key| {
            let removals = &mut route.index.claude_copy_removals;
            removals.store(
                location_key(key),
                std::collections::BTreeMap::from([(
                    location_key("synthetic-holder"),
                    std::collections::BTreeSet::from([7]),
                )]),
            );
            removals.mark(location_key(key));
            assert!(removals.pending(location_key(key)));
        },
        Some(CandidateParseReason::SourceChanged),
    );
    assert_eq!(continued, [false, true]);
}

/// [regress] Only the owned row that supplies the first entrypoint can
/// qualify it. Neither a copied prefix nor later growth can change the latch.
#[test]
fn inherited_entrypoint_survives_tail_and_refold() {
    use crate::session_attribution::{execution_mode, provider_surface};
    use serde_json::json;
    let source = SnapshotSource::ClaudeCode;
    let mut route = route();
    for (name, entrypoint, flag, inherited, surface, mode) in [
        (
            "desktop",
            "claude-desktop",
            None,
            None,
            Some("claude_desktop"),
            None,
        ),
        (
            "nested",
            "claude-desktop",
            Some(json!(true)),
            Some(true),
            None,
            None,
        ),
        ("sdk", "sdk-cli", Some(json!(true)), Some(true), None, None),
        (
            "sdk-direct",
            "sdk-cli",
            Some(json!(false)),
            None,
            Some("claude_sdk"),
            Some("headless"),
        ),
        ("t3", "t3-code", None, None, None, None),
        ("fork", "cli", None, None, Some("claude_cli"), None),
        (
            "late",
            "claude-desktop",
            None,
            None,
            Some("claude_desktop"),
            None,
        ),
        (
            "invalid",
            "cli",
            Some(json!("true")),
            None,
            Some("claude_cli"),
            None,
        ),
    ] {
        let mut rows = lines(2);
        let mut first: serde_json::Value = serde_json::from_str(&rows[0]).unwrap();
        first["entrypoint"] = json!(entrypoint);
        if let Some(flag) = flag {
            first["entrypointInherited"] = flag;
        }
        rows[0] = first.to_string();
        if name == "fork" {
            rows.insert(0, json!({"type":"user","entrypoint":"claude-desktop",
                "entrypointInherited":true,"forkedFrom":{"sessionId":"parent","messageUuid":"copy"}}).to_string());
        }
        let (path, key) =
            super::tests::committed_lines(&mut route, &format!("{name}.jsonl"), &rows);
        let full = fresh(&route, &path);
        let origin = full[0].origin.as_ref().unwrap();
        assert_eq!(origin.entrypoint.as_deref(), Some(entrypoint), "{name}");
        assert_eq!(origin.entrypoint_inherited, inherited, "{name}");
        assert_eq!(provider_surface(source, Some(origin)), surface, "{name}");
        assert_eq!(execution_mode(source, origin), mode, "{name}");
        let (refold, bytes) = stored_finish(&route, &path, &key);
        assert_eq!(bytes, 0);
        assert_eq!(wire(&refold), wire(&full), "{name}");
        if inherited.is_none() {
            let expected =
                format!(r#"{{"entrypoint":"{entrypoint}","used_workflow_orchestration":false}}"#);
            assert_eq!(serde_json::to_string(origin).unwrap(), expected);
            let mut supported = full.clone();
            crate::upload_policy::apply_upload_policy_with_capabilities(
                source,
                &mut supported,
                SnapshotUploadPolicy::default(),
                false,
                false,
                true,
            );
            let mut legacy = full.clone();
            crate::upload_policy::apply_upload_policy(
                source,
                &mut legacy,
                SnapshotUploadPolicy::default(),
            );
            assert_eq!(wire(&supported), wire(&legacy));
            assert_eq!(
                supported[0].snapshot_fingerprint,
                legacy[0].snapshot_fingerprint
            );
        }
        // A pre-upgrade head with an entrypoint has the same bytes as an
        // unflagged head. A flagged continuation must leave it unobserved.
        if name == "late" {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            writeln!(
                file,
                "{}",
                json!({"type":"user","entrypoint":"sdk-cli","entrypointInherited":true})
            )
            .unwrap();
        }
        append(&path, 2);
        let (Load::Reused(taken, Some(base)), _) = loaded(&route, &path, &key) else {
            panic!("expected a reusable {name} head");
        };
        let (parser, mode, _) = read(&route, &path, Some(taken));
        assert!(matches!(mode, ReadMode::Tail));
        let (_, result) = route.finish(&path, parser, Some(base), |_| {});
        let tail = result.unwrap().snapshots;
        assert_eq!(tail[0].origin.as_ref(), Some(origin), "{name}");
        assert_eq!(wire(&tail), wire(&fresh(&route, &path)), "{name}");
    }
}
