use super::*;

/// Absent job state leaves old prompt facts readable and does not use their
/// display material to make a new decision.
#[test]
fn legacy_first_prompt_fact_does_not_supply_job_state() {
    for source in [
        SnapshotSource::ClaudeCode,
        SnapshotSource::Codex,
        SnapshotSource::Pi,
    ] {
        let mut acc = SnapshotAccumulator::new(source);
        acc.first_prompt_material = Some("old truncated prompt".into());
        let old = Enc::count_write(usize::MAX, |e| Fact::FirstPrompt.put(&acc, e)).unwrap();
        let mut restored = SnapshotAccumulator::new(source);
        restored.job_template = None;
        Fact::take(1, &old, &mut restored).unwrap();
        assert_eq!(restored.first_prompt_material, acc.first_prompt_material);
        restored.observe_job("inspect the service and explain every failure with clear evidence");
        assert!(restored.job_template.is_none());
        assert!(restored.job_material.is_none());
    }
}

use crate::snapshots::sampled_scan::transition_fixture::line_restart;

// The Responses page carries each request's rule epoch (3 since the advisor
// split); the page layout is unchanged.
const PRE_DIGEST_CLAUDE_SHA256: &str =
    "f3bdc92f9eb1269e3c007a9eedfb79d38ab3c85e8228bdedc10b5434e236f37e";
const PRE_DIGEST_CODEX_SHA256: &str =
    "b87cc0d5c69f93adf3600e651dc9ca90dddfb4127c4a660cc527e3ade7acdd2a";
const PRE_DIGEST_PI_SHA256: &str =
    "3b0ffb67fa93c0a076f5166ad3083017a161987e5601d0219ed43c01adbc5009";

fn finish_rows(
    source: SnapshotSource,
    path: &Path,
    bytes: &[u8],
    pre: &mut dyn FnMut(PreFinalization<'_>),
) -> ParsedJsonlFile {
    let physical = crate::test_scratch::unique_path("native-lines");
    fs::write(&physical, bytes).unwrap();
    let mut file = File::open(&physical).unwrap();
    fs::remove_file(physical).unwrap();
    let identity = opened_object_identity(source, &mut file).unwrap();
    let mut parser = OwnedJsonlParser::open_plain(file, path, source, None).unwrap();
    while !parser.step().unwrap() {}
    parser
        .finish_native(
            FinishRequest {
                expected_opened_object_identity: &identity,
                path,
                collected_at: "2026-11-01T10:00:00Z",
                source_file_fingerprint: "synthetic-file".into(),
                codex_title_metadata: None,
                claude_title_metadata: None,
                attribution_context: None,
                repository_identity: Some(RepositoryIdentity {
                    workspace_kind: Some("non_git".into()),
                    repository_hash: None,
                    repository_identity_source: None,
                    repository_label: None,
                    repository_label_source: None,
                }),
                money_context: None,
            },
            Some(pre),
        )
        .unwrap()
}

fn pre_digest<S: TailSource>(family: Collection, positive: usize, expected: &str) {
    use crate::transcript_acquisition::{durable_sample_digest, SAMPLE_BYTES};
    use std::fmt::Write as _;
    claude_request_identity::bind_test_session_context_key(Some([0x35; 32]));
    // Without a .jsonl suffix the logical path cannot bind a Claude file birth.
    let path = Path::new("/synthetic/transcripts/session");
    let id = HeadIdentity::new(
        Path::new("/synthetic/state"),
        S::SOURCE,
        Path::new("/synthetic/transcripts"),
        path,
        false,
    );
    let prefix = line_restart::Transcript::new(S::SOURCE).prefix;
    let bytes = line_restart::jsonl(&prefix).into_bytes();
    let length = bytes.len();
    let sample = length.min(SAMPLE_BYTES);
    let certificate = DurableCertificate {
        device: 1,
        inode: 2,
        length: length as u64,
        modified: (1_793_520_000, 0),
        birth_nanos: 0,
        sealed_offset: length as u64,
        sample_len: sample as u32,
        head_sha256: durable_sample_digest(&bytes[..sample]),
        boundary_sha256: durable_sample_digest(&bytes[length - sample..]),
        verified_unix_seconds: 1_793_527_200,
        audit_debt_unix_seconds: None,
    };
    let mut calls = 0;
    let mut listing = String::new();
    finish_rows(S::SOURCE, path, &bytes, &mut |view| {
        calls += 1;
        let scalars = (
            view.recognized_usage_drop_count,
            view.positive_recognized_usage_count,
            view.positive_usage_evidence,
        );
        assert_eq!(scalars, (0, positive, true));
        let mut staged = seam::tests::stage_full::<S>(&view, &certificate, &id);
        if S::SOURCE == SnapshotSource::Codex {
            let (events, pending) = view
                .accumulator
                .codex_counting
                .as_ref()
                .unwrap()
                .open_turn_ui_pending()
                .unwrap();
            assert_eq!((events, pending.input_tokens), (1, 20));
            // Pin the unstarted clock separately from the revision 2 fixture.
            assert_eq!(
                staged.pages.remove(&(Collection::SessionFacts, 9)).unwrap(),
                [9, 1, 0, 0, 0]
            );
            staged
                .collections
                .get_mut(&Collection::SessionFacts)
                .unwrap()
                .elements -= 1;
        }
        assert!(staged
            .pages
            .iter()
            .any(|((kind, _), page)| *kind == family && !page.is_empty()));
        writeln!(listing, "revision {}", staged.revision).unwrap();
        for (kind, meta) in staged.collections {
            writeln!(
                listing,
                "collection {kind:?} {:?} {} {}",
                meta.shape, meta.elements_per_page, meta.elements
            )
            .unwrap();
        }
        writeln!(listing, "head {:x}", Sha256::digest(staged.head)).unwrap();
        for ((kind, number), payload) in staged.pages {
            writeln!(
                listing,
                "page {kind:?} {number} {:x}",
                Sha256::digest(payload)
            )
            .unwrap();
        }
        writeln!(listing, "pre {} {} {}", scalars.0, scalars.1, scalars.2).unwrap();
    });
    assert_eq!(calls, 1);
    assert_eq!(
        format!("{:x}", Sha256::digest(listing.as_bytes())),
        expected,
        "{listing}"
    );
}

#[test]
fn pre_digest_claude() {
    pre_digest::<claude::Claude>(Collection::Responses, 1, PRE_DIGEST_CLAUDE_SHA256);
}

#[test]
fn pre_digest_codex() {
    pre_digest::<codex::Codex>(Collection::UsageHours, 2, PRE_DIGEST_CODEX_SHA256);
}

#[test]
fn pre_digest_pi() {
    pre_digest::<pi::Pi>(Collection::PiUsageKeys, 1, PRE_DIGEST_PI_SHA256);
}

fn finish_pi(path: &Path, rows: &[Value], scalars: (usize, usize, bool)) -> ParsedJsonlFile {
    let mut calls = 0;
    let parsed = finish_rows(
        SnapshotSource::Pi,
        path,
        line_restart::jsonl(rows).as_bytes(),
        &mut |view| {
            calls += 1;
            assert_eq!(
                (
                    view.recognized_usage_drop_count,
                    view.positive_recognized_usage_count,
                    view.positive_usage_evidence
                ),
                scalars
            );
        },
    );
    assert_eq!(calls, 1);
    parsed
}

#[test]
fn pi_finish_counts_conflicting_keys_once_each() {
    let mut rows = line_restart::Transcript::new(SnapshotSource::Pi).prefix;
    let mut divergent = rows[2].clone();
    divergent["type"] = json!("message_end");
    divergent["message"]["usage"]["input"] = json!(9);
    rows.push(divergent.clone());
    rows.push(divergent.clone());
    let mut second = rows[2].clone();
    second["message"]["responseId"] = json!("another");
    divergent["message"]["responseId"] = json!("another");
    rows.extend([second, divergent]);
    let parsed = finish_pi(Path::new("/synthetic/session"), &rows, (0, 5, true));
    assert_eq!(
        (
            parsed.recognized_usage_drop_count,
            parsed.dropped_usage_record_count,
            parsed.ownership_incomplete_file_count
        ),
        (2, 2, 1)
    );
    assert!(!parsed.progress_complete());
}

#[test]
fn pi_copied_only_fork_and_first_prompt_at_finish() {
    let mut rows = line_restart::Transcript::new(SnapshotSource::Pi).prefix;
    rows.truncate(2);
    rows.push(json!({"type":"message","message":{"role":"user","content":"Review the parser"}}));
    let (parsed, copies) = crate::local_resource_diagnostics::cache_lifecycle::observe(|| {
        finish_pi(Path::new("/synthetic/session"), &rows, (0, 0, false))
    });
    assert_eq!(
        (
            copies.pi_fork_copies_skipped_entries,
            copies.pi_fork_copies_skipped_tokens
        ),
        (1, 100)
    );
    assert_eq!(
        (
            parsed.recognized_usage_drop_count,
            parsed.dropped_usage_record_count,
            parsed.ownership_incomplete_file_count
        ),
        (0, 0, 0)
    );
    let [item] = parsed.snapshots.as_slice() else {
        panic!("one copied-only fork replacement")
    };
    assert_eq!(
        (item.input_tokens, item.output_tokens, item.request_count),
        (0, 0, 0)
    );
    assert_eq!(
        item.session_display_name.as_deref(),
        Some("Review the parser")
    );
    assert_eq!(
        item.session_display_name_source.as_deref(),
        Some("first_prompt")
    );
}

#[test]
fn pi_itemless_usage_at_finish() {
    // No header and no path stem can supply the entity for the last (billable) row.
    for (row, scalars, evidence) in [
        (
            json!({"type":"usage","usage":{"input":"invalid"}}),
            (1, 0, false),
            false,
        ),
        (
            json!({"type":"unknown","usage":{"input_tokens":4}}),
            (0, 0, true),
            true,
        ),
        (
            json!({"type":"usage","timestamp":"2026-11-01T07:00:00Z","model":"gpt-5","usage":{"input":4}}),
            (0, 1, true),
            true,
        ),
    ] {
        let parsed = finish_pi(Path::new("/"), &[row], scalars);
        assert!(parsed.snapshots.is_empty());
        assert_eq!(parsed.zero_snapshot_usage_evidence, evidence);
        assert_eq!(
            (
                parsed.recognized_usage_drop_count,
                parsed.dropped_usage_record_count,
                parsed.ownership_incomplete_file_count
            ),
            (1, 1, 0)
        );
        assert!(!parsed.progress_complete());
    }
}
