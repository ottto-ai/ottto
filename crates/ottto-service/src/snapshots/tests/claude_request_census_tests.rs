// Durable Claude request-census records and their test-only coverage verdicts.
// All fixtures are synthetic and content-free.
use super::*;
use crate::snapshots::claude_request_census::{
    claude_census_member_status, claude_request_hash, ClaudeCensusMemberStatus,
    ClaudeRequestCensusRecord, ClaudeRequestCensusShape, CLAUDE_REQUEST_CENSUS_CANARY,
    CLAUDE_REQUEST_CENSUS_DERIVATION,
};
use sha2::Sha256 as CanarySha256;

/// One canary fixture: (shape, sorted request hashes).
type CanaryRow = (String, Vec<u64>);

const FIRST_WINDOW: &str = "2026-08-02T09:00:00Z";
const SECOND_WINDOW: &str = "2026-08-03T09:00:00Z";

fn census_response(
    session: &str,
    request: Option<&str>,
    message: &str,
    second: u32,
    output_tokens: u64,
) -> String {
    let input_tokens = if output_tokens == 0 { 0 } else { 10 };
    let mut value = serde_json::json!({
        "timestamp": format!("2026-08-02T07:00:{second:02}Z"),
        "type": "assistant",
        "sessionId": session,
        "message": {
            "id": message,
            "model": "claude-haiku-4-5",
            "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
        },
    });
    if let Some(request) = request {
        value["requestId"] = serde_json::json!(request);
    }
    format!("{value}\n")
}

fn census_forked_response(session: &str, request: &str, message: &str, valid: bool) -> String {
    let forked_from = if valid {
        serde_json::json!({"sessionId": "census-parent", "messageUuid": "parent-message"})
    } else {
        serde_json::json!({"sessionId": "census-parent"})
    };
    let value = serde_json::json!({
        "timestamp": "2026-08-02T07:00:30Z",
        "type": "assistant",
        "sessionId": session,
        "forkedFrom": forked_from,
        "requestId": request,
        "message": {
            "id": message,
            "model": "claude-haiku-4-5",
            "usage": {"input_tokens": 10, "output_tokens": 10},
        },
    });
    format!("{value}\n")
}

fn census_user_line(session: &str, content: &str) -> String {
    let value = serde_json::json!({
        "timestamp": "2026-08-02T07:00:00Z",
        "type": "user",
        "sessionId": session,
        "message": {"role": "user", "content": content},
    });
    format!("{value}\n")
}

fn census_write(root: &Path, name: &str, lines: &[String]) {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dir");
    std::fs::write(path, lines.concat()).expect("write census fixture");
}

/// The canary corpus: every shape class the parser can give a
/// Claude record, under a fixed name each. Not covered (see the PR):
/// multi-item files (a Claude file yields at most one item).
fn write_census_corpus(root: &Path) {
    census_write(
        root,
        "canary-exact.jsonl",
        &[
            census_response("canary-exact", Some("req_exact_1"), "msg_exact_1", 1, 10),
            census_response("canary-exact", Some("req_exact_2"), "msg_exact_2", 2, 10),
        ],
    );
    // Context row G: an API-error (zero-usage) response still counts its id.
    census_write(
        root,
        "canary-zero-usage.jsonl",
        &[
            census_response("canary-zero-usage", Some("req_zero_1"), "msg_zero_1", 1, 10),
            census_response(
                "canary-zero-usage",
                Some("req_zero_err"),
                "msg_zero_err",
                2,
                0,
            ),
        ],
    );
    // Row H: no responses at all.
    census_write(
        root,
        "canary-empty.jsonl",
        &[census_user_line("canary-empty", "census fixture")],
    );
    // Row I: an id-less usage response; the visible id is kept.
    census_write(
        root,
        "canary-id-less.jsonl",
        &[
            census_response(
                "canary-id-less",
                Some("req_idless_1"),
                "msg_idless_1",
                1,
                10,
            ),
            census_response("canary-id-less", None, "msg_idless_2", 2, 10),
        ],
    );
    // Row J: one request id on two responses.
    census_write(
        root,
        "canary-repeated.jsonl",
        &[
            census_response("canary-repeated", Some("req_rep"), "msg_rep_1", 1, 10),
            census_response("canary-repeated", Some("req_rep"), "msg_rep_2", 2, 10),
        ],
    );
    // A dropped response (malformed `forkedFrom`): non-progressing residue.
    census_write(
        root,
        "canary-invalid-fork.jsonl",
        &[
            census_response(
                "canary-invalid-fork",
                Some("req_badfork_1"),
                "msg_badfork_1",
                1,
                10,
            ),
            census_forked_response(
                "canary-invalid-fork",
                "req_badfork_2",
                "msg_badfork_2",
                false,
            ),
        ],
    );
    // A large valid line must preserve census completeness.
    census_write(
        root,
        "canary-over-line-cap.jsonl",
        &[
            census_response(
                "canary-over-line-cap",
                Some("req_cap_1"),
                "msg_cap_1",
                1,
                10,
            ),
            census_user_line("canary-over-line-cap", &"x".repeat(16_777_216 + 1024)),
        ],
    );
    // A provider-marked fork prefix is excluded from the child's ids.
    census_write(
        root,
        "canary-forked.jsonl",
        &[
            census_forked_response("canary-forked", "req_fork_parent", "msg_fork_parent", true),
            census_response(
                "canary-forked",
                Some("req_fork_own"),
                "msg_fork_own",
                40,
                10,
            ),
        ],
    );
    // Progressive records of one response merge into one id.
    census_write(
        root,
        "canary-progressive.jsonl",
        &[
            census_response("canary-progressive", Some("req_prog"), "msg_prog", 1, 5),
            census_response("canary-progressive", Some("req_prog"), "msg_prog", 2, 10),
        ],
    );
    // Provider time out of file order.
    census_write(
        root,
        "canary-provider-time.jsonl",
        &[
            census_response(
                "canary-provider-time",
                Some("req_time_late"),
                "msg_time_late",
                50,
                10,
            ),
            census_response(
                "canary-provider-time",
                Some("req_time_early"),
                "msg_time_early",
                10,
                10,
            ),
        ],
    );
    // A root and its subagent path.
    census_write(
        root,
        "canary-root.jsonl",
        &[census_response(
            "canary-root",
            Some("req_root_1"),
            "msg_root_1",
            1,
            10,
        )],
    );
    census_write(
        root,
        "canary-root/subagents/agent-canary.jsonl",
        &[census_response(
            "canary-root",
            Some("req_sub_1"),
            "msg_sub_1",
            3,
            10,
        )],
    );
    // Content session id differs from the path stem.
    census_write(
        root,
        "canary-path.jsonl",
        &[census_response(
            "canary-content",
            Some("req_alias_1"),
            "msg_alias_1",
            1,
            10,
        )],
    );
}

/// What the parser must yield for the canary corpus at the current
/// derivation: (shape, request ids) per fixture name.
fn expected_census_table() -> BTreeMap<String, CanaryRow> {
    [
        ("canary-empty.jsonl", "empty", vec![]),
        (
            "canary-exact.jsonl",
            "exact",
            vec!["req_exact_1", "req_exact_2"],
        ),
        ("canary-forked.jsonl", "exact", vec!["req_fork_own"]),
        (
            "canary-id-less.jsonl",
            "identity_incomplete",
            vec!["req_idless_1"],
        ),
        ("canary-invalid-fork.jsonl", "lossy", vec!["req_badfork_1"]),
        ("canary-over-line-cap.jsonl", "exact", vec!["req_cap_1"]),
        ("canary-path.jsonl", "exact", vec!["req_alias_1"]),
        ("canary-progressive.jsonl", "exact", vec!["req_prog"]),
        (
            "canary-provider-time.jsonl",
            "exact",
            vec!["req_time_early", "req_time_late"],
        ),
        (
            "canary-repeated.jsonl",
            "identity_incomplete",
            vec!["req_rep"],
        ),
        ("canary-root.jsonl", "exact", vec!["req_root_1"]),
        (
            "canary-root/subagents/agent-canary.jsonl",
            "exact",
            vec!["req_sub_1"],
        ),
        (
            "canary-zero-usage.jsonl",
            "exact",
            vec!["req_zero_1", "req_zero_err"],
        ),
    ]
    .into_iter()
    .map(|(name, shape, ids)| {
        let mut hashes = ids.into_iter().map(claude_request_hash).collect::<Vec<_>>();
        hashes.sort_unstable();
        (name.to_string(), (shape.to_string(), hashes))
    })
    .collect()
}

fn census_relative(root: &Path, key: &str) -> String {
    let canonical = std::fs::canonicalize(root).unwrap_or_default();
    Path::new(key)
        .strip_prefix(root)
        .or_else(|_| Path::new(key).strip_prefix(&canonical))
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| key.to_string())
}

fn census_key(index: &ScanIndex, root: &Path, name: &str) -> String {
    index
        .claude_request_census_for_test()
        .keys_for_test()
        .into_iter()
        .chain(index.files.keys().cloned())
        .find(|key| census_relative(root, key) == name)
        .unwrap_or_else(|| panic!("{name} has neither a record nor an entry"))
}

fn observed_census_table(index: &ScanIndex, root: &Path) -> BTreeMap<String, CanaryRow> {
    let census = index.claude_request_census_for_test();
    census
        .keys_for_test()
        .into_iter()
        .map(|key| {
            let record = census.get(&key).expect("listed record");
            (
                census_relative(root, &key),
                (
                    record.shape_for_test().wire().to_string(),
                    record.request_hashes_for_test().to_vec(),
                ),
            )
        })
        .collect()
}

fn canary_digest(table: &BTreeMap<String, CanaryRow>) -> String {
    let mut text = String::new();
    for (name, (shape, hashes)) in table {
        let hashes = hashes
            .iter()
            .map(|hash| format!("{hash:016x}"))
            .collect::<Vec<_>>()
            .join(",");
        text.push_str(&format!("{name}|{shape}|{hashes}\n"));
    }
    format!("{:x}", CanarySha256::digest(text.as_bytes()))
}

/// The canary's verdict for a table produced under `derivation`.
fn canary_verdict(derivation: u16, table: &BTreeMap<String, CanaryRow>) -> Result<(), String> {
    let (pinned_derivation, pinned_digest) = CLAUDE_REQUEST_CENSUS_CANARY;
    let digest = canary_digest(table);
    if derivation != pinned_derivation {
        return Err(format!(
            "derivation {derivation} has no pinned canary (pinned {pinned_derivation}); \
             pin {digest} with the bump"
        ));
    }
    if digest != pinned_digest {
        return Err(format!(
            "request-census extraction changed under derivation {derivation}: canary \
             {digest} != pinned {pinned_digest}; bump CLAUDE_REQUEST_CENSUS_DERIVATION"
        ));
    }
    Ok(())
}

fn census_scan(root: &Path, index: &mut ScanIndex, collected_at: &str) -> SourceScanResult {
    scan_source_roots_with_test_limit(
        SnapshotSource::ClaudeCode,
        &[root.to_path_buf()],
        index,
        collected_at,
        365,
        1_000,
    )
    .expect("scan synthetic Claude corpus")
}

fn census_window(scan: &SourceScanResult) -> u64 {
    rfc3339_unix_seconds(&scan.census_window_end).expect("census window")
}

fn hex_fingerprint(seed: char) -> String {
    seed.to_string().repeat(64)
}

/// Unchanged may carry authority, but it cannot create it or conceal a
/// different census. The reader separately fences identity/scope and debt.
#[test]
fn census_unchanged_preserves_only_matching_verified_records() {
    use crate::snapshots::claude_request_census::{
        record_claude_request_census, ClaudeRequestCensusParse,
    };
    let path = Path::new("/census/projects/quiet.jsonl");
    let key = local_index_key(path);
    let fingerprint = hex_fingerprint('a');
    let mut item = valid_v6_batch_request().snapshots.remove(0);
    item.source_session_id = "quiet".to_string();
    item.attribution_facts.clear();
    item.claude_context_curve_identity_complete = true;
    item.claude_usage_request_ids = BTreeSet::from(["req_quiet".to_string()]);
    for exact in [false, true] {
        for case in [
            "same",
            "full",
            "fingerprint",
            "derivation",
            "contents",
            "shape",
            "unverified",
            "retired",
            "tail",
            "debt",
            "lossy",
            "incomplete",
        ] {
            let mut index = ScanIndex::default();
            let mut old = ClaudeRequestCensusRecord::synthetic_for_test(
                &if case == "fingerprint" {
                    hex_fingerprint('b')
                } else {
                    fingerprint.clone()
                },
                1,
                if exact != (case == "shape") {
                    ClaudeRequestCensusShape::Exact
                } else {
                    ClaudeRequestCensusShape::Empty
                },
                if case == "contents" {
                    vec![1]
                } else if exact {
                    vec![claude_request_hash("req_quiet")]
                } else {
                    vec![]
                },
            )
            .with_derivation_for_test(if case == "derivation" {
                0
            } else {
                CLAUDE_REQUEST_CENSUS_DERIVATION
            })
            .with_unverified_for_test(matches!(case, "unverified" | "retired" | "full"));
            if case == "retired" {
                old.retire();
            }
            index
                .claude_request_census_mut_for_test()
                .insert_for_test(&key, old);
            record_claude_request_census(
                &mut index,
                ClaudeRequestCensusParse {
                    path,
                    index_key: &key,
                    source_file_fingerprint: &fingerprint,
                    census_window_end: SECOND_WINDOW,
                    complete: case != "incomplete",
                    lossy: case == "lossy",
                    source_verified: case == "full",
                    continued_source: !matches!(case, "tail" | "debt" | "full"),
                    itemless_request_hashes: vec![],
                    opened_birth: None,
                    modified_unix_seconds: 0,
                },
                if exact {
                    std::slice::from_ref(&item)
                } else {
                    &[]
                },
            );
            assert_eq!(
                index
                    .claude_request_census
                    .get(&key)
                    .unwrap()
                    .unverified_for_test(),
                !matches!(case, "same" | "full"),
                "{case}"
            );
        }
    }
}

/// [regress] Native continuation needs the exact saved predecessor and a
/// sealed loss-free source; reconstruction may establish fresh proof instead.
#[test]
fn census_continuation_rejects_unproven_native_bases() {
    use crate::snapshots::e2_pipeline_scan_fixture::{continuation_for_test, E2ScanFixture};
    use crate::snapshots::scan_index_persistence::Source;
    for case in [
        "missing",
        "unverified",
        "lossy-prefix",
        "fingerprint",
        "entry-head",
        "claim-only",
        "quiet",
        "unsealed",
        "eof-applied",
        "shrink",
        "edit",
        "replace",
        "sample",
    ] {
        let scratch = crate::test_scratch::ScratchDir::canonical(&format!("census-proof-{case}"));
        let root = scratch.join("projects");
        let support = scratch.join("support");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&support).unwrap();
        let path = root.join("quiet.jsonl");
        let key = local_index_key(&path);
        let prefix = census_response("quiet", None, "gap", 1, 10)
            + "\n"
            + &census_user_line("quiet", &"x".repeat(12000))
            + "\n";
        fs::write(
            &path,
            if case == "lossy-prefix" {
                "invalid\n".to_owned() + &prefix
            } else {
                prefix.clone()
            },
        )
        .unwrap();
        let scanner = E2ScanFixture::capturing_identity();
        let (session, index) = StateV2ColdSession::publish(
            Source::Claude,
            &ScanIndex::default(),
            &scratch.join("state"),
        );
        let scan = |index| {
            let (mut index, mut result, modes) = scanner.scan(
                std::slice::from_ref(&root),
                &support,
                index,
                100,
                true,
                &BTreeMap::new(),
                std::slice::from_ref(&path),
            );
            finalize_scan_after_policy_with_body_witness(
                SnapshotSource::ClaudeCode,
                &mut result,
                &mut index,
                snapshot_upload_body_witness,
            );
            (index, result, modes)
        };
        let (mut first, first_result, _) = scan(index);
        assert!(
            !first_result.snapshots.is_empty(),
            "{case}: positive native control"
        );
        let mut prior = session.save_reload(&mut first);
        let before =
            continuation_for_test(SnapshotSource::ClaudeCode, &scanner.cache, &prior, &key);
        if case != "lossy-prefix" {
            assert!(
                !prior
                    .claude_request_census
                    .get(&key)
                    .unwrap()
                    .unverified_for_test(),
                "{case}"
            );
        }
        match case {
            "missing" => {
                prior
                    .claude_request_census
                    .invalidate_keeping_birth_for_test(&key);
                assert!(claude_request_census::forced_member_needs_native(
                    &prior, &key
                ));
                // A second home forces the growing original through the
                // family scheduler even though its saved Tail is intact.
                let second = root.join("second");
                fs::create_dir_all(&second).unwrap();
                let twin = second.join("quiet.jsonl");
                fs::write(&twin, &prefix).unwrap();
                prior
                    .files
                    .insert(local_index_key(&twin), manifest_index_entry(None));
            }
            "unverified" | "lossy-prefix" => {
                let old = prior
                    .claude_request_census
                    .get(&key)
                    .unwrap()
                    .clone()
                    .with_unverified_for_test(true);
                prior.claude_request_census.insert_for_test(&key, old);
            }
            "fingerprint" => {
                prior.files.get_mut(&key).unwrap().source_file_fingerprint = "b".repeat(64)
            }
            "entry-head" => prior.files.get_mut(&key).unwrap().modified_unix_nanos = Some(1),
            _ => {}
        }
        let suffix = census_response("quiet", Some("later"), "later", 2, 12) + "\n";
        match case {
            "shrink" => {
                fs::write(&path, census_response("quiet", None, "gap", 1, 9) + "\n").unwrap()
            }
            "edit" => fs::write(&path, prefix.replace("gap", "gop")).unwrap(),
            "replace" => {
                fs::rename(&path, scratch.join("old.jsonl")).unwrap();
                fs::write(&path, prefix.clone() + &suffix).unwrap();
            }
            "sample" => fs::write(&path, prefix.replace("gap", "gop") + &suffix).unwrap(),
            "unsealed" => fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"{\"type\":")
                .unwrap(),
            "eof-applied" => fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(suffix.trim_end().as_bytes())
                .unwrap(),
            _ => fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(suffix.as_bytes())
                .unwrap(),
        }
        let (mut next, _, modes) = scan(prior);
        if case == "missing" {
            assert!(
                scanner.acquisitions.lock().unwrap().iter().any(|read| {
                    read.path == path
                        && matches!(read.mode, crate::transcript_acquisition::ReadMode::Full(_))
                        && read.start == 0
                }),
                "the original must read natively without a census record"
            );
        }
        if matches!(case, "missing" | "shrink" | "edit" | "replace" | "sample") {
            assert!(modes.0 > 0, "{case}: certificate refuses continuation");
        } else if case == "quiet" {
            assert!(!next
                .claude_request_census
                .get(&key)
                .unwrap()
                .unverified_for_test());
            // A later idle pass, past the retired hourly interval, reads nothing.
            let later = sampled_scan::now_seconds() + 3_601;
            let saved = session.save_reload(&mut next);
            sampled_scan::set_test_now(Some(later));
            let (quiet, _, quiet_modes) = scan(saved);
            sampled_scan::set_test_now(None);
            assert_eq!(quiet_modes, (0, 0, 0));
            assert!(!quiet
                .claude_request_census
                .get(&key)
                .unwrap()
                .unverified_for_test());
            assert!(!quiet.files[&key].has_sampled_tag());
            assert_eq!(
                continuation_for_test(SnapshotSource::ClaudeCode, &scanner.cache, &quiet, &key)
                    .unwrap()
                    .last_full_verified(),
                before.unwrap().last_full_verified()
            );
        } else if case != "claim-only" {
            assert!(
                next.claude_request_census
                    .get(&key)
                    .map_or(true, |record| record.unverified_for_test()),
                "{case}: no continuation proof"
            );
        } else {
            assert!(!next
                .claude_request_census
                .get(&key)
                .unwrap()
                .unverified_for_test());
            state_v2::save_locked(session.path(), &mut next, true).unwrap();
            state_v2::unstage_tail(session.path(), [key.clone()]).unwrap();
            // Simulate a crash losing the staged Tail after the claim-only save.
            let restored = ScanIndex::load(session.path()).unwrap();
            assert_eq!(
                restored.files[&key].size_bytes,
                (prefix.len() + suffix.len()) as u64
            );
            fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(census_response("quiet", Some("third"), "third", 3, 14).as_bytes())
                .unwrap();
            let (replayed, _, replay_modes) = scan(restored);
            assert_eq!(replay_modes.0, 0);
            assert_eq!(replay_modes.1, 1);
            assert!(
                replayed
                    .claude_request_census
                    .get(&key)
                    .unwrap()
                    .unverified_for_test(),
                "entry/head mismatch must re-derive without the detached carry"
            );
            assert_eq!(before.unwrap().sealed_offset(), prefix.len() as u64);
        }
    }
}

/// Every finished Claude parse writes a record bound to the candidate
/// fingerprint and the census window, shaped by Context rows G-J and loss.
#[test]
fn census_records_bind_each_parse_to_its_revision_and_shape() {
    let scratch = crate::test_scratch::ScratchDir::new("census-records-shapes");
    let root = scratch.join("projects");
    write_census_corpus(&root);
    let mut index = ScanIndex::default();
    let scan = census_scan(&root, &mut index, FIRST_WINDOW);
    let window = census_window(&scan);

    assert_eq!(
        observed_census_table(&index, &root),
        expected_census_table()
    );
    for (key, entry) in &index.files {
        let Some(record) = index.claude_request_census_for_test().get(key) else {
            continue;
        };
        assert_eq!(record.window_for_test(), window, "{key}");
        assert_eq!(
            record.fingerprint_hex_for_test(),
            entry.source_file_fingerprint,
            "a recorded entry and its record name the same revision: {key}"
        );
    }
    // A mixed parse admits valid siblings and retains a loss-shaped census
    // record holding every id it saw.
    let residue = census_key(&index, &root, "canary-invalid-fork.jsonl");
    assert!(index.files.contains_key(&residue));
    let record = index
        .claude_request_census_for_test()
        .get(&residue)
        .expect("residue record");
    assert_eq!(record.shape_for_test(), ClaudeRequestCensusShape::Lossy);
    assert_eq!(record.window_for_test(), window);
    // Content (root, member) differing from the path pair is a twin.
    let alias = census_key(&index, &root, "canary-path.jsonl");
    assert!(index
        .claude_request_census_for_test()
        .get(&alias)
        .expect("alias record")
        .twin_for_test());
    let exact = census_key(&index, &root, "canary-exact.jsonl");
    assert!(!index
        .claude_request_census_for_test()
        .get(&exact)
        .expect("exact record")
        .twin_for_test());
}

/// The derivation canary. The fixed corpus must yield exactly the
/// pinned table under `CLAUDE_REQUEST_CENSUS_DERIVATION`.
#[test]
fn census_derivation_canary_pins_ids_and_shapes() {
    let scratch = crate::test_scratch::ScratchDir::new("census-derivation-canary");
    let root = scratch.join("projects");
    write_census_corpus(&root);
    let mut index = ScanIndex::default();
    census_scan(&root, &mut index, FIRST_WINDOW);
    let observed = observed_census_table(&index, &root);
    assert_eq!(observed, expected_census_table());
    assert_eq!(
        canary_verdict(CLAUDE_REQUEST_CENSUS_DERIVATION, &observed),
        Ok(())
    );
}

/// A re-parse of a previously complete key
/// that ends as residue, with copied ids, replaces the old record. The key is
/// never covered by the old revision, and the copied ids join the census.
#[test]
fn census_residue_reparse_never_keeps_the_old_record() {
    let scratch = crate::test_scratch::ScratchDir::new("census-residue-reparse");
    let root = scratch.join("projects");
    census_write(
        &root,
        "census-original.jsonl",
        &[
            census_response("census-original", Some("req_orig_1"), "msg_orig_1", 1, 10),
            census_response("census-original", Some("req_orig_2"), "msg_orig_2", 2, 10),
        ],
    );
    census_write(
        &root,
        "census-copier.jsonl",
        &[census_response(
            "census-copier",
            Some("req_copier_1"),
            "msg_copier_1",
            1,
            10,
        )],
    );
    let mut index = ScanIndex::default();
    let first = census_scan(&root, &mut index, FIRST_WINDOW);
    assert!(first.census_complete);
    let copier = census_key(&index, &root, "census-copier.jsonl");
    let original = census_key(&index, &root, "census-original.jsonl");
    let old_record = index
        .claude_request_census_for_test()
        .get(&copier)
        .expect("first record")
        .clone();
    let old_fingerprint = index.files[&copier].source_file_fingerprint.clone();
    assert_eq!(old_record.fingerprint_hex_for_test(), old_fingerprint);
    assert_eq!(
        claude_census_member_status(&index, &original, &first.census_window_end, true),
        ClaudeCensusMemberStatus::Disjoint
    );

    // A takeover appends the original's request plus one dropped response.
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(root.join("census-copier.jsonl"))
        .expect("open copier");
    file.write_all(
        census_response("census-copier", Some("req_orig_1"), "msg_copied_1", 5, 10).as_bytes(),
    )
    .expect("append copied response");
    file.write_all(
        census_forked_response("census-copier", "req_copier_2", "msg_copier_2", false).as_bytes(),
    )
    .expect("append dropped response");
    drop(file);

    let second = census_scan(&root, &mut index, SECOND_WINDOW);
    assert_ne!(second.census_window_end, first.census_window_end);
    // Valid siblings advance the entry, while the census remains loss-shaped.
    assert_ne!(
        index.files[&copier].source_file_fingerprint,
        old_fingerprint
    );
    // The record is bound to the same newly admitted candidate.
    let record = index
        .claude_request_census_for_test()
        .get(&copier)
        .expect("residue record");
    assert_ne!(record, &old_record);
    assert_ne!(record.fingerprint_hex_for_test(), old_fingerprint);
    assert_eq!(
        record.fingerprint_hex_for_test(),
        index.files[&copier].source_file_fingerprint
    );
    assert_eq!(record.window_for_test(), census_window(&second));
    assert_eq!(record.shape_for_test(), ClaudeRequestCensusShape::Lossy);
    assert!(record
        .request_hashes_for_test()
        .contains(&claude_request_hash("req_orig_1")));
    // Neither side is Disjoint: the copier's family is unknown and the
    // original shares the copied id.
    for key in [&copier, &original] {
        assert_ne!(
            claude_census_member_status(&index, key, &second.census_window_end, true),
            ClaudeCensusMemberStatus::Disjoint,
            "{key}"
        );
    }
    assert_eq!(
        claude_census_member_status(&index, &original, &second.census_window_end, true),
        ClaudeCensusMemberStatus::SharesHash
    );
}

/// Census state follows the working index on a partial commit, never
/// `previous`: an unsettled key reverts its entry but keeps the record this
/// window parsed, and a never-committed key keeps its record until pruned.
#[test]
fn census_records_follow_the_working_index_through_committable_subset() {
    let key = "/census/projects/census-partial.jsonl".to_string();
    let new_key = "/census/projects/census-new.jsonl".to_string();
    let mut previous = ScanIndex::default();
    let mut old_entry = manifest_index_entry(Some("old-body"));
    old_entry.source_file_fingerprint = hex_fingerprint('a');
    previous.files.insert(key.clone(), old_entry.clone());
    previous
        .file_snapshot_fingerprints
        .insert(key.clone(), BTreeSet::from(["old-body".to_string()]));
    let old_record = ClaudeRequestCensusRecord::synthetic_for_test(
        &hex_fingerprint('a'),
        1,
        ClaudeRequestCensusShape::Exact,
        vec![1],
    );
    previous
        .claude_request_census_mut_for_test()
        .insert_for_test(&key, old_record);

    let mut current = previous.clone();
    let mut new_entry = manifest_index_entry(Some("new-body"));
    new_entry.source_file_fingerprint = hex_fingerprint('b');
    current.files.insert(key.clone(), new_entry);
    current
        .file_snapshot_fingerprints
        .insert(key.clone(), BTreeSet::from(["new-body".to_string()]));
    let new_record = ClaudeRequestCensusRecord::synthetic_for_test(
        &hex_fingerprint('b'),
        2,
        ClaudeRequestCensusShape::Exact,
        vec![1, 2],
    );
    current
        .claude_request_census_mut_for_test()
        .insert_for_test(&key, new_record.clone());
    let mut unseen_entry = manifest_index_entry(Some("unseen-body"));
    unseen_entry.source_file_fingerprint = hex_fingerprint('c');
    current.files.insert(new_key.clone(), unseen_entry);
    current
        .file_snapshot_fingerprints
        .insert(new_key.clone(), BTreeSet::from(["unseen-body".to_string()]));
    let unseen_record = ClaudeRequestCensusRecord::synthetic_for_test(
        &hex_fingerprint('c'),
        2,
        ClaudeRequestCensusShape::Exact,
        vec![3],
    );
    current
        .claude_request_census_mut_for_test()
        .insert_for_test(&new_key, unseen_record.clone());

    // Nothing accepted: both entries revert (BASE rule, unchanged).
    let committed = current.committable_subset(&previous, &BTreeSet::new(), &BTreeMap::new());
    assert_eq!(
        serde_json::to_value(&committed.files[&key]).expect("entry"),
        serde_json::to_value(&old_entry).expect("entry")
    );
    assert!(!committed.files.contains_key(&new_key));
    // Records follow `self`.
    let census = committed.claude_request_census_for_test();
    assert_eq!(census.get(&key), Some(&new_record));
    assert_eq!(census.get(&new_key), Some(&unseen_record));
    assert_eq!(census.hash_total_for_test(), 3);
}

/// A transcript of zero-usage responses only (API errors) yields no item, yet
/// its request ids still reach the census and meet a peer's copy.
#[test]
fn census_records_keep_ids_of_zero_usage_only_transcripts() {
    let scratch = crate::test_scratch::ScratchDir::new("census-zero-usage-only");
    let root = scratch.join("projects");
    // [money] Observed shape: one ID-bearing zero and eight unflagged,
    // synthetic ID-less zeros. The available overlap ID must survive.
    let mut errors = vec![census_response(
        "census-api-errors",
        Some("req_shared_err"),
        "msg_err_1",
        1,
        0,
    )];
    for second in 2..=9 {
        let mut row: serde_json::Value = serde_json::from_str(&census_response(
            "census-api-errors",
            None,
            &format!("msg_err_{second}"),
            second,
            0,
        ))
        .unwrap();
        row["message"]["model"] = serde_json::json!("<synthetic>");
        errors.push(format!("{row}\n"));
    }
    census_write(&root, "census-api-errors.jsonl", &errors);
    census_write(
        &root,
        "census-peer.jsonl",
        &[census_response(
            "census-peer",
            Some("req_shared_err"),
            "msg_peer_1",
            2,
            10,
        )],
    );
    let mut index = ScanIndex::default();
    let scan = census_scan(&root, &mut index, FIRST_WINDOW);
    let errors = census_key(&index, &root, "census-api-errors.jsonl");
    let peer = census_key(&index, &root, "census-peer.jsonl");
    let record = index
        .claude_request_census_for_test()
        .get(&errors)
        .expect("zero-usage record");
    assert_eq!(
        record.request_hashes_for_test(),
        &[claude_request_hash("req_shared_err")]
    );
    assert_ne!(record.shape_for_test(), ClaudeRequestCensusShape::Empty);
    assert_ne!(record.shape_for_test(), ClaudeRequestCensusShape::Exact);
    assert_eq!(
        claude_census_member_status(&index, &peer, &scan.census_window_end, true),
        ClaudeCensusMemberStatus::SharesHash
    );
}

/// A lossy member that has no counted entry (a residue subagent never
/// indexed) still leaves its family census-unknown.
#[test]
fn census_unindexed_lossy_member_leaves_its_family_unknown() {
    let root_key = "/census/projects/census-clean.jsonl".to_string();
    let member_key = "/census/projects/census-clean/subagents/agent-residue.jsonl".to_string();
    let mut index = ScanIndex::default();
    let mut entry = manifest_index_entry(Some("clean"));
    entry.source_file_fingerprint = hex_fingerprint('a');
    index.files.insert(root_key.clone(), entry);
    index
        .file_snapshot_fingerprints
        .insert(root_key.clone(), BTreeSet::from(["clean".to_string()]));
    for (key, seed, shape, hash) in [
        (&root_key, 'a', ClaudeRequestCensusShape::Exact, 1),
        (&member_key, 'b', ClaudeRequestCensusShape::Lossy, 2),
    ] {
        index.claude_request_census_mut_for_test().insert_for_test(
            key,
            ClaudeRequestCensusRecord::synthetic_for_test(
                &hex_fingerprint(seed),
                1,
                shape,
                vec![hash],
            ),
        );
    }
    assert_eq!(
        claude_census_member_status(&index, &root_key, FIRST_WINDOW, true),
        ClaudeCensusMemberStatus::FamilyUnknown
    );
    assert!(!index.files.contains_key(&member_key));
    let census = index.claude_request_census_for_test();
    assert_eq!(census.len_for_test(), 2);
    assert_eq!(
        census.get(&member_key).unwrap().shape_for_test(),
        ClaudeRequestCensusShape::Lossy
    );
}

fn census_index_json(records: serde_json::Value) -> serde_json::Value {
    let mut index = ScanIndex::default();
    let mut entry = manifest_index_entry(Some("body"));
    entry.source_file_fingerprint = hex_fingerprint('a');
    index
        .files
        .insert("/census/projects/census-a.jsonl".to_string(), entry);
    let mut value = serde_json::to_value(&index).expect("index value");
    value["claude_request_census"] = records;
    value
}

/// A pre-census shape has no census fields: IgnoredAny consumes their tokens,
/// including non-finite numbers, without trying to interpret them.
#[test]
fn census_old_shape_decoder_ignores_new_evidence() {
    #[derive(serde::Deserialize)]
    struct OldIndex {
        schema_version: u16,
        generation: u64,
        files: BTreeMap<String, ScanIndexEntry>,
    }
    let json = serde_json::to_string(&census_index_json(serde_json::json!({})))
        .unwrap()
        .replace(
            "\"claude_request_census\":{}",
            "\"claude_request_census\":1e400",
        );
    let old: OldIndex =
        serde_json::from_str(&json).expect("old shape skips the entire unknown field");
    assert_eq!(old.schema_version, SCAN_INDEX_SCHEMA_VERSION);
    assert_eq!(old.generation, 0);
    assert_eq!(old.files.len(), 1);
}

/// [money] A failed owned read invalidates the old census record; ordinary
/// in-progress continuations retain it. Other failure kinds use this same guard.
#[test]
#[cfg(unix)]
fn census_failed_read_invalidates_old_record() {
    use crate::transcript_acquisition::Scope;
    let scratch = crate::test_scratch::ScratchDir::new("census-abandoned");
    let root = scratch.join("projects");
    let session = "b2222222-2222-4222-8222-222222222222";
    let name = format!("{session}.jsonl");
    census_write(
        &root,
        &name,
        &[census_response(session, Some("old"), "old", 1, 10)],
    );
    let mut index = ScanIndex::default();
    census_scan(&root, &mut index, FIRST_WINDOW);
    let key = census_key(&index, &root, &name);
    let old = index
        .claude_request_census_for_test()
        .get(&key)
        .unwrap()
        .clone();
    census_write(
        &root,
        &name,
        &[
            census_response(session, Some("old"), "old", 1, 10),
            census_response(session, Some("new"), "new", 2, 10),
        ],
    );
    let mut state = OwnedSourceScan::new(
        SnapshotSource::ClaudeCode,
        std::slice::from_ref(&root),
        index,
        SECOND_WINDOW,
        365,
        100,
        None,
        &[],
        false,
    )
    .with_sampled_acquisition(
        std::sync::Arc::new(sampled_scan::SharedCache::default()),
        Scope("census-test".to_owned()),
    );
    // Stop at the actual selection/read boundary, without test hooks.
    for _ in 0..100 {
        if state.active_file.is_some() {
            break;
        }
        state = match state.step(None) {
            OwnedSourceScanStep::Pending(next) => next,
            OwnedSourceScanStep::Complete { .. } => panic!("parse must be selected"),
        };
    }
    assert_eq!(
        state.index.claude_request_census_for_test().get(&key),
        Some(&old)
    );
    let active = state.active_file.as_mut().expect("selected parser");
    assert!(active.sampling.is_some(), "exercise sampled revalidation");
    active.parser.reader.reader = OpenedInput::plain(File::open(&root).unwrap());
    for _ in 0..100 {
        state = match state.step(None) {
            OwnedSourceScanStep::Pending(next) => next,
            OwnedSourceScanStep::Complete { .. } => panic!("expected an abandoned parse"),
        };
        if state.census.unreadable_path_count != 0 {
            assert!(state.active_file.is_none(), "failure abandons the parser");
            assert!(
                state
                    .index
                    .claude_request_census_for_test()
                    .get(&key)
                    .is_none(),
                "an abandoned parse must invalidate its previous record"
            );
            return;
        }
        assert_eq!(
            state.index.claude_request_census_for_test().get(&key),
            Some(&old),
            "ordinary in-progress continuations keep their evidence"
        );
    }
    panic!("failure path was not reached");
}

/// [money] Refused reads withdraw stale request evidence. A prefix that would
/// shorten the committed body instead keeps it and queues the file again.
#[test]
#[cfg(unix)]
fn census_refused_reads_withdraw_old_requests() {
    use crate::codex_scan_diagnostics::UnreadableCause;
    use crate::session_attribution::{
        SessionAttributionContext, SESSION_ATTRIBUTION_HMAC_KEY_VERSION,
    };
    use crate::transcript_acquisition::{set_between_guards, Scope};
    use base64::Engine;
    use sampled_scan::test_hooks;
    use std::cell::Cell;
    use std::rc::Rc;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Case {
        LaunchLookup,
        NativeFinish,
        IncompletePrefix,
        ChangedPrefix,
        ReplacedFile,
        RetainReduction,
        PrepareAcquisition,
        WeakerPrefix,
    }
    use Case::*;

    #[derive(Debug, PartialEq, Eq)]
    enum Record {
        Withdrawn,
        Preserved,
        Replaced,
    }
    use Record::*;

    let reduction = UnreadableCause::Reduction as usize;
    let scope = UnreadableCause::ScopeObject as usize;
    let mut failures = Vec::new();
    for (case, expected_record, expected_causes, expect_retry) in [
        (LaunchLookup, Withdrawn, vec![reduction], false),
        (NativeFinish, Withdrawn, vec![reduction], false),
        (IncompletePrefix, Withdrawn, vec![scope], false),
        (ChangedPrefix, Withdrawn, vec![scope], false),
        (ReplacedFile, Withdrawn, vec![], true),
        (RetainReduction, Withdrawn, vec![reduction], false),
        (PrepareAcquisition, Withdrawn, vec![reduction], false),
        (WeakerPrefix, Preserved, vec![], true),
    ] {
        let scratch = crate::test_scratch::ScratchDir::new("census-refusal");
        let root = scratch.join("projects");
        let session = "b2222222-2222-4222-8222-222222222222";
        let name = format!("{session}.jsonl");
        let path = root.join(&name);
        let first = census_response(session, Some("old"), "old", 1, 10);
        census_write(&root, &name, std::slice::from_ref(&first));
        let mut index = ScanIndex::default();
        census_scan(&root, &mut index, FIRST_WINDOW);
        let key = census_key(&index, &root, &name);
        let old = index
            .claude_request_census_for_test()
            .get(&key)
            .unwrap()
            .clone();

        let next = census_response(session, Some("new"), "new", 2, 10);
        let body = match case {
            // No usable snapshot, but the malformed line seals beyond the old end.
            IncompletePrefix => format!("{}\n", "x".repeat(first.len())),
            // Withhold the only row, leaving the seal at zero.
            WeakerPrefix => format!("  {}", first.trim_end()),
            _ => first + &next,
        };
        fs::write(&path, &body).unwrap();
        let source = SnapshotSource::ClaudeCode;
        let mut scan = OwnedSourceScan::new(
            source,
            std::slice::from_ref(&root),
            index,
            SECOND_WINDOW,
            365,
            100,
            None,
            &[],
            false,
        );
        // Without sampling the native finish itself checks the opened identity.
        if case != NativeFinish {
            scan = scan.with_sampled_acquisition(
                std::sync::Arc::new(sampled_scan::SharedCache::default()),
                Scope("census-test".into()),
            );
        }
        let inbox = scratch.join(".ottto/launch-events/pending");
        let attribution = (case == LaunchLookup).then(|| {
            fs::create_dir_all(inbox.parent().unwrap()).unwrap();
            SessionAttributionContext::from_activity_hint(
                source,
                &scratch,
                true,
                Some(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([13_u8; 32])),
                Some(SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
            )
            .unwrap()
        });
        test_hooks::clear();
        if case == PrepareAcquisition {
            let path = path.clone();
            set_between_guards(Some(Box::new(move || {
                fs::write(&path, b"changed during preparation\n").unwrap();
            })));
        }
        let eof = Rc::new(Cell::new(false));
        let reached = Rc::clone(&eof);
        let file = path.clone();
        let state = with_after_reader_eof(
            move |active| {
                reached.set(true);
                match case {
                    // The path lookup succeeded. Only the parsed worker's lookup fails.
                    LaunchLookup => fs::write(&inbox, b"not a directory").unwrap(),
                    NativeFinish | IncompletePrefix | WeakerPrefix => {
                        fs::OpenOptions::new()
                            .append(true)
                            .open(&file)
                            .unwrap()
                            .write_all(b"\n")
                            .unwrap();
                    }
                    ChangedPrefix => {
                        let changed = body.replacen("old", "bad", 1) + &next;
                        fs::write(&file, changed).unwrap();
                    }
                    ReplacedFile => {
                        let replacement = file.with_extension("replacement");
                        fs::write(&replacement, &body).unwrap();
                        fs::rename(replacement, &file).unwrap();
                    }
                    RetainReduction => {
                        // Path and stamp still match, but the held offset no longer proves EOF.
                        let mut held = active.parser.reader.reader.get_ref();
                        held.rewind().unwrap();
                    }
                    PrepareAcquisition => {}
                }
            },
            || {
                for _ in 0..100 {
                    scan = match scan.step(attribution.as_ref()) {
                        OwnedSourceScanStep::Pending(next) => next,
                        OwnedSourceScanStep::Complete { .. } => {
                            panic!("{case:?} was never selected")
                        }
                    };
                    if scan.scanned_file_count > 0 && scan.active_file.is_none() {
                        return scan;
                    }
                }
                panic!("{case:?} never finished its read");
            },
        );
        set_between_guards(None);

        let record = match state.index.claude_request_census_for_test().get(&key) {
            None => Withdrawn,
            Some(current) if current == &old => Preserved,
            Some(_) => Replaced,
        };
        let retry = state.index.traversal.as_ref().is_some_and(|walk| {
            walk.pending_candidates
                .iter()
                .any(|pending| pending.path == path)
        });
        let causes = test_hooks::unreadable();
        let finish_errors = test_hooks::finish_errors().len();
        test_hooks::clear();
        let sampling = state.sampling.as_ref();
        let witnessed = match case {
            PrepareAcquisition => sampling.unwrap().admission.prepare_failed == 1,
            LaunchLookup => sampling.unwrap().native_bytes == 0,
            NativeFinish => finish_errors == 1,
            RetainReduction => sampling.unwrap().native_bytes > 0 && finish_errors == 0,
            IncompletePrefix | ChangedPrefix => {
                // Only the refused certificate names a file in the scope diagnostic.
                let details = serde_json::to_value(state.census.unreadable_causes).unwrap();
                details["samples"][scope][0]["key"].is_number() == (case == ChangedPrefix)
            }
            // The retry itself sets these two apart.
            ReplacedFile | WeakerPrefix => true,
        };
        if record != expected_record
            || causes != expected_causes
            || retry != expect_retry
            || eof.get() != (case != PrepareAcquisition)
            || !witnessed
        {
            failures.push(format!(
                "{case:?} record={record:?} causes={causes:?} retry={retry} eof={} witnessed={witnessed}",
                eof.get()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// [format] Released v1 indexes keep their full per-file request evidence
/// through decode and native save while dropping the retired JSON slot; a
/// bound route holding one starts fresh instead of importing it.
#[test]
fn released_census_records_survive_decode_and_save() {
    use serde_json::value::RawValue;
    let fixture: BTreeMap<String, Box<RawValue>> =
        serde_json::from_str(include_str!("../fixtures/claude_released_copy_prefix.json")).unwrap();
    let scratch = crate::test_scratch::ScratchDir::canonical("released-census");
    for (name, record_count, hash_count) in [
        ("identity.held.index", 2, 4),
        ("identity.prior.index", 1, 1),
    ] {
        let original = fixture[name].get();
        let original_index: serde_json::Value = serde_json::from_str(original).unwrap();
        let field = "claude_request_census_shadow";
        assert_eq!(original_index[field], serde_json::json!({"o": true}));
        let expected = &original_index["claude_request_census"];
        let assert_projection = |index: &ScanIndex| {
            let projected = serde_json::to_value(index).unwrap();
            assert!(projected.get(field).is_none(), "{name}");
            assert_eq!(&projected["claude_request_census"], expected, "{name}");
            let census = index.claude_request_census_for_test();
            assert_eq!(census.len_for_test(), record_count, "{name}");
            assert_eq!(census.hash_total_for_test(), hash_count, "{name}");
        };
        for (spelling, bytes) in [
            ("literal", original.to_owned()),
            (
                "escaped",
                original.replace(field, r"claude_request_census_\u0073hadow"),
            ),
        ] {
            let path = scratch.join(format!("{name}-{spelling}.json"));
            std::fs::write(&path, bytes).unwrap();
            let ordinary: ScanIndex = serde_json::from_str(original).unwrap();
            assert_projection(&ordinary);
            // A bound route holding the old file publishes fresh and never
            // reads it: a missing origin, no census and one old-state count.
            e2_pipeline_scan_fixture::bind_source_for_test(&path, SnapshotSource::ClaudeCode);
            let ((fresh, origin), events) = crate::local_resource_diagnostics::capture(|| {
                ScanIndex::load_for_snapshot_source_with_origin(&path, SnapshotSource::ClaudeCode)
                    .unwrap()
            });
            assert_eq!(origin, crate::snapshots::ScanIndexLoadOrigin::Missing);
            assert_eq!(fresh.claude_request_census_for_test().len_for_test(), 0);
            assert_eq!(
                events
                    .iter()
                    .filter(|row| row["stage"] == "state_v2"
                        && row["counts"]["latest"]["old_state_ignored"] == 1)
                    .count(),
                1
            );
            let native = scratch.join(format!("{name}-{spelling}-native.json"));
            let mut seeded = e2_pipeline_scan_fixture::seed_index_for_test(&ordinary, &native);
            assert_projection(&seeded);
            let reloaded = e2_pipeline_scan_fixture::save_reload_for_test(&mut seeded, &native);
            assert_projection(&reloaded);
            assert_eq!(
                reloaded.claude_request_census_for_test(),
                ordinary.claude_request_census_for_test()
            );
        }
    }
}
