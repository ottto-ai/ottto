// `e2`: the real evidence stage (`apply_claude_local_evidence_to_scan_*`)
// with the gate on. Emission runs before contract 5 and the request census, so the existing
// identity owners tag the final request-owned rows; a failed telemetry read
// never yields a complete body and withholds nothing. Fixtures are synthetic.
use super::*;

const E2_CHILD: &str = "a4d1585d310070d0f";

fn e2_account() -> String {
    "a".repeat(64)
}

fn e2_write_rows<T: Serialize>(support: &Path, dir: &str, root: &str, rows: &[T]) {
    let path = support
        .join(dir)
        .join(format!("{:x}.jsonl", Sha256::digest(root.as_bytes())));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        path,
        rows.iter()
            .map(|row| serde_json::to_string(row).unwrap() + "\n")
            .collect::<String>(),
    )
    .unwrap();
}

/// The family fixture's API rows (req_5 is the child's) and trace rows.
fn e2_family_evidence(
    root: &str,
) -> (
    Vec<crate::claude_local_otel::ClaudeLocalOtelEvidence>,
    Vec<crate::claude_local_otel::ClaudeTraceOwnershipEvidence>,
) {
    let api = (1..=5)
        .map(|i| {
            complete_api_row(
                root,
                &format!("req_{i}"),
                i,
                10,
                if i == 5 { 1 } else { 10 },
                0,
            )
        })
        .collect();
    let trace = (1..=5)
        .map(|i| {
            complete_trace_row(
                root,
                &format!("req_{i}"),
                if i == 5 { E2_CHILD } else { "" },
            )
        })
        .collect();
    (api, trace)
}

/// One real scan of `dirs` plus the evidence stage, all under the gate.
fn e2_page(
    dirs: &[PathBuf],
    support: &Path,
    index: &mut ScanIndex,
) -> (Vec<SnapshotItem>, ClaudeUsageAuthorityDisposition, bool) {
    e2_page_with(dirs, support, index, None)
}

/// `e2_page` under this cycle's accepted-identity state (its capabilities);
/// `None` is the plain evidence stage.
fn e2_page_with(
    dirs: &[PathBuf],
    support: &Path,
    index: &mut ScanIndex,
    accepted: Option<&claude_request_identity::AcceptedBuckets>,
) -> (Vec<SnapshotItem>, ClaudeUsageAuthorityDisposition, bool) {
    e2_page_prepared(dirs, support, index, accepted, |_| {})
}

/// `e2_page_with` whose scanned items `prepare` changes before the evidence stage.
fn e2_page_prepared(
    dirs: &[PathBuf],
    support: &Path,
    index: &mut ScanIndex,
    accepted: Option<&claude_request_identity::AcceptedBuckets>,
    prepare: impl FnOnce(&mut [SnapshotItem]),
) -> (Vec<SnapshotItem>, ClaudeUsageAuthorityDisposition, bool) {
    {
        let mut scan = scan_source_roots_with_test_limit(
            SnapshotSource::ClaudeCode,
            dirs,
            index,
            "2026-08-02T07:10:00Z",
            7,
            100,
        )
        .unwrap();
        prepare(&mut scan.snapshots);
        claude_request_identity::retain_root_accounts(
            &mut scan.snapshots,
            index,
            "e2-identity-machine",
        );
        let (disposition, stats) = match accepted {
            None => {
                crate::snapshot_sync::apply_claude_local_evidence_to_scan(support, &mut scan, index)
            }
            Some(accepted) => {
                crate::snapshot_sync::apply_claude_local_evidence_to_scan_with_accepted_for_test(
                    support,
                    &mut scan,
                    index,
                    Some(accepted),
                )
            }
        };
        (
            scan.snapshots,
            disposition,
            stats.effort_evidence_load_failed,
        )
    }
}

fn e2_rows(item: &SnapshotItem) -> impl Iterator<Item = &SnapshotModelUsage> {
    item.model_usage.iter().chain(
        item.usage_buckets
            .iter()
            .flat_map(|bucket| &bucket.model_usage),
    )
}

fn e2_is_literal(item: &SnapshotItem) -> bool {
    item.usage_accounting_contract.as_deref() == Some(REQUEST_OWNED_USAGE_CONTRACT)
}

/// Every evidence ref names an entry the item carries, and no row names an
/// account other than the one login of the fixture.
fn e2_assert_identity_consistent(item: &SnapshotItem, label: &str) {
    let account = e2_account();
    for row in e2_rows(item) {
        assert!(
            row.account_identifier_hash
                .as_deref()
                .map_or(true, |hash| hash == account),
            "{label}: facts never move to another account"
        );
        if let Some(evidence_ref) = row.evidence_ref {
            assert!(
                (evidence_ref as usize) < item.request_evidence.len(),
                "{label}: every evidence ref stays resolvable"
            );
        }
    }
}

#[test]
fn e2_pipeline_tags_the_final_root_and_agent_rows() {
    let (dir, root, _) = claude_account_family_fixture(false);
    let support = dir.join("support");
    let (api, trace) = e2_family_evidence(&root);
    e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
    e2_write_rows(
        &support,
        "local-otel/claude-code-trace-ownership",
        &root,
        &trace,
    );
    {
        let mut index = ScanIndex::default();
        let (items, disposition, read_failed) =
            e2_page(std::slice::from_ref(&dir), &support, &mut index);
        assert!(!read_failed);
        let root_item = items
            .iter()
            .find(|item| item.source_session_id == root)
            .expect("root body");
        let child = items
            .iter()
            .find(|item| item.source_session_id != root)
            .expect("child body");
        for (item, requests, label) in [(root_item, 4, "root"), (child, 1, "agent")] {
            // Tagging after emission: an item tagged first would be refused.
            assert!(e2_is_literal(item), "{label}");
            assert_eq!(item.request_count, requests, "{label}: own requests only");
            e2_assert_identity_consistent(item, label);
            assert!(
                e2_rows(item).all(|row| row.account_identifier_hash == Some(e2_account())),
                "{label}: the one proven login tags every final row"
            );
        }
        assert_eq!(disposition.quarantined_entity_count(), 0);
        let mut uploadable = items.clone();
        disposition.retain_uploadable(&mut uploadable);
        assert_eq!(uploadable.len(), items.len(), "nothing is withheld");
    }
    fs::remove_dir_all(dir).unwrap();
}

/// [money] A later-born same-session copy read beside its original counts
/// the copied history once and tags every row with the one proven login.
#[test]
fn e2_pipeline_tags_a_copied_transcript_once() {
    let (dir, root, _) = claude_account_family_fixture(false);
    let support = dir.join("support");
    let (api, trace) = e2_family_evidence(&root);
    e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
    e2_write_rows(
        &support,
        "local-otel/claude-code-trace-ownership",
        &root,
        &trace,
    );
    // The copy lives under another project directory and is born later.
    let original = dir.join(format!("{root}.jsonl"));
    let copy_dir = temp_dir("e2-identity-copy");
    let copy = copy_dir.join(format!("{root}.jsonl"));
    std::thread::sleep(std::time::Duration::from_millis(20));
    // APFS copy/clone may preserve the original birth. Write a new file:
    // this fixture specifically requires a physically later-born twin.
    fs::write(&copy, fs::read(&original).unwrap()).unwrap();
    let births_known = match (
        fs::metadata(&original).and_then(|m| m.created()),
        fs::metadata(&copy).and_then(|m| m.created()),
    ) {
        (Ok(original_birth), Ok(copy_birth)) => {
            assert!(
                copy_birth > original_birth,
                "the copy fixture must be born later"
            );
            true
        }
        _ => false,
    };
    let dirs = [dir.clone(), copy_dir.clone()];
    let mut index = ScanIndex::default();
    // The first page may meet the twins in either order (disclosed residual).
    e2_page(&dirs, &support, &mut index);
    // The copy continues on its own: the twin family is re-read together,
    // and its own turn starts on or after the page proof's cutoff
    // (2026-11-04T00:00:00Z), so the history its original holds is skipped.
    let mut own: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&copy).unwrap().lines().next().unwrap()).unwrap();
    own["requestId"] = json!("req_own");
    let proof_from = OffsetDateTime::parse("2026-11-04T00:00:00Z", &Rfc3339).unwrap();
    own["timestamp"] = json!(OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap()
        .max(proof_from)
        .format(&Rfc3339)
        .unwrap());
    let mut file = fs::OpenOptions::new().append(true).open(&copy).unwrap();
    writeln!(file, "{own}").unwrap();
    drop(file);
    let (items, disposition, _) = e2_page(&dirs, &support, &mut index);
    let roots = items
        .iter()
        .filter(|item| item.source_session_id == root)
        .collect::<Vec<_>>();
    for item in &roots {
        e2_assert_identity_consistent(item, "copy");
    }
    if births_known {
        assert_eq!(roots.len(), 1, "one summed body per session");
        let body = roots[0];
        assert!(e2_is_literal(body));
        assert_eq!(body.request_count, 5, "original four plus the copy's own");
        assert_eq!(body.removed_request_count, Some(4), "copied history once");
        assert_eq!(disposition.quarantined_entity_count(), 0);
    } else {
        writeln!(
            std::io::stderr().lock(),
            "e2_pipeline_copy: file birth unavailable on this filesystem; copy rule UNEXECUTED"
        )
        .unwrap();
    }
    fs::remove_dir_all(copy_dir).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn e2_pipeline_telemetry_read_failure_is_never_complete_and_withholds_nothing() {
    let (dir, root, _) = claude_account_family_fixture(false);
    let support = dir.join("support");
    let (_, trace) = e2_family_evidence(&root);
    e2_write_rows(
        &support,
        "local-otel/claude-code-trace-ownership",
        &root,
        &trace,
    );
    // A directory where the API sidecar should be: the read fails as a whole.
    fs::create_dir_all(
        support
            .join(crate::claude_local_otel::STORE_DIR)
            .join(format!("{:x}.jsonl", Sha256::digest(root.as_bytes()))),
    )
    .unwrap();
    let mut index = ScanIndex::default();
    let (items, disposition, read_failed) =
        e2_page(std::slice::from_ref(&dir), &support, &mut index);
    assert!(read_failed, "the fixture really fails the telemetry read");
    let literal = items.iter().filter(|item| e2_is_literal(item)).count();
    assert_eq!(literal, 2, "live bodies still emit, as estimates");
    for item in &items {
        assert_eq!(item.telemetry_owned_complete, Some(false));
        assert!(item.cost.is_none(), "no telemetry cost without a read");
        e2_assert_identity_consistent(item, "failed read");
    }
    assert_eq!(
        items.iter().map(|item| item.request_count).sum::<u64>(),
        5,
        "transcript requests still count"
    );
    let mut uploadable = items.clone();
    disposition.retain_uploadable(&mut uploadable);
    assert_eq!(
        uploadable.len(),
        items.len(),
        "live bodies are not withheld"
    );
    fs::remove_dir_all(dir).unwrap();
}

fn e2_resign(row: &mut crate::claude_local_otel::ClaudeLocalOtelEvidence) {
    row.fingerprint.clear();
    row.fingerprint = format!(
        "sha256:{:x}",
        Sha256::digest(serde_json::to_vec(row).unwrap())
    );
}

fn e2_login_counts(item: &SnapshotItem) -> BTreeMap<Option<String>, u64> {
    let mut counts = BTreeMap::new();
    for row in item
        .usage_buckets
        .iter()
        .flat_map(|bucket| &bucket.model_usage)
    {
        if let Some(parts) = &row.identity_parts {
            for part in parts {
                *counts
                    .entry(part.account_identifier_hash.clone())
                    .or_default() += part.request_count;
            }
        } else {
            *counts
                .entry(row.account_identifier_hash.clone())
                .or_default() += row.request_count;
        }
    }
    counts
}

#[test]
fn e2_pipeline_root_and_child_keep_independent_own_telemetry_logins() {
    let (dir, root, _) = claude_account_family_fixture(false);
    let support = dir.join("support");
    let (mut api, trace) = e2_family_evidence(&root);
    api[4].account_identifier_hash = Some("b".repeat(64).into());
    e2_resign(&mut api[4]);
    e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
    e2_write_rows(
        &support,
        "local-otel/claude-code-trace-ownership",
        &root,
        &trace,
    );
    let (items, disposition, failed) = e2_page(
        std::slice::from_ref(&dir),
        &support,
        &mut ScanIndex::default(),
    );
    assert!(!failed);
    assert_eq!(items.len(), 2);
    for item in &items {
        assert!(e2_is_literal(item));
        let (login, requests) = if item.source_session_id == root {
            ("a", 4)
        } else {
            ("b", 1)
        };
        assert_eq!(
            e2_login_counts(item),
            BTreeMap::from([(Some(login.repeat(64)), requests)])
        );
    }
    assert_eq!(disposition.quarantined_entity_count(), 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn e2_pipeline_markerless_a_to_b_keeps_own_logins_with_and_without_a_binding() {
    for (bound, partial) in [(false, false), (true, false), (false, true), (true, true)] {
        let (dir, root, _) = claude_account_family_fixture(false);
        let support = dir.join("support");
        let (mut api, trace) = e2_family_evidence(&root);
        for row in &mut api[2..4] {
            row.account_identifier_hash = Some("b".repeat(64).into());
            e2_resign(row);
        }
        if partial {
            api.retain(|row| row.request_id != "req_2" && row.request_id != "req_4");
        }
        e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
        e2_write_rows(
            &support,
            "local-otel/claude-code-trace-ownership",
            &root,
            &trace,
        );
        let mut index = ScanIndex::default();
        if bound {
            index.session_account_bindings.insert(
                sha256_hex(&["session_owner:v1", "e2-identity-machine", &root]),
                SessionAccountBinding {
                    account_identifier_hash: e2_account(),
                    workspace_identifier_hash: None,
                },
            );
        }
        let (items, disposition, failed) =
            e2_page(std::slice::from_ref(&dir), &support, &mut index);
        assert!(!failed);
        let item = items
            .iter()
            .find(|item| item.source_session_id == root)
            .unwrap();
        // Without req_2/req_4 rows the gaps take the starting binding (A):
        // these own requests are unproven copies, which never seed a carry.
        // Own logins are kept either way.
        let (a, b) = if partial { (3, 1) } else { (2, 2) };
        assert_eq!(
            e2_login_counts(item),
            BTreeMap::from([(Some(e2_account()), a), (Some("b".repeat(64)), b)]),
            "bound={bound} partial={partial}"
        );
        assert_eq!(item.request_count, 4);
        assert_eq!(
            item.cost.as_ref().unwrap().total_cost_usd.as_deref(),
            Some(if partial { "0.0002" } else { "0.0004" })
        );
        assert_eq!(disposition.quarantined_entity_count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }
}

/// The A-to-B family (req_1-2 own A, req_3-4 own B) with the `gaps` API rows
/// removed and the `no_account` rows naming no account, evidence-staged
/// `runs` times on the same files over one accepted ledger. Root items.
fn e2_carry_pages(
    gaps: &[&str],
    no_account: &[(&str, bool)],
    runs: usize,
    acknowledge: bool,
    marker: bool,
    zero_and_side: bool,
) -> Vec<SnapshotItem> {
    // These are ordinary session requests, not a newly copied August
    // prefix. Keep the production copy-prefix seed refusal enabled.
    claude_request_money::e2::with_fixture_birth(1_785_542_400_000_000_000, || {
        let (dir, root, _) = claude_account_family_fixture(false);
        let support = dir.join("support");
        if marker {
            let path = dir.join(format!("{root}.jsonl"));
            let native = fs::read_to_string(&path).unwrap();
            let start = json!({"type":"attachment", "sessionId":root,
            "timestamp":"2026-08-02T06:59:59Z", "attachment":{
                "type":"credential_org", "organizationUuid":"11111111-1111-4111-8111-111111111111"}});
            fs::write(path, format!("{start}\n{native}")).unwrap();
        }
        let (mut api, mut trace) = e2_family_evidence(&root);
        if zero_and_side {
            let path = dir.join(format!("{root}.jsonl"));
            let zero = json!({"type":"assistant", "sessionId":root,
            "timestamp":"2026-08-02T07:00:06Z", "requestId":"req_zero",
            "message":{"id":"msg_zero", "model":"claude-haiku-4-5",
                "usage":{"input_tokens":0,"output_tokens":0}}});
            let native = fs::read_to_string(&path).unwrap();
            fs::write(path, format!("{native}{zero}\n")).unwrap();
            let mut side = complete_api_row(&root, "req_side", 7, 3, 2, 0);
            side.request_identity = Some(std::sync::Arc::new(
                serde_json::from_value(json!({
                    "identity_hash_scheme": "provider-sha256:v1", "disposition": "complete",
                    "account": {"origin": "log_record", "disposition": "complete",
                        "log_record_hash": e2_account()},
                    "organization": {"origin": "log_record", "disposition": "complete",
                        "log_record_hash": "1".repeat(64)}
                }))
                .unwrap(),
            ));
            e2_resign(&mut side);
            api.push(side);
            trace.push(complete_trace_row(&root, "req_side", ""));
        }
        for row in &mut api[2..4] {
            row.account_identifier_hash = Some("b".repeat(64).into());
            e2_resign(row);
        }
        for row in &mut api {
            if let Some((_, contradictory)) =
                no_account.iter().find(|(id, _)| *id == row.request_id)
            {
                row.account_identifier_hash = None;
                if *contradictory {
                    row.request_identity = Some(std::sync::Arc::new(
                        serde_json::from_value(json!({
                            "identity_hash_scheme": "provider-sha256:v1",
                            "disposition": "invalid",
                            "account": {"origin": "missing", "disposition": "invalid"},
                            "organization": {"origin": "missing", "disposition": "missing"}
                        }))
                        .unwrap(),
                    ));
                }
                e2_resign(row);
            }
        }
        api.retain(|row| !gaps.contains(&row.request_id.as_str()));
        e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
        e2_write_rows(
            &support,
            "local-otel/claude-code-trace-ownership",
            &root,
            &trace,
        );
        let mut accepted = claude_request_identity::AcceptedBuckets::for_test();
        let pages = (0..runs)
            .map(|_| {
                let (items, _, failed) = e2_page_with(
                    std::slice::from_ref(&dir),
                    &support,
                    &mut ScanIndex::default(),
                    Some(&accepted),
                );
                assert!(!failed);
                // req_5 belongs to the child stream and keeps its own account;
                // it cannot seed the parent's leading gaps or take the parent's B.
                let child = items
                    .iter()
                    .find(|item| item.source_session_id != root)
                    .unwrap();
                assert_eq!(
                    e2_source_counts(child),
                    BTreeMap::from([((Some(e2_account()), None), 1)])
                );
                if acknowledge {
                    for item in &items {
                        accepted.record(&serde_json::to_value(item).unwrap());
                    }
                }
                items
                    .into_iter()
                    .find(|item| item.source_session_id == root)
                    .unwrap()
            })
            .collect();
        fs::remove_dir_all(dir).unwrap();
        pages
    })
}

/// Requests per (login, account_source) over the hourly rows and parts.
fn e2_source_counts(item: &SnapshotItem) -> BTreeMap<(Option<String>, Option<AccountSource>), u64> {
    let source = |evidence_ref: Option<u16>| {
        evidence_ref.and_then(|at| item.request_evidence[usize::from(at)].account_source)
    };
    let mut counts = BTreeMap::new();
    for row in item
        .usage_buckets
        .iter()
        .flat_map(|bucket| &bucket.model_usage)
    {
        let shares = match &row.identity_parts {
            Some(parts) => parts
                .iter()
                .map(|part| {
                    (
                        &part.account_identifier_hash,
                        part.evidence_ref,
                        part.request_count,
                    )
                })
                .collect::<Vec<_>>(),
            None => vec![(
                &row.account_identifier_hash,
                row.evidence_ref,
                row.request_count,
            )],
        };
        for (login, evidence_ref, requests) in shares {
            *counts
                .entry((login.clone(), source(evidence_ref)))
                .or_default() += requests;
        }
    }
    counts
}

/// [money] A gap's share moves only between keys of its own item: forward to
/// the latest own account, backward to the first, each marked. Every request
/// is placed exactly once, including a zero-usage response and a
/// telemetry-only call, and totals are stable across an acknowledged re-run.
#[test]
fn e2_pipeline_carry_moves_gap_shares_and_keeps_totals() {
    use AccountSource::{CarriedBackward, CarriedForward};
    let a = Some(e2_account());
    let b = Some("b".repeat(64));
    // Independent reference: the same files with every own row present place
    // no carry, so their request and token totals do not depend on it.
    let tokens = |item: &SnapshotItem| {
        (
            item.request_count,
            item.input_tokens,
            item.output_tokens,
            item.cache_read_tokens,
            item.cache_creation_5m_tokens + item.cache_creation_1h_tokens,
        )
    };
    let reference = e2_carry_pages(&[], &[], 1, false, false, true);
    assert_eq!(e2_source_counts(&reference[0]).values().sum::<u64>(), 5);
    let reference = tokens(&reference[0]);
    for (gaps, expected) in [
        (
            &["req_2", "req_4"][..],
            vec![
                ((a.clone(), None), 2),
                ((a.clone(), Some(CarriedForward)), 1),
                ((b.clone(), None), 1),
                ((b.clone(), Some(CarriedForward)), 1),
            ],
        ),
        (
            &["req_1", "req_2", "req_4"][..],
            vec![
                ((a.clone(), None), 1),
                ((b.clone(), Some(CarriedBackward)), 2),
                ((b.clone(), None), 1),
                ((b.clone(), Some(CarriedForward)), 1),
            ],
        ),
    ] {
        let pages = e2_carry_pages(gaps, &[], 2, true, false, true);
        let [on, again] = &pages[..] else {
            unreachable!()
        };
        assert_eq!(
            e2_source_counts(on),
            BTreeMap::from_iter(expected),
            "{gaps:?}"
        );
        // req_3 is observed B inside the gap stream: carry cannot replace it.
        assert_eq!(e2_source_counts(on).get(&(b.clone(), None)), Some(&1));
        // Acknowledging the marked carry never strips the accepted account
        // or invokes the starting-binding fallback on the next body.
        assert_eq!(on.request_identity_refusals, 0);
        assert_eq!(again.request_identity_refusals, 0);
        assert_eq!(e2_source_counts(again), e2_source_counts(on));
        let totals = |item: &SnapshotItem| {
            (
                item.request_count,
                item.input_tokens,
                item.output_tokens,
                item.cache_creation_5m_tokens + item.cache_creation_1h_tokens,
                item.cost.clone(),
                e2_source_counts(item).values().sum::<u64>(),
            )
        };
        assert_eq!(totals(again), totals(on), "{gaps:?}: money never changes");
        assert_eq!(tokens(on), reference, "{gaps:?}: carry never moves usage");
        // Each supplied telemetry row reports 100 micro-USD: the own rows left
        // after the gaps plus the side call. Removed rows report no cost.
        let supplied = 4 - gaps.len() + 1;
        assert_eq!(
            on.cost
                .as_ref()
                .and_then(|cost| cost.total_cost_usd.as_deref()),
            Some(format!("0.{supplied:04}").as_str()),
            "{gaps:?}: reported cost"
        );
        assert_eq!(
            on.request_count, 5,
            "four non-zero responses plus the side call"
        );
        assert_eq!(
            e2_source_counts(on).values().sum::<u64>(),
            on.request_count,
            "{gaps:?}: every request is placed exactly once"
        );
    }
    // req_1's native marker and req_4's carried B share the same native row;
    // record stores {marker, None}. Its next body must retain carried B
    // without treating it as proof.
    let pages = e2_carry_pages(&["req_1", "req_4"], &[], 2, true, true, false);
    let [first, again] = &pages[..] else {
        unreachable!()
    };
    assert_eq!(e2_source_counts(first), e2_source_counts(again));
    assert_eq!(first.request_identity_refusals, 0);
    assert_eq!(again.request_identity_refusals, 0);
    assert_eq!(
        e2_source_counts(again).get(&(b.clone(), Some(CarriedForward))),
        Some(&1)
    );
    assert!(again
        .usage_buckets
        .iter()
        .flat_map(|bucket| &bucket.model_usage)
        .any(|row| row.identity_parts.as_ref().is_some_and(|parts| parts
            .iter()
            .any(|part| part.account_identifier_hash.is_none())
            && parts.iter().any(|part| part.account_identifier_hash == b))));
}

/// What telemetry the first requests have.
#[derive(Clone, Copy, Default, PartialEq)]
enum E2First {
    #[default]
    Missing,
    /// Their own, naming account A.
    Own,
    /// The first has a row that names no account, the second has none.
    NoLogin,
    /// The first has a row for account A without its trace, the second its
    /// own for the later account.
    Untraced,
}

/// What telemetry the last request has.
#[derive(Clone, Copy, Default, PartialEq)]
enum E2Last {
    #[default]
    Own,
    /// None. It shares a usage row with a first request.
    Missing,
    /// It contradicts itself.
    Contradictory,
    /// It names the later account without an organization.
    NoOrganization,
}

/// A session whose later requests name the account `later`, scanned once per
/// entry of `records`. The first request is in an hour of its own.
#[derive(Clone, Copy, Default)]
struct E2DesktopCase<'a> {
    /// The disposition of a Desktop record naming account A, or no record.
    records: &'a [Option<&'static str>],
    later: &'a str,
    first: E2First,
    /// A second file holds the same session id.
    twin: bool,
    /// The session is bound to account A on this Mac.
    saved: bool,
    last: E2Last,
    /// The first request's id comes again in a later response.
    repeated: bool,
}

fn e2_desktop_pages(case: E2DesktopCase<'_>) -> Vec<SnapshotItem> {
    let E2DesktopCase {
        records,
        later,
        first,
        twin,
        saved,
        last,
        repeated,
    } = case;
    claude_request_money::e2::with_fixture_birth(1_785_542_400_000_000_000, || {
        let (dir, root, _) = claude_account_family_fixture(false);
        let support = dir.join("support");
        let path = dir.join(format!("{root}.jsonl"));
        let native = fs::read_to_string(&path).unwrap();
        let again = native
            .lines()
            .next()
            .unwrap()
            .replace("07:00:00Z", "07:00:09Z");
        let mut lines = native.replacen("2026-08-02T07:00:00Z", "2026-08-02T06:00:00Z", 1);
        if repeated {
            let line = again.replace("\"message\":{", "\"message\":{\"id\":\"msg_again\",");
            assert_ne!(line, again);
            lines.push_str(&format!("{line}\n"));
        }
        fs::write(&path, lines).unwrap();
        if twin {
            let other = dir.join("other");
            fs::create_dir(&other).unwrap();
            fs::write(
                other.join(format!("{root}.jsonl")),
                format!("{native}{}\n", again.replace("req_1", "req_6")),
            )
            .unwrap();
        }
        let (mut api, mut trace) = e2_family_evidence(&root);
        let later_from = if first == E2First::Untraced { 1 } else { 2 };
        for (n, row) in api[..4].iter_mut().enumerate().skip(later_from) {
            row.account_identifier_hash = Some(later.into());
            let disposition = if last == E2Last::Contradictory && n == 3 {
                "conflict"
            } else {
                "complete"
            };
            row.request_identity = Some(std::sync::Arc::new(
                serde_json::from_value(json!({
                    "identity_hash_scheme": "provider-sha256:v1", "disposition": disposition,
                    "account": {"origin": "log_record", "disposition": disposition,
                        "log_record_hash": later},
                    "organization": {"origin": "log_record", "disposition": "complete",
                        "log_record_hash": "d".repeat(64)}
                }))
                .unwrap(),
            ));
            if last == E2Last::NoOrganization && n == 3 {
                row.request_identity = None;
            }
            e2_resign(row);
        }
        match first {
            E2First::Missing => drop(api.drain(..2)),
            E2First::Own => {}
            E2First::NoLogin => {
                api[0].account_identifier_hash = None;
                e2_resign(&mut api[0]);
                api.remove(1);
            }
            E2First::Untraced => drop(trace.remove(0)),
        }
        if last == E2Last::Missing {
            api.retain(|row| row.request_id != "req_4");
        }
        e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
        e2_write_rows(
            &support,
            "local-otel/claude-code-trace-ownership",
            &root,
            &trace,
        );
        let mut accepted = claude_request_identity::AcceptedBuckets::for_test();
        let pages = records
            .iter()
            .map(|disposition| {
                let mut index = ScanIndex::default();
                if saved {
                    index.session_account_bindings.insert(
                        sha256_hex(&["session_owner:v1", "e2-identity-machine", &root]),
                        SessionAccountBinding {
                            account_identifier_hash: e2_account(),
                            workspace_identifier_hash: None,
                        },
                    );
                }
                let (items, _, failed) = e2_page_prepared(
                    std::slice::from_ref(&dir),
                    &support,
                    &mut index,
                    Some(&accepted),
                    |items| {
                        let files = items
                            .iter_mut()
                            .filter(|item| item.source_session_id == root)
                            .map(|item| {
                                item.session_account_evidence =
                                    disposition.map(|disposition| SessionAccountEvidence {
                                        provider: "anthropic",
                                        account_identifier_hash: Some(e2_account()),
                                        provider_workspace_hash: Some("d".repeat(64)),
                                        identity_hash_scheme: "provider-sha256:v1",
                                        evidence_source: "claude_desktop_original:v1",
                                        identity_disposition: Some(disposition),
                                        source_created_at: Some("2026-08-02T05:59:00Z".into()),
                                    });
                            })
                            .count();
                        assert_eq!(files, 1 + usize::from(twin));
                    },
                );
                assert!(!failed);
                for item in &items {
                    accepted.record(&serde_json::to_value(item).unwrap());
                }
                items
                    .into_iter()
                    .find(|item| item.source_session_id == root)
                    .unwrap()
            })
            .collect();
        fs::remove_dir_all(dir).unwrap();
        pages
    })
}

fn e2_record_disposition(item: &SnapshotItem) -> Option<&'static str> {
    item.session_account_evidence
        .as_ref()
        .and_then(|record| record.identity_disposition)
}

/// The upload body without the Desktop record and the hash over it.
fn e2_body_without_record(item: &SnapshotItem) -> Value {
    let mut body = serde_json::to_value(item).unwrap();
    let fields = body.as_object_mut().unwrap();
    fields.remove("session_account_evidence");
    fields.remove("snapshot_fingerprint");
    body
}

/// [money] The first requests of a Claude Desktop session use the account in
/// the Desktop record, with and without an account saved for the session, and
/// the record stays complete. Usage and cost do not change.
#[test]
fn e2_pipeline_first_requests_use_the_desktop_record() {
    let (a, b) = (e2_account(), "b".repeat(64));
    let without = e2_desktop_pages(E2DesktopCase {
        records: &[None],
        later: &b,
        ..Default::default()
    })
    .remove(0);
    let usage = |item: &SnapshotItem| {
        (
            item.request_count,
            item.input_tokens,
            item.output_tokens,
            item.cache_read_tokens,
            item.cost.clone(),
        )
    };
    for saved in [false, true] {
        let pages = e2_desktop_pages(E2DesktopCase {
            records: &[Some("complete"); 2],
            later: &b,
            saved,
            ..Default::default()
        });
        for item in &pages {
            assert_eq!(
                e2_source_counts(item),
                BTreeMap::from([((Some(a.clone()), None), 2), ((Some(b.clone()), None), 2)]),
                "saved={saved}"
            );
            assert_eq!(e2_record_disposition(item), Some("complete"));
            assert_eq!(item.request_identity_refusals, 0);
            assert_eq!(usage(item), usage(&without), "saved={saved}");
        }
    }
}

/// [money] The Desktop record changes nothing else in the body when no later
/// request names another account, when the session does not begin with requests
/// without telemetry, when the record is a conflict already, when a request's
/// telemetry contradicts itself or names no organization, when a request id
/// repeats, and when two files hold the session.
#[test]
fn e2_pipeline_desktop_record_leaves_other_sessions_unchanged() {
    use AccountSource::CarriedBackward;
    let (a, b) = (e2_account(), "b".repeat(64));
    let base = E2DesktopCase {
        later: &b,
        ..Default::default()
    };
    let own = |first| E2DesktopCase { first, ..base };
    let untraced = E2DesktopCase {
        saved: true,
        ..own(E2First::Untraced)
    };
    let ends = |last| E2DesktopCase { last, ..base };
    let repeated = E2DesktopCase {
        repeated: true,
        ..base
    };
    let twin = E2DesktopCase { twin: true, ..base };
    let same = E2DesktopCase { later: &a, ..base };
    for (name, record, case, sent, carried) in [
        ("one account", "complete", same, "complete", true),
        (
            "own telemetry",
            "complete",
            own(E2First::Own),
            "conflict",
            false,
        ),
        (
            "no account",
            "complete",
            own(E2First::NoLogin),
            "conflict",
            true,
        ),
        ("no trace", "complete", untraced, "conflict", false),
        ("two session ids", "conflict", base, "conflict", true),
        (
            "contradiction",
            "complete",
            ends(E2Last::Contradictory),
            "conflict",
            true,
        ),
        (
            "no organization",
            "complete",
            ends(E2Last::NoOrganization),
            "conflict",
            true,
        ),
        ("repeated id", "complete", repeated, "conflict", true),
        ("two files", "complete", twin, "conflict", true),
    ] {
        let pages = e2_desktop_pages(E2DesktopCase {
            records: &[None, Some(record)],
            ..case
        });
        let [without, with] = &pages[..] else {
            unreachable!()
        };
        assert_eq!(
            e2_body_without_record(with),
            e2_body_without_record(without),
            "{name}"
        );
        assert_eq!(e2_record_disposition(with), Some(sent), "{name}");
        assert_eq!(
            e2_source_counts(with)
                .contains_key(&(Some(case.later.to_owned()), Some(CarriedBackward))),
            carried,
            "{name}"
        );
    }
}

/// [money] A session already accepted without the Desktop record moves its
/// first requests to the record's account at its next upload. A later request
/// without telemetry in the same usage row keeps the later account. Usage and
/// cost do not change, and the upload after that is byte for byte the same.
#[test]
fn e2_pipeline_accepted_first_requests_move_to_the_desktop_record() {
    use AccountSource::{CarriedBackward, CarriedForward};
    let (a, b) = (e2_account(), "b".repeat(64));
    for last in [E2Last::Own, E2Last::Missing] {
        let later_gap = last == E2Last::Missing;
        let pages = e2_desktop_pages(E2DesktopCase {
            records: &[None, Some("complete"), Some("complete")],
            later: &b,
            last,
            ..Default::default()
        });
        let [first, next, again] = &pages[..] else {
            unreachable!()
        };
        let counts = |start| {
            let mut counts = BTreeMap::from([(start, 2), ((Some(b.clone()), None), 2)]);
            if later_gap {
                counts.insert((Some(b.clone()), None), 1);
                counts.insert((Some(b.clone()), Some(CarriedForward)), 1);
            }
            counts
        };
        assert_eq!(
            e2_source_counts(first),
            counts((Some(b.clone()), Some(CarriedBackward))),
            "later_gap={later_gap}"
        );
        assert_eq!(
            e2_source_counts(next),
            counts((Some(a.clone()), None)),
            "later_gap={later_gap}"
        );
        assert_eq!(next.request_identity_refusals, 0);
        assert_eq!(e2_record_disposition(next), Some("complete"));
        assert_eq!(
            (
                next.request_count,
                next.input_tokens,
                next.output_tokens,
                &next.cost
            ),
            (
                first.request_count,
                first.input_tokens,
                first.output_tokens,
                &first.cost
            ),
            "later_gap={later_gap}"
        );
        assert_eq!(
            serde_json::to_value(again).unwrap(),
            serde_json::to_value(next).unwrap(),
            "later_gap={later_gap}"
        );
    }
}

/// [behaviour] A telemetry row naming no account blocks the carry: it stays
/// Unknown; the next own account seeds again.
#[test]
fn e2_pipeline_no_account_row_blocks_the_carry() {
    for contradictory in [false, true] {
        // req_3 is a gap AFTER the invalid row; neither it nor req_2 may
        // inherit A. req_4's own B restarts the stream.
        let pages = e2_carry_pages(
            &["req_3"],
            &[("req_2", contradictory)],
            1,
            false,
            false,
            false,
        );
        let [on] = &pages[..] else { unreachable!() };
        assert_eq!(
            e2_source_counts(on),
            BTreeMap::from([
                ((None, None), 2),
                ((Some(e2_account()), None), 1),
                ((Some("b".repeat(64)), None), 1),
            ])
        );
        // A first invalid row also blocks a pre-existing marker. There is
        // no later own root account; the child's A cannot seed the root.
        let pages = e2_carry_pages(
            &["req_2", "req_3", "req_4"],
            &[("req_1", contradictory)],
            1,
            false,
            true,
            false,
        );
        let [on] = &pages[..] else { unreachable!() };
        assert_eq!(e2_source_counts(on), BTreeMap::from([((None, None), 4)]));
        assert!(
            on.request_evidence.is_empty(),
            "old org marker cannot cross invalid telemetry"
        );
    }
}

/// [money] Own-key overflow and carried-twin exhaustion of the item's key cap
/// stay held before any strip: never refused, usage and known identity kept,
/// nothing uploadable.
#[test]
fn e2_pipeline_exact_telemetry_over_cap_refuses_upstream_lost_proof() {
    let dir = temp_dir("e2-identity-telemetry-cap");
    let root = "1449b91b-f36e-4cbc-a5bb-50fc66430ba5";
    let support = dir.join("support");
    let mut lines = String::new();
    let mut api = Vec::new();
    let mut trace = Vec::new();
    // One more own login than an item may carry.
    for n in 1..=33 {
        let request = format!("req_{n}");
        lines.push_str(&format!("{}\n", json!({
            "timestamp": format!("2026-08-02T07:00:{n:02}Z"), "type": "assistant",
            "sessionId": root, "requestId": request,
            "message": {"id": format!("msg_{n}"), "model": "claude-haiku-4-5", "usage": {"input_tokens": 10, "output_tokens": 10}}
        })));
        let mut row = complete_api_row(root, &request, n, 10, 10, 0);
        row.account_identifier_hash = Some(format!("{n:064x}").into());
        e2_resign(&mut row);
        api.push(row);
        trace.push(complete_trace_row(root, &request, ""));
    }
    fs::write(dir.join(format!("{root}.jsonl")), lines).unwrap();
    e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, root, &api);
    e2_write_rows(
        &support,
        "local-otel/claude-code-trace-ownership",
        root,
        &trace,
    );
    // The 33-request fixture reaches the cap through a forward twin, a
    // backward twin, and a twin occupying a later own key's slot. No raised
    // byte limit is required for provenance to remain owed.
    // All 33 own logins: one key over the cap, held like the carried twins.
    for gaps in [vec![], vec![1], vec![33], (2..=32).step_by(2).collect()] {
        let own = api
            .iter()
            .filter(|row| !gaps.iter().any(|n| row.request_id == format!("req_{n}")))
            .cloned()
            .collect::<Vec<_>>();
        e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, root, &own);
        claude_request_money::e2::with_fixture_birth(1_785_542_400_000_000_000, || {
            let accepted = claude_request_identity::AcceptedBuckets::for_test();
            let (on, disposition, failed) = e2_page_with(
                std::slice::from_ref(&dir),
                &support,
                &mut ScanIndex::default(),
                Some(&accepted),
            );
            assert!(!failed);
            assert_eq!(on.len(), 1);
            assert_eq!(
                disposition.quarantined_entity_count(),
                1,
                "{gaps:?}: item Held"
            );
            assert!(disposition.quarantined_source_session_ids.contains(root));
            assert_eq!(on[0].request_count, 33);
            assert_eq!(
                (on[0].input_tokens, on[0].output_tokens),
                (330, 330),
                "{gaps:?}: usage conserved while Held"
            );
            // Each own row still supplied reports 100 micro-USD.
            let supplied = 33 - gaps.len();
            assert_eq!(
                on[0]
                    .cost
                    .as_ref()
                    .and_then(|cost| cost.total_cost_usd.as_deref()),
                Some(format!("0.{supplied:04}").as_str()),
                "{gaps:?}: reported cost kept while Held"
            );
            assert_eq!(on[0].request_identity_refusals, 0, "HOLD never strips");
            assert!(
                e2_source_counts(&on[0])
                    .keys()
                    .any(|(account, _)| account.is_some()),
                "known identity is retained while the item is owed"
            );
            let mut uploadable = on;
            disposition.retain_uploadable(&mut uploadable);
            assert!(
                uploadable.is_empty(),
                "no held revision can upload or settle"
            );
        });
    }
    fs::remove_dir_all(dir).unwrap();
}

/// The real evidence stage with the gate on, returning its evidence counters.
fn e2_page_with_stats(
    dir: &Path,
    support: &Path,
) -> (
    Vec<SnapshotItem>,
    ClaudeUsageAuthorityDisposition,
    crate::snapshot_sync::ClaudeLocalEvidenceStats,
) {
    {
        let mut index = ScanIndex::default();
        let mut scan = scan_source_roots_with_test_limit(
            SnapshotSource::ClaudeCode,
            &[dir.to_path_buf()],
            &mut index,
            "2026-08-02T07:10:00Z",
            7,
            100,
        )
        .unwrap();
        claude_request_identity::retain_root_accounts(
            &mut scan.snapshots,
            &index,
            "e2-identity-machine",
        );
        let (disposition, stats) = crate::snapshot_sync::apply_claude_local_evidence_to_scan(
            support, &mut scan, &mut index,
        );
        (scan.snapshots, disposition, stats)
    }
}

/// A discard defers the whole family: its items stay on the page withheld
/// and held, so the production upload filter sends nothing of it.
fn e2_assert_family_deferred(
    items: &[SnapshotItem],
    disposition: &ClaudeUsageAuthorityDisposition,
) {
    assert_eq!(
        items.len(),
        2,
        "root and child stay on the page for the hold"
    );
    for item in items {
        assert!(
            !e2_is_literal(item),
            "no body is emitted for a deferred item"
        );
        assert!(
            disposition
                .quarantined_source_session_ids
                .contains(&item.source_session_id),
            "the deferred item is held"
        );
    }
    let mut uploadable = items.to_vec();
    disposition.retain_uploadable(&mut uploadable);
    assert!(
        uploadable.is_empty(),
        "nothing of the family uploads this page"
    );
}

/// A strict trace read dropped because the sidecar grew mid-read leaves every
/// request of the family unbound (no login), never bound to the other login.
#[test]
fn e2_pipeline_discarded_trace_read_leaves_requests_unbound_never_another_account() {
    for discard in [false, true] {
        let (dir, root, _) = claude_account_family_fixture(false);
        let support = dir.join("support");
        let (mut api, trace) = e2_family_evidence(&root);
        api[4].account_identifier_hash = Some("b".repeat(64).into());
        e2_resign(&mut api[4]);
        e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
        e2_write_rows(
            &support,
            "local-otel/claude-code-trace-ownership",
            &root,
            &trace,
        );
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        if discard {
            let expected = support
                .join("local-otel/claude-code-trace-ownership")
                .join(format!("{:x}.jsonl", Sha256::digest(root.as_bytes())));
            let extra = serde_json::to_string(&complete_trace_row(&root, "req_6", "")).unwrap();
            let fired = fired.clone();
            crate::claude_local_otel::before_next_trace_read_for_test(move |path| {
                assert_eq!(path, expected, "the family root's strict trace read");
                // A concurrent exporter appends one more valid row.
                fs::OpenOptions::new()
                    .append(true)
                    .open(path)
                    .unwrap()
                    .write_all(format!("{extra}\n").as_bytes())
                    .unwrap();
                fired.set(true);
            });
        }
        let (items, disposition, stats) = e2_page_with_stats(&dir, &support);
        assert_eq!(fired.get(), discard, "discard={discard}");
        assert_eq!(items.len(), 2);
        if discard {
            // Deferred, not sent untagged: no other account can receive it.
            e2_assert_family_deferred(&items, &disposition);
            assert_eq!(stats.trace_discard_deferred_items, 2);
        } else {
            assert_eq!(stats.trace_discard_deferred_items, 0);
        }
        for item in items.iter().filter(|_| !discard) {
            let (login, requests) = if item.source_session_id == root {
                ("a", 4)
            } else {
                ("b", 1)
            };
            // Only this item's own login.
            let allowed = Some(login.repeat(64));
            for row in e2_rows(item) {
                assert!(
                    row.account_identifier_hash.is_none() || row.account_identifier_hash == allowed,
                    "never another item's account"
                );
            }
            let expected = BTreeMap::from([(allowed, requests)]);
            assert_eq!(e2_login_counts(item), expected);
        }
        if discard {
            assert_eq!(stats.trace_incomplete_root_count, 1);
            assert_eq!(
                stats.trace_rows_discarded,
                crate::claude_local_otel::ClaudeTraceRowsDiscarded {
                    cap: 1,
                    cap_rows: 5,
                    ..Default::default()
                }
            );
            let line = serde_json::to_value(&stats).unwrap();
            assert_eq!(line["trace_rows_discarded"]["cap"], 1);
            assert_eq!(line["trace_rows_discarded"]["generation"], 0);
            assert_eq!(line["trace_discard_deferred_items"], 2);
        } else {
            assert_eq!(stats.trace_incomplete_root_count, 0);
            assert!(stats.trace_rows_discarded.is_empty());
            let line = serde_json::to_value(&stats).unwrap();
            assert!(line.get("trace_rows_discarded").is_none());
            assert!(line.get("trace_discard_deferred_items").is_none());
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

/// Retained creator A, complete own telemetry B, and permitted history custody.
/// Scan and evidence application are production stages; only custody is seeded.
fn e2_bound_trace_page(
    dir: &Path,
    support: &Path,
    root: &str,
    index: &mut ScanIndex,
    unhealthy: bool,
    accepted: Option<&claude_request_identity::AcceptedBuckets>,
) -> (
    Vec<SnapshotItem>,
    ClaudeUsageAuthorityDisposition,
    crate::snapshot_sync::ClaudeLocalEvidenceStats,
) {
    {
        // Sidecar changes must select the root and child even when their
        // transcript bytes are unchanged (notably malformed -> clean).
        let mut scan = scan_source_roots_with_test_limit_and_claude_support(
            &[dir.to_path_buf()],
            index,
            "2026-08-02T07:10:00Z",
            7,
            100,
            support,
        )
        .unwrap();
        claude_request_identity::retain_root_accounts(
            &mut scan.snapshots,
            index,
            "e2-identity-machine",
        );
        let previous = claude_history_upgrade::HeldUploadTuple {
            last_snapshot_fingerprint: Some("owed-snapshot".into()),
            last_upload_body_witness: Some("owed-witness".into()),
            file_snapshot_fingerprints: Some(BTreeSet::from(["owed-member".into()])),
            confirmed_empty: false,
            committed: None,
        };
        index.claude_history_emission.files.clear();
        for item in &scan.snapshots {
            let path = if item.source_session_id == root {
                dir.join(format!("{root}.jsonl"))
            } else {
                dir.join(root)
                    .join("subagents")
                    .join(format!("agent-{E2_CHILD}.jsonl"))
            };
            index.claude_history_emission.files.insert(
                item.source_file_fingerprint.clone().unwrap(),
                claude_history_upgrade::GatedHistory {
                    index_key: local_index_key(&path),
                    permitted: true,
                    previous: Some(previous.clone()),
                    ..Default::default()
                },
            );
        }
        assert_eq!(index.claude_history_emission.files.len(), 2);
        let (disposition, stats) =
            crate::snapshot_sync::apply_claude_local_evidence_to_scan_with_accepted_for_test(
                support, &mut scan, index, accepted,
            );
        for gated in index.claude_history_emission.files.values() {
            assert!(gated.permitted, "owed permission is retained");
            assert_eq!(gated.previous.as_ref(), Some(&previous), "custody is kept");
            assert_eq!(
                gated.held,
                unhealthy.then_some(HistoryHold::TelemetryUnread),
                "root and child history use the existing hold"
            );
        }
        assert_eq!(
            index.session_account_bindings
                [&sha256_hex(&["session_owner:v1", "e2-identity-machine", root])]
                .account_identifier_hash,
            e2_account(),
            "the durable creator binding A is untouched"
        );
        (scan.snapshots, disposition, stats)
    }
}

fn e2_bound_trace_assert_logins(
    items: &[SnapshotItem],
    root: &str,
    root_login: Option<String>,
    child_login: Option<String>,
) {
    assert_eq!(items.len(), 2, "root and child both emit");
    for item in items {
        let login = if item.source_session_id == root {
            root_login.clone()
        } else {
            child_login.clone()
        };
        let requests = if item.source_session_id == root { 4 } else { 1 };
        assert!(e2_is_literal(item));
        assert_eq!(item.request_count, requests);
        assert_eq!(
            e2_login_counts(item),
            BTreeMap::from([(login.clone(), requests)]),
            "every request share, including child inheritance"
        );
        for row in e2_rows(item) {
            assert_eq!(row.account_identifier_hash, login);
            if let Some(parts) = &row.identity_parts {
                for part in parts {
                    assert_eq!(part.account_identifier_hash, login, "identity_parts");
                }
            }
        }
    }
}

fn e2_bound_trace_totals(items: &[SnapshotItem]) -> BTreeMap<String, serde_json::Value> {
    items
        .iter()
        .map(|item| {
            (
                item.source_session_id.clone(),
                json!({
                    "requests": item.request_count,
                    "input": item.input_tokens, "output": item.output_tokens,
                    "cache_read": item.cache_read_tokens,
                    "cache_5m": item.cache_creation_5m_tokens,
                    "cache_1h": item.cache_creation_1h_tokens,
                    "reasoning": item.reasoning_output_tokens,
                    "unattributed": item.unattributed_total_tokens,
                    "cost": item.cost,
                }),
            )
        })
        .collect()
}

/// Mark transcript lines API-key billed: `external` marks root and child,
/// `mixed` only the root's req_3 and req_4. Either way the item leaves final
/// identity grouping and keeps the emission's uniform row account.
fn e2_set_billing(dir: &Path, root: &str, billing: &str) {
    if billing == "subscription" {
        return;
    }
    for path in [
        dir.join(format!("{root}.jsonl")),
        dir.join(root)
            .join("subagents")
            .join(format!("agent-{E2_CHILD}.jsonl")),
    ] {
        let lines = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| {
                let mut row: serde_json::Value = serde_json::from_str(line).unwrap();
                if billing == "external"
                    || matches!(row["requestId"].as_str(), Some("req_3" | "req_4"))
                {
                    row["auth_mode"] = json!("api_key");
                }
                format!("{row}\n")
            })
            .collect::<String>();
        fs::write(path, lines).unwrap();
    }
}

/// Rows of `item`'s buckets that carry at least one tagged share.
fn e2_tagged_bucket_rows(item: &SnapshotItem) -> u64 {
    item.usage_buckets
        .iter()
        .flat_map(|bucket| &bucket.model_usage)
        .filter(|row| match &row.identity_parts {
            Some(parts) => parts
                .iter()
                .any(|part| part.account_identifier_hash.is_some()),
            None => row.account_identifier_hash.is_some(),
        })
        .count() as u64
}

/// Bound A, own B (child C when `split_logins`), then one unhealthy page and
/// one clean page. `mode` is a discard (`cap`, `generation`) or another
/// unhealthy read (`malformed`, `unreadable`, `oversized` at open, or
/// `incomplete`: the trace member is missing). No unhealthy request
/// takes an account; a discard also withholds the family.
/// `billing`: `subscription`, `external` or `mixed` (see `e2_set_billing`).
/// `accepted_ledger`: the clean page's bodies enter the accepted-identity
/// ledger exactly as a stored ACK records them, and every later page reads it.
/// `listed`: the family is on the re-emission list (no `e2` fold).
fn e2_bound_trace_case(
    mode: &str,
    split_logins: bool,
    billing: &str,
    accepted_ledger: bool,
    listed: bool,
) {
    let (dir, root, _) = claude_account_family_fixture(false);
    e2_set_billing(&dir, &root, billing);
    let support = dir.join("support");
    let (mut api, trace) = e2_family_evidence(&root);
    // Own login B, except the mixed arm: own A == the bound owner, which main
    // uploads unless the unhealthy trace requires clearing the account.
    let own = if billing == "mixed" { "a" } else { "b" };
    for row in &mut api {
        row.account_identifier_hash = Some(own.repeat(64).into());
        e2_resign(row);
    }
    if split_logins {
        api[4].account_identifier_hash = Some("c".repeat(64).into());
        e2_resign(&mut api[4]);
    }
    e2_write_rows(&support, crate::claude_local_otel::STORE_DIR, &root, &api);
    e2_write_rows(
        &support,
        "local-otel/claude-code-trace-ownership",
        &root,
        &trace,
    );
    let path = support
        .join("local-otel/claude-code-trace-ownership")
        .join(format!("{:x}.jsonl", Sha256::digest(root.as_bytes())));
    if listed {
        let list =
            crate::snapshots::claude_reemission_exclusions::ReemissionExclusions::path(&support);
        fs::create_dir_all(list.parent().unwrap()).unwrap();
        fs::write(list, format!("{:x}\n", Sha256::digest(root.as_bytes()))).unwrap();
    }
    // Only the durable creator binding A (and the real list) carries over.
    let bound_index = || {
        let mut index = ScanIndex::default();
        index.session_account_bindings.insert(
            sha256_hex(&["session_owner:v1", "e2-identity-machine", &root]),
            SessionAccountBinding {
                account_identifier_hash: e2_account(),
                workspace_identifier_hash: None,
            },
        );
        index.load_claude_reemission_exclusions(&support);
        index
    };
    let discarded = matches!(mode, "cap" | "generation");
    let mut index = bound_index();
    let (clean, _, stats) = e2_bound_trace_page(&dir, &support, &root, &mut index, false, None);
    let b = Some(own.repeat(64));
    let child_login = Some(if split_logins { "c" } else { own }.repeat(64));
    if listed {
        assert!(
            clean.iter().all(|item| item.claude_money.is_none()),
            "listed: no E2 fold"
        );
    } else {
        e2_bound_trace_assert_logins(&clean, &root, b.clone(), child_login.clone());
    }
    let mut accepted = claude_request_identity::AcceptedBuckets::for_test();
    // Refusals each item owes once its accepted shares change: one per row.
    let mut refusals = BTreeMap::<String, u64>::new();
    if accepted_ledger {
        // The same ledger write `record_cache_state` makes for a stored ACK.
        for item in &clean {
            accepted.record(&serde_json::to_value(item).unwrap());
            if accepted.get(&item.source_session_id).is_some() {
                refusals.insert(item.source_session_id.clone(), e2_tagged_bucket_rows(item));
            }
        }
        assert!(
            refusals.values().any(|rows| *rows > 0),
            "a tagged body was accepted: {refusals:?}"
        );
    }
    let accepted = accepted_ledger.then_some(&accepted);
    if billing != "subscription" {
        let root_item = clean
            .iter()
            .find(|item| item.source_session_id == root)
            .unwrap();
        assert!(
            e2_rows(root_item).any(|row| !claude_request_accounts::local_subscription(row)),
            "this arm bypasses contract-5 identity grouping"
        );
    }
    assert_eq!(stats.trace_discard_deferred_items, 0);
    let line = serde_json::to_value(&stats).unwrap();
    assert!(
        line.get("trace_discard_deferred_items").is_none(),
        "absent while zero"
    );
    let totals = e2_bound_trace_totals(&clean);
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    match mode {
        "malformed" => {
            fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"malformed\n")
                .unwrap();
            // Stable malformed input is truly unhealthy, even with all valid
            // rows retained.
            let report = crate::claude_local_otel::load_claude_trace_ownership_evidence(
                &support,
                [root.clone()],
            );
            assert_eq!(report.malformed_lines, 1);
            assert!(
                !report.is_complete(),
                "the case must take the unhealthy path"
            );
            assert_eq!(report.evidence[&root], trace);
            assert!(report.rows_discarded.is_empty());
        }
        "unreadable" => {
            fs::remove_file(&path).unwrap();
            fs::create_dir_all(&path).unwrap();
        }
        // The API sidecar stays: a missing pair member is failed evidence.
        "incomplete" => fs::remove_file(&path).unwrap(),
        // Sparse NUL padding is malformed evidence; size alone no longer
        // refuses pairing or the strict read.
        "oversized" => fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap(),
        "cap" | "generation" => {
            let expected = path.clone();
            let duplicate = serde_json::to_string(&trace[0]).unwrap();
            let fired = fired.clone();
            let generation = mode == "generation";
            crate::claude_local_otel::before_next_trace_read_for_test(move |path| {
                assert_eq!(path, expected);
                if generation {
                    let replacement = path.with_extension("replacement");
                    fs::copy(path, &replacement).unwrap();
                    fs::rename(replacement, path).unwrap();
                } else {
                    fs::OpenOptions::new()
                        .append(true)
                        .open(path)
                        .unwrap()
                        .write_all(format!("{duplicate}\n").as_bytes())
                        .unwrap();
                }
                fired.set(true);
            });
        }
        other => panic!("unknown mode {other}"),
    }
    // A family the page did not withhold is selected again only by a fresh
    // index: the scanner's own change detection is not under test here.
    if !discarded {
        index = bound_index();
    }
    let (items, disposition, stats) =
        e2_bound_trace_page(&dir, &support, &root, &mut index, true, accepted);
    assert_eq!(fired.get(), discarded);
    assert_eq!(
        stats.trace_incomplete_root_count,
        usize::from(discarded || matches!(mode, "malformed" | "oversized")),
        "only unreadable and incomplete pairs skip the strict read"
    );
    // The production account owner after this page: a body with no login on
    // the session bound to A is held unless this scan admitted it.
    let mut bound = items.clone();
    let held = index.bind_session_accounts_with_mixed(
        SnapshotSource::ClaudeCode,
        "e2-identity-machine",
        &mut bound,
        &[],
        (&[], &mut [0; 9]),
        &disposition.mixed_uploads,
    );
    if discarded {
        // Deferred: no revision replaces the accepted body, so the server
        // keeps its tags and no other account (A or None) receives this hour.
        e2_assert_family_deferred(&items, &disposition);
        if billing != "subscription" {
            // Only the root is bound (to A).
            assert_eq!(
                held,
                BTreeSet::from([root.clone()]),
                "the discard keeps main's account hold"
            );
        }
        assert_eq!(stats.trace_discard_deferred_items, 2);
        let line = serde_json::to_value(&stats).unwrap();
        assert_eq!(line["trace_discard_deferred_items"], 2);
        assert_eq!(stats.trace_rows_discarded.cap, u64::from(mode == "cap"));
        assert_eq!(
            stats.trace_rows_discarded.generation,
            u64::from(mode == "generation")
        );
    } else {
        // Never A, never B/C: every request share is Unknown, uploaded now.
        e2_bound_trace_assert_logins(&items, &root, None, None);
        if billing == "mixed" {
            // The cleared owner login A is not
            // held; the body uploads Unknown on this page.
            assert!(held.is_empty(), "0 holds: {held:?}");
            e2_bound_trace_assert_logins(&bound, &root, None, None);
        } else if billing == "external" {
            // Main's hold for a login other than A (B) stays.
            assert_eq!(held, BTreeSet::from([root.clone()]), "main's B != A hold");
        }
        assert_eq!(
            disposition.quarantined_entity_count(),
            0,
            "Unknown, not deferred"
        );
        assert_eq!(stats.trace_discard_deferred_items, 0);
        assert!(
            stats.trace_rows_discarded.is_empty(),
            "{mode} is not a discard"
        );
        if mode == "malformed" {
            // The same paired read: money is unchanged, only the account moves.
            assert_eq!(
                e2_bound_trace_totals(&items),
                totals,
                "per-session money is unchanged"
            );
        }
        for item in &items {
            assert_eq!(item.telemetry_owned_complete, Some(false));
            // One refusal per changed accepted row. A row never accepted gets no refusal.
            assert_eq!(
                item.request_identity_refusals,
                refusals.get(&item.source_session_id).copied().unwrap_or(0),
                "{}",
                item.source_session_id
            );
        }
    }
    // The sidecar reads clean again: the family's own proof returns.
    if mode == "unreadable" {
        fs::remove_dir(&path).unwrap();
    }
    e2_write_rows(
        &support,
        "local-otel/claude-code-trace-ownership",
        &root,
        &trace,
    );
    if !discarded {
        index = bound_index();
    }
    let (recovered, _, stats) =
        e2_bound_trace_page(&dir, &support, &root, &mut index, false, accepted);
    if listed {
        // The accepted tags are kept, nothing is refused.
        for item in &recovered {
            let logins = e2_login_counts(item);
            assert!(
                logins
                    .keys()
                    .all(|login| login.is_some() && *login != Some(e2_account())),
                "{logins:?}"
            );
            assert_eq!(item.request_identity_refusals, 0);
        }
    } else {
        e2_bound_trace_assert_logins(&recovered, &root, b, child_login);
        assert!(recovered
            .iter()
            .all(|item| item.request_identity_refusals == 0));
    }
    assert_eq!(
        e2_bound_trace_totals(&recovered),
        totals,
        "no usage is dropped"
    );
    assert_eq!(stats.trace_discard_deferred_items, 0);
    assert!(stats.trace_rows_discarded.is_empty());
    fs::remove_dir_all(dir).unwrap();
}

/// [money] A discarded trace withholds attribution to every account.
#[test]
fn e2_pipeline_bound_a_own_b_cap_discard_has_no_fallback_then_recovers() {
    e2_bound_trace_case("cap", false, "subscription", false, false);
}

/// [money] A replaced trace is a discard too.
#[cfg(unix)]
#[test]
fn e2_pipeline_bound_a_own_b_generation_discard_has_no_fallback_then_recovers() {
    e2_bound_trace_case("generation", false, "subscription", false, false);
}

/// [money] Uniform B on a malformed trace is Unknown until a clean read,
/// never B through the request-census shortcut.
/// Covers the no-fallback path when trace ownership cannot be verified.
#[test]
fn e2_pipeline_bound_a_uniform_b_malformed_trace_is_unknown_not_a() {
    e2_bound_trace_case("malformed", false, "subscription", false, false);
}

/// [money] Split B/C on a malformed trace is Unknown, never retained A.
/// Never accepted, so no refusal.
/// Covers the no-fallback path when trace ownership cannot be verified.
#[test]
fn e2_pipeline_bound_a_split_logins_malformed_trace_is_unknown_not_a() {
    e2_bound_trace_case("malformed", true, "subscription", false, false);
}

/// [money] Split B/C on every other unhealthy read is Unknown, never
/// retained A.
/// guard: unseen live (0 of 3,614 evidence pages)
#[test]
fn e2_pipeline_bound_a_split_logins_unhealthy_trace_reasons_are_unknown_not_a() {
    for (case, mode) in [
        ("unreadable: the trace path is a directory", "unreadable"),
        ("oversized: refused at open from metadata", "oversized"),
        ("incomplete: the trace pair member is missing", "incomplete"),
    ] {
        let row = std::panic::catch_unwind(|| {
            e2_bound_trace_case(mode, true, "subscription", false, false)
        });
        assert!(row.is_ok(), "{case}");
    }
}

/// [money] The discard withholds the split family too.
#[test]
fn e2_pipeline_bound_a_split_logins_cap_discard_blocks_retained_a() {
    e2_bound_trace_case("cap", true, "subscription", false, false);
}

/// [money] The split family is also withheld for a replaced trace.
#[cfg(unix)]
#[test]
fn e2_pipeline_bound_a_split_logins_generation_discard_blocks_retained_a() {
    e2_bound_trace_case("generation", true, "subscription", false, false);
}

/// [money] External billing bypasses grouping; the discard clears its wire account.
#[test]
fn e2_pipeline_external_billing_cap_discard_clears_wire_account_then_recovers() {
    e2_bound_trace_case("cap", false, "external", false, false);
}

/// [money] A replaced trace clears the wire account too.
#[cfg(unix)]
#[test]
fn e2_pipeline_external_billing_generation_discard_clears_wire_account_then_recovers() {
    e2_bound_trace_case("generation", false, "external", false, false);
}

/// [money] The uniform wire account is cleared for every
/// unhealthy reason, not only discards. One family login B: with two, the
/// account owner already withholds a request-census-shaped body. B != bound A: main's
/// account hold stays.
#[test]
fn e2_pipeline_external_billing_malformed_trace_clears_wire_account() {
    e2_bound_trace_case("malformed", false, "external", false, false);
}

/// [money] Mixed billing (only req_3/req_4
/// API-key billed), own login A == bound owner: the body uploads Unknown on
/// the same page with zero account holds, zero refusals (this
/// body never enters the accepted-share ledger) and unchanged totals.
#[test]
fn e2_pipeline_mixed_billing_malformed_trace_clears_wire_account() {
    e2_bound_trace_case("malformed", false, "mixed", false, false);
}

/// [money] A bucket already accepted tagged (B root, C child) is
/// never replaced by an untagged revision: the discard page uploads nothing
/// for the family, and the next clean page uploads B/C again.
#[test]
fn e2_pipeline_accepted_b_cap_discard_defers_upload_then_recovers() {
    e2_bound_trace_case("cap", true, "subscription", true, false);
}

/// [money] A replaced trace also withholds the untagged revision of an accepted bucket.
#[cfg(unix)]
#[test]
fn e2_pipeline_accepted_b_generation_discard_defers_upload_then_recovers() {
    e2_bound_trace_case("generation", true, "subscription", true, false);
}

/// [money] An accepted bucket made Unknown by a
/// malformed trace keeps its refusal, one per changed accepted row.
#[test]
fn e2_pipeline_accepted_bucket_unhealthy_root_keeps_909_refusal() {
    e2_bound_trace_case("malformed", true, "subscription", true, false);
}

/// [money] A listed family (real
/// re-emission list, no `e2` fold) whose accepted trace grows mid-read is held
/// like a folded one: nothing untagged or refused uploads, its history stays
/// owed, and the next clean read keeps the tags.
#[test]
fn e2_pipeline_listed_family_accepted_cap_discard_is_held_then_keeps_tags() {
    e2_bound_trace_case("cap", true, "subscription", true, true);
}
