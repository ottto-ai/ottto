// A Tail under a flipped setting or capability after a parse under the old one
// equals a Full under the new one, on the real E2 pipeline with two accounts
// placed, a side call and an evidence gap. Every flip's wire fields are checked
// against what it demands before the POSTed bodies are compared.
use super::money_equivalence_tests::{claude_change, claude_corpus, input_clock};
use super::state_v2_money_tests::{otel_rows, routed, second_account, tagged_api};
use super::*;
use crate::session_attribution::{normalize_template_material, opaque_hmac_id};
use crate::snapshots::privacy_flip_modes::{all as policy_all, link, Mode, FLIPS};
use crate::snapshots::sampled_scan::transition_fixture::{
    money_oracle::{assert_equivalent, assert_placement_equivalent, entity_differences},
    RouteResult,
};

/// A resumed session with a copied prefix.
const RESUMED: &str = "3338a80a-f36e-4cbc-a5bb-50fc66430ba5";
/// A session whose cold requests are what the cache capability carries.
const COLD: &str = "4338a80a-f36e-4cbc-a5bb-50fc66430ba5";
// The forward-only fixture uses the shorter task; the flip matrix also
// exercises a job-qualified task while keeping the money assertions intact.
const JOB_PROMPT: &str = "Review the synthetic checkout flow and report all observed results.";
const PROMPT: &str = "Review synthetic checkout flow and report results.";
const SKILL: &str = "synthetic-review";

/// The state a flip starts from. A key only shows while attribution is on, so
/// its row starts there, from either key.
fn start_of(name: &str, start: bool) -> Mode {
    let key_row = name == "key";
    Mode {
        policy: policy_all(start || key_row),
        key: u8::from(key_row && start),
        cache: start,
    }
}
fn key_bytes(key: u8) -> [u8; 32] {
    [13 + key; 32]
}
fn attribution_under(c: &Corpus, key: u8) -> crate::session_attribution::SessionAttributionContext {
    use base64::Engine;
    crate::session_attribution::SessionAttributionContext::from_activity_hint(
        SnapshotSource::ClaudeCode,
        &c.root,
        true,
        Some(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_bytes(key))),
        Some(crate::session_attribution::SESSION_ATTRIBUTION_HMAC_KEY_VERSION),
    )
    .unwrap()
}

pub(super) fn page_under(
    c: &Corpus,
    scanner: &E2ScanFixture,
    mut index: ScanIndex,
    mode: Mode,
) -> Page {
    // Claude continues from its state database route, never RAM.
    index = scanner.routed(index, &c.base);
    let attribution = mode
        .policy
        .session_attribution_enabled
        .then(|| attribution_under(c, mode.key));
    let namespace = attribution
        .as_ref()
        .map(|context| context.checkpoint_namespace());
    scanner.set_attribution(attribution);
    let base = cycle_upload_context(mode.policy, namespace.as_deref(), mode.cache);
    index.activate_upload_context(resumed_prefix_upload_context(base.clone(), true));
    index.set_copy_prefix_base_upload_context(Some(base));
    index.activate_effective_upload_body_witness_revision(3);
    index.adopt_effective_upload_body_witness_revision_monotonically();
    index.load_claude_reemission_exclusions(&c.support);
    let committed = index.clone();
    let (index, scan, modes) = scanner.scan(
        std::slice::from_ref(&c.root),
        &c.support,
        index,
        100,
        true,
        &c.births,
        &[],
    );
    Page {
        cache: scanner.cache.clone(),
        committed,
        index,
        scan,
        modes,
        disposition: Default::default(),
        released: Default::default(),
        stats: Default::default(),
        delivered: None,
        upload_policy: mode.policy,
    }
}
/// The root with everything a setting governs: a title, a repository, a link,
/// a first prompt (a keyed template and its label) and a skill (a keyed id, its
/// label and the activity summary).
fn write_root_material(c: &mut Corpus, prompt: &str) -> PathBuf {
    write_root_titled(c, prompt, "Synthetic title", &[])
}
/// Also calls each of `tools` once.
fn write_root_titled(c: &mut Corpus, prompt: &str, title: &str, tools: &[String]) -> PathBuf {
    let repository = c.base.join("synthetic-repo");
    std::fs::create_dir_all(&repository).unwrap();
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repository)
        .status()
        .unwrap();
    assert!(status.success());
    let cwd = repository.to_string_lossy().into_owned();
    let mut response: serde_json::Value = serde_json::from_str(&line(ROOT, "r1", AT, 10)).unwrap();
    response["message"]["role"] = json!("assistant");
    response["message"]["content"] = json!([
        {"type":"tool_use","id":"skill-1","name":"Skill","input":{"skill":SKILL}},
        {"type":"tool_use","id":"skill-2","name":"Read",
            "input":{"file_path":format!("/synthetic/skills/{SKILL}/SKILL.md")}}
    ]);
    let calls = response["message"]["content"].as_array_mut().unwrap();
    calls.extend(
        tools
            .iter()
            .map(|name| json!({"type":"tool_use","id":name,"name":name,"input":{}})),
    );
    let text = [
        json!({"type":"user","sessionId":ROOT,"timestamp":AT,"cwd":cwd,
            "message":{"role":"user","content":prompt}}),
        json!({"timestamp":AT,"sessionId":ROOT,"summary":title,"cwd":cwd}),
        link(ROOT, AT, 0),
        response,
    ]
    .iter()
    .map(|row| format!("{row}\n"))
    .collect::<String>();
    let path = c.root(ROOT, &text);
    input_clock(&path);
    path
}
/// A sibling session whose telemetry names no account: an evidence gap,
/// grown with the root.
fn evidence_gap(c: &mut Corpus, grown: bool) {
    let mut text = line(COPY, "gap-1", AT, 6);
    let mut rows = vec![api_for(COPY, "gap-1", 6, 60)];
    if grown {
        text += &line(COPY, "gap-2", AT, 7);
        rows.push(api_for(COPY, "gap-2", 7, 70));
    }
    let path = c.root(COPY, &text);
    c.evidence_for(COPY, &rows, &[]);
    input_clock(&path);
}
/// A resumed session with an unproven copied prefix, grown with the root.
fn resumed_session(c: &mut Corpus, grown: bool) {
    let mut lines = vec![A, B, C];
    let mut rows = vec![
        api_for(RESUMED, "a", 10, 250),
        api_for(RESUMED, "c", 10, 400),
    ];
    if grown {
        lines.push(D);
        rows.push(api_for(RESUMED, "d", 10, 400));
    }
    let path = c.write_at(
        &file(RESUMED),
        &resumed(RESUMED, &lines),
        "2026-08-02T07:03:00Z",
    );
    c.evidence_for(RESUMED, &rows, &[]);
    input_clock(&path);
}
/// A forked session, whose own start is proven by its inherited line, of large
/// prompts barely read from cache, grown with the root.
fn cold_session(c: &mut Corpus, grown: bool) {
    let inherited = json!({"timestamp":AT,"sessionId":COLD,"type":"assistant",
        "forkedFrom":{"sessionId":ROOT,"messageUuid":"parent-message"},
        "requestId":"cold-parent","message":{"id":"msg-cold-parent",
            "model":"claude-haiku-4-5","usage":{"input_tokens":5,"output_tokens":5}}});
    let mut text = format!("{inherited}\n") + &line(COLD, "cold-1", AT, 30_000);
    let mut rows = vec![api_for(COLD, "cold-1", 30_000, 300)];
    if grown {
        text += &line(COLD, "cold-2", "2026-08-02T07:00:40Z", 40_000);
        rows.push(api_for(COLD, "cold-2", 40_000, 400));
    }
    let path = c.root(COLD, &text);
    c.evidence_for(COLD, &rows, &[]);
    input_clock(&path);
}
/// A telemetry-only request the root owns through its trace, on account b.
fn side_call(c: &Corpus) {
    let mut effort: Vec<crate::claude_local_otel::ClaudeLocalOtelEvidence> =
        otel_rows(c, "claude-code-effort");
    let mut traces: Vec<crate::claude_local_otel::ClaudeTraceOwnershipEvidence> =
        otel_rows(c, "claude-code-trace-ownership");
    effort.push(tagged_api("r-side", 5, Some(&"b".repeat(64))));
    traces.push(trace("r-side", ""));
    c.evidence(&effort, &traces);
}
/// The service's finish: enrichment and the upload filter, the effective body
/// witness, then the cache projection onto the bodies that go out.
fn settle(c: &Corpus, page: &mut Page, mode: Mode) {
    page.enrich(c);
    let progress = e2_progress();
    let disposition = page.disposition.clone();
    page.finish_with(|item| {
        effective_snapshot_upload_body_witness(item, &progress, mode.cache, &disposition)
    });
    for snapshot in &mut page.scan.snapshots {
        prepare_snapshot_cache_for_upload(snapshot, &progress, mode.cache);
    }
}
fn carried(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Array(rows) => !rows.is_empty(),
        _ => true,
    }
}
/// The POSTed bodies carry each field exactly when `mode` lets them, and keyed
/// values are the ones computed here under the key at send.
fn assert_wire(route: &RouteResult, mode: Mode, prompt: &str, label: &str) {
    let policy = mode.policy;
    let root = &route.snapshots[ROOT];
    assert_eq!(
        carried(&root["session_display_name"]),
        policy.session_titles_enabled,
        "{label}: title"
    );
    assert_eq!(
        carried(&root["repository_label"]),
        policy.workspace_labels_enabled,
        "{label}: repository label"
    );
    assert_eq!(
        carried(&root["session_artifacts"]),
        policy.session_artifacts_enabled,
        "{label}: links"
    );
    assert_eq!(
        carried(&root["activity_summary"]["skills"]),
        policy.private_labels(),
        "{label}: skill names"
    );
    let empty = Vec::new();
    let facts = root["attribution_facts"].as_array().unwrap_or(&empty);
    let keyed = |field: &str| {
        facts
            .iter()
            .filter(|fact| fact["field"] == field)
            .map(|fact| fact["value"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    if policy.session_attribution_enabled {
        let key = key_bytes(mode.key);
        let template = normalize_template_material(prompt).unwrap();
        assert_eq!(
            keyed("template_group_id"),
            vec![opaque_hmac_id(&key, "template_group", &template).unwrap()],
            "{label}: template under the key at send"
        );
        // One opaque id per skill is a name: it goes only with names on.
        let skill_ids = if policy.names() {
            vec![opaque_hmac_id(&key, "skill", SKILL).unwrap()]
        } else {
            Vec::new()
        };
        assert_eq!(
            keyed("skill_id"),
            skill_ids,
            "{label}: skill under the key at send"
        );
    } else {
        assert!(facts.is_empty(), "{label}: attribution off");
    }
    assert_eq!(
        facts.iter().any(|fact| carried(&fact["display_label"])),
        policy.session_attribution_enabled
            && policy.session_attribution_labels_enabled
            && policy.session_titles_enabled,
        "{label}: fact labels"
    );
    assert_eq!(
        carried(&route.snapshots[COLD]["cache_observations"]["operations"]),
        mode.cache,
        "{label}: cache observations"
    );
    assert!(
        !carried(&route.snapshots[RESUMED]["copy_unproven_counts"]),
        "{label}: no copy disclosure on the wire"
    );
}

fn assert_job_wire(route: &RouteResult, mode: Mode, expected: bool, label: &str) {
    let value = route.snapshots[ROOT]["attribution_facts"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|fact| fact["field"] == "job_template_id")
        .and_then(|fact| fact["value"].as_str());
    let expected = expected.then(|| {
        use crate::session_attribution::job_template::material;
        opaque_hmac_id(
            &key_bytes(mode.key),
            "job_template:v1",
            &material(JOB_PROMPT).unwrap(),
        )
        .unwrap()
    });
    assert_eq!(
        value,
        expected.as_deref(),
        "{label}: job under the key at decision"
    );
}

/// [money] T1 on the real pipeline, for every setting and capability bit in
/// both directions.
#[cfg(unix)]
#[test]
fn flipped_policy_tail_places_money_like_a_full() {
    if !crate::heap_layout_bound::layout_supported() {
        println!("PRIVACY_FLIP_MONEY UNEXECUTED: native retained layout unavailable");
        return;
    }
    with_e2(|| {
        for (name, field) in FLIPS {
            for start in [false, true] {
                let label = format!("{name}/{start}");
                let before = start_of(name, start);
                let mut after = before;
                field(&mut after);

                let (mut c, _) = claude_corpus("progressive_response");
                let path = write_root_material(&mut c, JOB_PROMPT);
                evidence_gap(&mut c, false);
                resumed_session(&mut c, false);
                cold_session(&mut c, false);
                let scanner = E2ScanFixture::with_identity_capture(true);
                let warm_index = scanner.routed(ScanIndex::default(), &c.base);
                crate::snapshots::state_v2::seed_job_fixture_cutoff(&warm_index);
                let mut warm = page_under(&c, &scanner, warm_index, before);
                settle(&c, &mut warm, before);
                claude_change(&c, &path, "progressive_response");
                append(&path, &format!("{}\n", link(ROOT, AT, 1)));
                second_account(&c, &path);
                side_call(&c);
                evidence_gap(&mut c, true);
                resumed_session(&mut c, true);
                cold_session(&mut c, true);
                input_clock(&path);

                let mut tail = page_under(&c, &scanner, warm.index.clone(), after);
                settle(&c, &mut tail, after);
                assert_eq!(tail.modes, (0, 4, 0), "{label}");

                let fresh = E2ScanFixture::with_identity_capture(true);
                let cold_index = fresh.routed(ScanIndex::default(), &c.base);
                crate::snapshots::state_v2::seed_job_fixture_cutoff(&cold_index);
                let mut cold = page_under(&c, &fresh, cold_index, after);
                settle(&c, &mut cold, after);
                assert_eq!(cold.modes.0, 4, "{label}: control is a Full");
                let root = cold
                    .scan
                    .snapshots
                    .iter()
                    .find(|item| item.source_session_id == ROOT)
                    .unwrap();
                assert_eq!(
                    root.request_count, 4,
                    "positive control: three transcript requests and the side call"
                );
                assert!(
                    cold.scan
                        .snapshots
                        .iter()
                        .flat_map(|item| &item.usage_buckets)
                        .flat_map(|bucket| &bucket.model_usage)
                        .any(|row| row.account_identifier_hash.is_none()
                            && row.evidence_ref.is_none()
                            && row.identity_parts.is_none()),
                    "positive control: an evidence gap"
                );

                let accounts = tail
                    .scan
                    .snapshots
                    .iter()
                    .flat_map(|item| {
                        item.model_usage
                            .iter()
                            .chain(item.usage_buckets.iter().flat_map(|b| &b.model_usage))
                    })
                    .flat_map(|row| {
                        row.account_identifier_hash.iter().chain(
                            row.identity_parts
                                .iter()
                                .flatten()
                                .filter_map(|part| part.account_identifier_hash.as_ref()),
                        )
                    })
                    .collect::<BTreeSet<_>>();
                assert!(accounts.len() >= 2, "positive control: two accounts placed");
                let mut tampered = routed(&tail, after.policy);
                let mut cold_post = routed(&cold, after.policy);
                let tail = routed(&tail, after.policy);
                assert_wire(&cold_post, after, JOB_PROMPT, &format!("{label}/cold"));
                assert_wire(&tail, after, JOB_PROMPT, &format!("{label}/tail"));
                let cold_has_job = after.policy.session_attribution_enabled;
                let tail_has_job = cold_has_job
                    && before.policy.session_attribution_enabled
                    && before.key == after.key;
                assert_job_wire(&cold_post, after, cold_has_job, &label);
                assert_job_wire(&tail, after, tail_has_job, &label);
                if cold_has_job && !tail_has_job {
                    // Check the posted usage and placement before aligning the
                    // single, already-asserted job difference for body equality.
                    assert_placement_equivalent(&cold_post, &tail);
                    let mut differences = Vec::new();
                    entity_differences(&cold_post, &tail, &mut differences);
                    assert!(differences.is_empty(), "{label}: {differences:?}");
                    let root = cold
                        .scan
                        .snapshots
                        .iter_mut()
                        .find(|item| item.source_session_id == ROOT)
                        .unwrap();
                    root.attribution_facts
                        .retain(|fact| fact.field != "job_template_id");
                    root.snapshot_fingerprint =
                        crate::snapshots::snapshot_fingerprint(SnapshotSource::ClaudeCode, root);
                    cold_post = routed(&cold, after.policy);
                }
                assert_equivalent(&cold_post, &tail);
                let body = tampered.snapshots.values_mut().next().unwrap();
                body["input_tokens"] = json!(u32::MAX);
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        assert_equivalent(&cold_post, &tampered)
                    }))
                    .is_err(),
                    "positive control: the oracle sees a token difference"
                );
            }
        }
    });
}

/// [money] A title and tools with the shape of a key, on the corpus of the test
/// above (two accounts placed, a side call, an evidence gap). The Full without
/// them equals in usage, cost, placement and calls a Full with the rule off,
/// and a Tail after a parse with the rule off equals the Full.
#[cfg(unix)]
#[test]
fn a_text_with_a_key_shape_moves_no_usage_cost_placement_or_call() {
    if !crate::heap_layout_bound::layout_supported() {
        println!("KEY_SHAPE_MONEY UNEXECUTED: native retained layout unavailable");
        return;
    }
    with_e2(|| {
        let mode = start_of("", true);
        // Made here, so that the repository holds no such text.
        let title = format!("Rotate api_key: {}", "a1b2".repeat(3));
        let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
        let tools = [
            format!("{shaped}_one"),
            format!("{shaped}_two"),
            format!("mcp__server__{shaped}"),
            format!("mcp__{shaped}__list"),
        ];
        let page = |c: &Corpus, rule: bool| {
            let scanner = E2ScanFixture::with_identity_capture(true);
            let index = scanner.routed(ScanIndex::default(), &c.base);
            crate::snapshots::state_v2::seed_job_fixture_cutoff(&index);
            let build = || {
                let mut page = page_under(c, &scanner, index, mode);
                settle(c, &mut page, mode);
                page
            };
            let page = if rule {
                build()
            } else {
                crate::key_shapes::without_the_rule(build)
            };
            (scanner, page)
        };
        let (mut c, _) = claude_corpus("progressive_response");
        let path = write_root_titled(&mut c, JOB_PROMPT, &title, &tools);
        evidence_gap(&mut c, false);
        resumed_session(&mut c, false);
        cold_session(&mut c, false);
        let (scanner, warm) = page(&c, false);
        claude_change(&c, &path, "progressive_response");
        second_account(&c, &path);
        side_call(&c);
        evidence_gap(&mut c, true);
        resumed_session(&mut c, true);
        cold_session(&mut c, true);
        input_clock(&path);

        let mut tail = page_under(&c, &scanner, warm.index.clone(), mode);
        settle(&c, &mut tail, mode);
        assert_eq!(tail.modes, (0, 4, 0));
        let tail = routed(&tail, mode.policy);
        let full = routed(&page(&c, true).1, mode.policy);
        let rule_off = routed(&page(&c, false).1, mode.policy);
        assert_eq!(
            rule_off.snapshots[ROOT]["session_display_name"],
            json!(title)
        );
        let usage = |route: &RouteResult| {
            route.snapshots[ROOT]["tool_usage"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    (
                        row["name"].as_str().unwrap().into(),
                        row["count"].as_u64().unwrap(),
                    )
                })
                .collect::<std::collections::BTreeMap<String, u64>>()
        };
        let mut calls = usage(&rule_off);
        for name in &tools {
            assert_eq!(calls.remove(name), Some(1));
        }
        *calls.entry("other".into()).or_default() += 2;
        *calls
            .entry(crate::upload_policy::HIDDEN_MCP_NAME.into())
            .or_default() += 2;
        for route in [&full, &tail] {
            let body = route.snapshots[ROOT].to_string();
            assert!(!body.contains("api_key") && !body.contains(&shaped));
            assert_eq!(usage(route), calls);
        }
        assert_placement_equivalent(&rule_off, &full);
        let mut differences = Vec::new();
        entity_differences(&rule_off, &full, &mut differences);
        assert!(differences.is_empty(), "{differences:?}");
        assert_equivalent(&full, &tail);
    });
}

/// [money] Forward-only on the real pipeline, Claude: the bodies were sent but
/// no proof reached the index (no receipt, no stamps). A setting or capability
/// flip reads none of those files. Their next growth is a Tail under the new
/// context whose wire follows the new setting and whose money and placement
/// equal a cold Full under it.
#[cfg(unix)]
#[test]
fn flip_reads_no_unproven_delivered_file_then_tail_places_money_like_a_full() {
    if !crate::heap_layout_bound::layout_supported() {
        println!("PRIVACY_FLIP_FORWARD_ONLY UNEXECUTED: native retained layout unavailable");
        return;
    }
    with_e2(|| {
        for (name, field) in FLIPS {
            let label = format!("{name}/forward-only");
            let before = start_of(name, false);
            let mut after = before;
            field(&mut after);

            let (mut c, _) = claude_corpus("progressive_response");
            let path = write_root_material(&mut c, PROMPT);
            evidence_gap(&mut c, false);
            resumed_session(&mut c, false);
            cold_session(&mut c, false);
            let scanner = E2ScanFixture::with_identity_capture(true);
            let mut warm = page_under(&c, &scanner, ScanIndex::default(), before);
            settle(&c, &mut warm, before);
            // Delivered: the server holds the bodies. The index keeps no proof.
            let delivered = routed(&warm, before.policy);
            assert!(!delivered.snapshots.is_empty(), "{label}: delivered");
            let owed =
                crate::snapshots::e2_pipeline_scan_fixture::upload_context_unproven_files_for_test(
                    &warm.index,
                );
            assert!(owed > 0, "{label}: positive control, unproven files");

            let mut quiet = page_under(&c, &scanner, warm.index.clone(), after);
            assert_eq!(
                (quiet.modes.0, quiet.modes.1),
                (0, 0),
                "{label}: the flip reads nothing"
            );
            // The forked session's owned-start correction is re-armed until
            // its corrective body is accepted (snapshots.rs owned-start
            // re-arm; the emitted stamp commits only after acceptance), and
            // this chain records no ACK into the index. It is served from the
            // page cache with no read; no other file is selected.
            assert!(
                quiet
                    .scan
                    .snapshots
                    .iter()
                    .all(|item| item.source_session_id == COLD),
                "{label}: nothing but the owned-start correction"
            );
            settle(&c, &mut quiet, after);
            assert_eq!(
                crate::snapshots::e2_pipeline_scan_fixture::upload_context_unproven_files_for_test(
                    &quiet.index
                ),
                owed,
                "{label}: still owed, paid by the next read"
            );

            claude_change(&c, &path, "progressive_response");
            append(&path, &format!("{}\n", link(ROOT, AT, 1)));
            second_account(&c, &path);
            side_call(&c);
            evidence_gap(&mut c, true);
            resumed_session(&mut c, true);
            cold_session(&mut c, true);
            input_clock(&path);

            let mut tail = page_under(&c, &scanner, quiet.index.clone(), after);
            settle(&c, &mut tail, after);
            assert_eq!(tail.modes, (0, 4, 0), "{label}");

            let fresh = E2ScanFixture::with_identity_capture(true);
            let mut cold = page_under(&c, &fresh, ScanIndex::default(), after);
            settle(&c, &mut cold, after);
            assert_eq!(cold.modes.0, 4, "{label}: control is a Full");
            let (cold, tail) = (routed(&cold, after.policy), routed(&tail, after.policy));
            assert_wire(&cold, after, PROMPT, &format!("{label}/cold"));
            assert_wire(&tail, after, PROMPT, &format!("{label}/tail"));
            assert_equivalent(&cold, &tail);
        }
    });
}
