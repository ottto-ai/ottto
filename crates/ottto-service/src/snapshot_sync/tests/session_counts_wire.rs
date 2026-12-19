//! Size proposed additions in memory after the existing policy and cache budget.
//! This test never sends a body or changes a wire type.
use super::*;
use crate::session_attribution::*;
use crate::snapshots::{
    cache_observations::{CacheObservations, MAX_OPERATIONS},
    claude_request_identity as identity, SnapshotActivitySummary, SnapshotIdentityPart,
    SnapshotModelUsage, SnapshotRequestEvidence, SnapshotUsageBucket,
    MAX_SNAPSHOT_BATCH_WIRE_BYTES,
};
use serde_json::{json, Value};

fn bytes(value: &impl serde::Serialize) -> usize {
    serde_json::to_vec(value).unwrap().len()
}

fn facts(count: usize) -> Vec<SessionAttributionFact> {
    let mut facts = (0..count)
        .map(|i| {
            let skill = i < MAX_SKILL_FACTS;
            SessionAttributionFact {
                field: if skill { "skill_id" } else { "agent_kind" }.into(),
                value: if skill {
                    opaque_hmac_id(&[1; 32], "skill", &format!("skill{i}")).unwrap()
                } else {
                    format!("agent{i}")
                },
                display_label: skill.then(|| format!("skill{i}")),
                display_label_source: skill.then(|| "skill_name".into()),
                evidence: SessionFieldEvidence {
                    kind: "provider_native".into(),
                    strength: "direct".into(),
                    observed_at: "2026-01-01T00:00:00Z".into(),
                    source_version: "claude_code_jsonl:v19".into(),
                    evidence_ref: format!("sha256:{i:064x}"),
                },
            }
        })
        .collect::<Vec<_>>();
    // Fill the local byte budget with synthetic widths. This stresses the
    // independent field limits, without asserting this many agents co-occur.
    if count == MAX_SESSION_ATTRIBUTION_FACTS {
        let mut left = MAX_SESSION_ATTRIBUTION_PAYLOAD_BYTES.saturating_sub(bytes(&facts));
        for fact in &mut facts[MAX_SKILL_FACTS..] {
            let extra = left.min(MAX_SESSION_ATTRIBUTION_FACT_VALUE_BYTES - fact.value.len());
            fact.value.push_str(&"x".repeat(extra));
            left -= extra;
        }
    }
    enforce_fact_limits(&mut facts);
    validate_fact_limits(&facts).unwrap();
    assert_eq!(count, facts.len());
    facts
}

fn additions(facts: &[SessionAttributionFact], n: u64) -> (usize, usize) {
    let mut decorated = serde_json::to_value(facts).unwrap();
    for fact in decorated.as_array_mut().unwrap() {
        if fact["field"] == "skill_id" {
            fact["call_count"] = json!(n);
            fact["measured_count"] = json!(n);
            fact["estimated_tokens"] = json!(n);
        }
    }
    let size = json!({"count":n,"measured_count":n,"estimated_tokens":n});
    let counts = json!({"version":1,"coverage":"partial","shell_count":n,"unclassified_shell_count":n,
        "read":size,"search":size,"list":size,
        "cache_miss_reasons":{"message":n,"system":n,"model":n,"tools":n,"unknown":n}});
    // Inserting one field into a nonempty object replaces the braces with a comma.
    (
        bytes(&decorated) - bytes(&facts),
        bytes(&json!({"session_counts":counts})) - 1,
    )
}

fn usage(repeats: u64, mixed: bool) -> SnapshotModelUsage {
    let width = if mixed {
        identity::MAX_PARTS_PER_ROW
    } else {
        0
    };
    let parts = (0..width)
        .map(|i| SnapshotIdentityPart {
            account_identifier_hash: (i < identity::MAX_AUTHORITY_KEYS)
                .then(|| format!("{i:064x}")),
            evidence_ref: (i < identity::MAX_AUTHORITY_KEYS).then_some(i as u16),
            input_tokens: 1234 * repeats,
            output_tokens: 1234 * repeats,
            cache_read_tokens: 91000 * repeats,
            cache_creation_5m_tokens: 10000 * repeats,
            cache_creation_1h_tokens: 10000 * repeats,
            reasoning_output_tokens: 0,
            unattributed_total_tokens: 0,
            request_count: repeats,
            cost_usd: Some(format!("0.{repeats:06}")),
            input_cost_usd: None,
            output_cost_usd: None,
            cache_read_cost_usd: None,
            cache_creation_cost_usd: None,
        })
        .collect::<Vec<_>>();
    let requests = repeats * parts.len().max(1) as u64;
    SnapshotModelUsage {
        model: "claude-haiku-4-5".into(),
        input_tokens: 1234 * requests,
        output_tokens: 1234 * requests,
        cache_read_tokens: 91000 * requests,
        cache_creation_5m_tokens: 10000 * requests,
        cache_creation_1h_tokens: 10000 * requests,
        reasoning_output_tokens: 0,
        reasoning_effort: None,
        unattributed_total_tokens: 0,
        request_count: requests,
        selector_context: Default::default(),
        selector_sources: Default::default(),
        auth_mode: None,
        billing_channel: None,
        billing_provider: None,
        gateway_provider: None,
        model_provider: None,
        subscription_product: None,
        account_identifier_hash: (!mixed).then(|| format!("{:064x}", 1)),
        evidence_ref: (!mixed).then_some(0),
        identity_parts: mixed.then_some(parts),
        cost_usd: mixed.then(|| format!("0.{requests:06}")),
        input_cost_usd: None,
        output_cost_usd: None,
        cache_read_cost_usd: None,
        cache_creation_cost_usd: None,
    }
}

fn populate(item: &mut SnapshotItem, count: usize, models: usize) {
    let mixed = item.request_evidence.len() > 1;
    let rows = |repeats| {
        (0..models)
            .map(|index| SnapshotModelUsage {
                model: format!("synthetic-model-{index}"),
                ..usage(repeats, mixed)
            })
            .collect::<Vec<_>>()
    };
    item.model_usage = rows(count as u64);
    let top = &item.model_usage[0];
    let width = models as u64;
    item.input_tokens = top.input_tokens * width;
    item.output_tokens = top.output_tokens * width;
    item.cache_creation_5m_tokens = top.cache_creation_5m_tokens * width;
    item.cache_creation_1h_tokens = top.cache_creation_1h_tokens * width;
    item.cache_read_tokens = top.cache_read_tokens * width;
    item.request_count = top.request_count * width;
    let start = OffsetDateTime::from_unix_timestamp(1_735_689_600).unwrap();
    let hourly = rows(1);
    item.usage_buckets = (0..count)
        .map(|i| SnapshotUsageBucket {
            bucket_start: (start + TimeDuration::hours(i as i64))
                .format(&Rfc3339)
                .unwrap(),
            model_usage: hourly.clone(),
            first_activity_at: None,
            last_activity_at: None,
        })
        .collect();
}

fn artifact(i: usize, wide: bool) -> Value {
    let mut repo = "sample".to_string();
    let url = |repo: &str| format!("https://github.com/example/{repo}/pull/{i}");
    if wide {
        repo.push_str(
            &"r".repeat(crate::snapshots::MAX_SESSION_ARTIFACT_VALUE_CHARS - url(&repo).len()),
        );
    }
    json!({"kind":"pull_request","action":"created","value":url(&repo),"observed_at":"2026-01-01T00:00:00.000Z"})
}

fn artifacts(prs: usize, wide: bool) -> usize {
    let rows = (1..=prs).map(|i| artifact(i, wide)).collect::<Vec<_>>();
    bytes(&json!({"session_artifacts":rows})) - 1
}

/// [behaviour] Preserve the admitted item, including its identity and cache bytes.
/// Measure independent maxima and then find a fitting predecessor at each limit.
#[test]
fn counts_fit_without_displacing_usage() {
    let source = SnapshotSource::ClaudeCode;
    let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
    item.provenance.collector = identity::COLLECTOR.into();
    item.session_artifacts.clear();
    item.usage_accounting_contract = Some(crate::snapshots::REQUEST_OWNED_USAGE_CONTRACT.into());
    item.session_start = None;
    item.cost = None;
    item.activity_summary = Some(SnapshotActivitySummary {
        capability_collection_version: None,
        tool_calls: 200,
        shell_commands: 10,
        patch_operations: 0,
        changed_files: 0,
        lines_added: 0,
        lines_deleted: 0,
        web_searches: 0,
        mcp_calls: 0,
        subagent_spawns: 0,
        tool_counts: vec![],
        mcp_tool_counts: vec![],
        capability_counts: vec![],
        capability_buckets: vec![],
        skills: vec![],
    });
    item.request_evidence = (0..identity::MAX_EVIDENCE_ENTRIES)
        .map(|i| SnapshotRequestEvidence {
            identity_basis: identity::TELEMETRY.into(),
            provider_workspace_hash: Some(format!("{:064x}", 100 + i)),
            account_source: None,
        })
        .collect();
    let mut progress =
        SnapshotUploadProgress::new("a".repeat(64), snapshot_quarantine_witness(source));
    let observation = item.cache_observations_state.as_ref().unwrap()["observations"][0].clone();
    item.cache_observations = Some(CacheObservations {
        schema_version: 1,
        operations: vec![],
        coverage: "complete".into(),
        omitted_observation_count: Some(0),
        full_replacement: false,
    });
    let key = cache_session_key(&item.source_session_id);
    progress
        .accepted_cache_heads
        .insert(key.clone(), "b".repeat(64));
    progress.accepted_cache_states.insert(
        key,
        json!({"observations":(0..MAX_OPERATIONS).map(|i|{
        let mut row=observation.clone();
        row["event_id"]=json!(format!("cache:{i:064x}"));
        row
    }).collect::<Vec<_>>()}),
    );
    let reserve = identity_cache_wire_reserve(&item, &progress, false);
    let prior = identity::item_bytes(&item);
    prepare_snapshot_cache_for_upload(&mut item, &progress, true);
    assert_eq!(identity::item_bytes(&item), prior + reserve);
    assert_eq!(
        item.cache_observations.as_ref().unwrap().operations.len(),
        MAX_OPERATIONS
    );
    let mut request = codex_batch_request(Vec::<SnapshotItem>::new());
    request.source = source.api_slug().into();
    request.upload_policy = SnapshotUploadPolicy {
        session_artifacts_enabled: true,
        session_attribution_enabled: true,
        session_attribution_labels_enabled: true,
        ..Default::default()
    };
    for (count, n, wide) in [
        (MAX_SESSION_ATTRIBUTION_FACTS, (1u64 << 53) - 1, true),
        (MAX_SKILL_FACTS, 10, false),
    ] {
        if !wide {
            item.request_evidence.truncate(1);
        }
        item.attribution_facts = facts(count);
        let (skills, summary) = additions(&item.attribution_facts, n);
        let base_facts = bytes(&item.attribution_facts);
        eprintln!(
            "COUNTS_FACTS {count} {base_facts} {skills} {summary} {} {reserve}",
            (base_facts + skills).saturating_sub(MAX_SESSION_ATTRIBUTION_PAYLOAD_BYTES)
        );
        for cap in [
            identity::effective_item_cap(None),
            identity::effective_item_cap(Some(u64::MAX)),
        ] {
            // A single account needs no split rows. Keep under 5,000 hourly buckets.
            let models = if !wide && cap > identity::MAX_ITEM_BYTES {
                5
            } else {
                1
            };
            populate(&mut item, 1, models);
            let step = bytes(&item.usage_buckets[0]) + 1;
            let single = identity::item_bytes(&item);
            let initial = if wide { 50 } else { 1 };
            let prs = artifacts(initial, wide);
            // Allow the top row totals to grow from one digit to four.
            let buckets = 1 + (cap - single - prs - 800) / step;
            assert!(buckets <= 5000);
            let parts = if wide {
                (buckets + 1) * identity::MAX_PARTS_PER_ROW
            } else {
                0
            };
            assert!(parts <= identity::max_parts_per_item(cap));
            populate(&mut item, buckets, models);
            let budget = identity::item_bytes(&item);
            request.snapshots.push(item.clone());
            let batch = bytes(&request.wire_with_head_cas());
            request.snapshots.clear();
            let wire =
                crate::snapshots::snapshot_item_wire_size(source, &item, request.upload_policy);
            let delta = skills + summary;
            let report = |num: usize, extra: usize| {
                let base = wire + extra;
                let decorated = base + delta;
                let packed = batch + extra + delta;
                assert!(packed <= MAX_SNAPSHOT_BATCH_WIRE_BYTES);
                eprintln!("COUNTS_WIRE {count} {cap} {buckets} {parts} {num} {} {base} {decorated} {} {packed}",budget+extra,decorated.saturating_sub(cap));
            };
            report(initial, prs);
            // Proposed created actions have no count cap. Stop while the old
            // identity budget still admits all shares, including cache reserve.
            let mut num = 1;
            let mut extra = artifacts(num, wide);
            while budget + extra + bytes(&artifact(num + 1, wide)) < cap {
                num += 1;
                extra += bytes(&artifact(num, wide)) + 1;
            }
            assert_eq!(extra, artifacts(num, wide));
            assert!(wire + extra <= cap && budget + extra <= cap);
            report(num, extra);
            assert!(wire + extra + delta > cap);
        }
    }
}
