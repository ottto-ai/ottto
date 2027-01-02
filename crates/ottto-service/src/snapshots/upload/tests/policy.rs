//! Snapshot lane of the upload filter, checked on the serialized wire body.
use crate::snapshots::*;
use crate::upload_policy::{apply_upload_policy_v1, HIDDEN_MCP_NAME};

const NAME: &str = "SENTINEL-NAME";
const TITLE: &str = "SENTINEL-TITLE";
const WORKSPACE: &str = "SENTINEL-WORKSPACE";
const REPOSITORY: &str = "SENTINEL-REPOSITORY";
const LABEL: &str = "SENTINEL-LABEL";
const SKILL: &str = "SENTINEL-SKILL";

fn every_policy() -> impl Iterator<Item = SnapshotUploadPolicy> {
    (0_u8..32).map(|bits| SnapshotUploadPolicy {
        session_titles_enabled: bits & 1 != 0,
        workspace_labels_enabled: bits & 2 != 0,
        session_artifacts_enabled: bits & 4 != 0,
        session_attribution_enabled: bits & 8 != 0,
        session_attribution_labels_enabled: bits & 16 != 0,
    })
}

fn count(name: &str, count: u64) -> SnapshotActivityCount {
    SnapshotActivityCount {
        name: name.to_string(),
        count,
    }
}

fn usage(name: &str, count: u64) -> SnapshotToolUsage {
    SnapshotToolUsage {
        name: name.to_string(),
        count,
    }
}

fn seeded_summary() -> SnapshotActivitySummary {
    SnapshotActivitySummary {
        capability_collection_version: None,
        tool_calls: 8,
        shell_commands: 1,
        patch_operations: 1,
        changed_files: 1,
        lines_added: 1,
        lines_deleted: 1,
        web_searches: 1,
        mcp_calls: 3,
        subagent_spawns: 1,
        tool_counts: vec![
            count("Read", 5),
            count(&format!("mcp__{NAME}__a"), 2),
            count(&format!("tools.mcp__{NAME}__b"), 1),
        ],
        mcp_tool_counts: vec![
            count(&format!("{NAME}.a"), 2),
            count(&format!("{NAME}.b"), 1),
        ],
        capability_counts: Vec::new(),
        capability_buckets: Vec::new(),
        skills: vec![SKILL.to_string()],
    }
}

fn seeded() -> SnapshotItem {
    let mut item = crate::snapshots::tests::sample_session_artifact_item();
    item.session_display_name = Some(TITLE.to_string());
    item.session_display_name_source = Some("fixture".to_string());
    item.workspace_display_label = Some(WORKSPACE.to_string());
    item.workspace_label_source = Some("fixture".to_string());
    item.repository_label = Some(REPOSITORY.to_string());
    item.repository_label_source = Some("fixture".to_string());
    item.workspace_hash = Some("workspace-hash".to_string());
    item.repository_hash = Some("repository-hash".to_string());
    item.activity_summary = Some(seeded_summary());
    item.tool_usage = Some(vec![
        usage("Read", 5),
        usage(&format!("mcp__{NAME}__a"), 2),
        usage(&format!("mcp__{NAME}__b"), 1),
    ]);
    item.origin = Some(SnapshotOrigin {
        agent_role: Some(NAME.to_string()),
        ..SnapshotOrigin::default()
    });
    let mut fact = crate::session_attribution::codex_subagent_facts(
        None,
        "artifact-session",
        None,
        Some(LABEL),
        "2026-11-02T00:00:00Z",
        "test",
    )
    .into_iter()
    .find(|fact| fact.field == "agent_kind")
    .expect("agent kind fact");
    fact.value = NAME.to_string();
    fact.display_label = Some(LABEL.to_string());
    fact.display_label_source = Some("agent_label".to_string());
    item.attribution_facts = vec![fact];
    item.session_start = Some(Box::new(session_start::SnapshotSessionStart {
        start_config_fingerprint: Some(NAME.to_string()),
        start_chars_tools: Some(40),
        start_chars_mcp_schemas: Some(30),
        ..session_start::SnapshotSessionStart::default()
    }));
    item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
    item
}

fn filtered(policy: SnapshotUploadPolicy) -> SnapshotItem {
    let mut items = vec![seeded()];
    apply_upload_policy(SnapshotSource::ClaudeCode, &mut items, policy);
    items.remove(0)
}

/// The bytes one snapshot takes in the POST body.
fn wire(item: &SnapshotItem, policy: SnapshotUploadPolicy) -> String {
    serde_json::to_string(&SnapshotItemWire {
        snapshot: item,
        semantic_envelope: snapshot_semantic_envelope(SnapshotSource::ClaudeCode, item, policy),
    })
    .unwrap()
}

#[test]
fn names_off_merges_mcp_names_and_keeps_totals_and_provider_vocabulary() {
    for policy in every_policy().filter(|policy| !policy.names()) {
        let item = filtered(policy);
        assert!(
            !wire(&item, policy).contains(NAME),
            "name left under {policy:?}"
        );
        let summary = item.activity_summary.as_ref().unwrap();
        assert_eq!(summary.mcp_tool_counts, vec![count(HIDDEN_MCP_NAME, 3)]);
        assert_eq!(
            summary.tool_counts,
            vec![count("Read", 5), count(HIDDEN_MCP_NAME, 3)]
        );
        assert_eq!(
            item.tool_usage,
            Some(vec![usage("Read", 5), usage(HIDDEN_MCP_NAME, 3)])
        );
        assert_eq!(summary.mcp_calls, 3);
        assert_eq!(
            item.origin.as_ref().unwrap().agent_role.as_deref(),
            Some("custom")
        );
        assert_eq!(
            item.session_start
                .as_ref()
                .unwrap()
                .start_config_fingerprint,
            None
        );
        // A number with no names: it travels with names off.
        let start = item.session_start.as_ref().unwrap();
        assert_eq!(start.start_chars_tools, Some(40));
        assert_eq!(start.start_chars_mcp_schemas, Some(30));
        if policy.session_attribution_enabled {
            assert_eq!(item.attribution_facts[0].value, "custom");
        }
        let mut again = vec![item.clone()];
        apply_upload_policy(SnapshotSource::ClaudeCode, &mut again, policy);
        assert_eq!(wire(&again[0], policy), wire(&item, policy));
    }

    let mut provider = seeded();
    provider.origin.as_mut().unwrap().agent_role = Some("explorer".to_string());
    provider.attribution_facts[0].value = "Explore".to_string();
    let policy = SnapshotUploadPolicy {
        session_attribution_enabled: true,
        ..SnapshotUploadPolicy::MOST_PRIVATE
    };
    let mut items = vec![provider];
    apply_upload_policy(SnapshotSource::ClaudeCode, &mut items, policy);
    assert_eq!(
        items[0].origin.as_ref().unwrap().agent_role.as_deref(),
        Some("explorer")
    );
    assert_eq!(items[0].attribution_facts[0].value, "Explore");

    // The collector's own launch kinds survive too: the backend's "opened by
    // another agent" rule reads them, and `custom` would read as Automated.
    for kind in ["claude_desktop_session", "codex_agent_thread"] {
        let mut launched = seeded();
        launched.attribution_facts[0].value = kind.to_string();
        let mut items = vec![launched];
        apply_upload_policy(SnapshotSource::ClaudeCode, &mut items, policy);
        assert_eq!(items[0].attribution_facts[0].value, kind);
    }
}

#[test]
fn names_off_drops_skill_ids_and_keeps_template_group_ids() {
    let facts = |policy: SnapshotUploadPolicy| {
        let mut item = seeded();
        let mut fact = item.attribution_facts.remove(0);
        fact.display_label = None;
        fact.display_label_source = None;
        for field in ["skill_id", "template_group_id", "job_template_id"] {
            fact.field = field.to_string();
            fact.value = format!("hmac-sha256:v1:{field}");
            item.attribution_facts.push(fact.clone());
        }
        let mut items = vec![item];
        apply_upload_policy(SnapshotSource::ClaudeCode, &mut items, policy);
        items.remove(0).attribution_facts
    };
    let off = facts(SnapshotUploadPolicy {
        session_attribution_enabled: true,
        ..SnapshotUploadPolicy::MOST_PRIVATE
    });
    assert_eq!(off.len(), 2);
    assert_eq!(off[0].field, "template_group_id");
    let on = facts(SnapshotUploadPolicy {
        session_titles_enabled: true,
        workspace_labels_enabled: true,
        session_attribution_enabled: true,
        ..SnapshotUploadPolicy::MOST_PRIVATE
    });
    assert_eq!(on.len(), 3);
    assert_eq!(on[0].field, "skill_id");
    assert_eq!(on[0].value, "hmac-sha256:v1:skill_id");
    assert_eq!(off[1].field, "job_template_id");
    assert_eq!(on[2], off[1]);
    assert_eq!(on[1], off[0], "template ids are the same either way");
}

#[test]
fn each_gated_label_follows_its_rule_on_the_wire() {
    let link = seeded().session_artifacts[0].value.clone();
    for policy in every_policy() {
        let body = wire(&filtered(policy), policy);
        assert_eq!(body.contains(TITLE), policy.titles(), "{policy:?}");
        assert_eq!(body.contains(WORKSPACE), policy.workspace(), "{policy:?}");
        assert_eq!(body.contains(REPOSITORY), policy.workspace(), "{policy:?}");
        assert_eq!(body.contains(SKILL), policy.private_labels(), "{policy:?}");
        assert_eq!(body.contains(LABEL), policy.private_labels(), "{policy:?}");
        assert_eq!(body.contains(&link), policy.links(), "{policy:?}");
    }
}

/// [behaviour] The scheduler capability defaults off and cannot change walk or policy identity.
#[test]
fn scheduler_label_capability_is_runtime_only() {
    use crate::snapshot_client::decode_activity_hint;
    let raw = serde_json::json!({
        "source": "claude_code", "server_time": "2026-12-10T12:00:00Z",
        "record_count_15m": 0, "record_count_24h": 0,
        "local_usage_reconciliation_enabled": true, "backfill_window_days": 183,
        "recommended_scan_after": "2026-12-10T12:05:00Z",
    });
    let baseline = decode_activity_hint(raw.clone()).unwrap();
    assert!(!baseline.session_attribution_scheduler_labels);
    for enabled in [false, true] {
        let mut value = raw.clone();
        value["session_attribution_scheduler_labels"] = enabled.into();
        let hint = decode_activity_hint(value).unwrap();
        assert_eq!(hint.session_attribution_scheduler_labels, enabled);
        assert_eq!(
            serde_json::to_vec(&hint).unwrap(),
            serde_json::to_vec(&baseline).unwrap()
        );
        assert_eq!(
            SnapshotUploadPolicy::from_hint(&hint),
            SnapshotUploadPolicy::from_hint(&baseline),
        );
    }
}

/// [behaviour] The wire accepts both shared shapes and only exposes a name with every gate on.
#[test]
fn scheduler_label_wire_matches_the_shared_fixture() {
    use crate::session_attribution::{
        validate_fact_limits, SessionAttributionFact, SessionFieldEvidence,
    };
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/snapshot-audit/session-attribution-scheduler-label.v1.json"
    )))
    .unwrap();
    let labelled = &fixture["labelled"];
    let evidence = &labelled["evidence"];
    let field = |value: &Value, key: &str| value[key].as_str().unwrap().to_owned();
    let fact = SessionAttributionFact {
        field: field(labelled, "field"),
        value: field(labelled, "value"),
        display_label: Some(field(labelled, "display_label")),
        display_label_source: Some(field(labelled, "display_label_source")),
        evidence: SessionFieldEvidence {
            kind: field(evidence, "kind"),
            strength: field(evidence, "strength"),
            observed_at: field(evidence, "observed_at"),
            source_version: field(evidence, "source_version"),
            evidence_ref: field(evidence, "evidence_ref"),
        },
    };
    assert!(!format!("{fact:?}").contains(fact.display_label.as_deref().unwrap()));
    for policy in every_policy() {
        for receiver_supports in [false, true] {
            let mut item = seeded();
            item.attribution_facts = vec![fact.clone()];
            item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
            crate::upload_policy::apply_upload_policy_with_scheduler_labels(
                SnapshotSource::ClaudeCode,
                std::slice::from_mut(&mut item),
                policy,
                receiver_supports,
                false,
            );
            validate_fact_limits(&item.attribution_facts).unwrap();
            let body: Value = serde_json::from_str(&wire(&item, policy)).unwrap();
            let expected = if !policy.session_attribution_enabled {
                serde_json::json!([])
            } else if policy.session_titles_enabled
                && policy.workspace_labels_enabled
                && policy.session_attribution_labels_enabled
                && receiver_supports
            {
                serde_json::json!([labelled])
            } else {
                serde_json::json!([fixture["bare"]])
            };
            assert_eq!(
                body["attribution_facts"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
                expected.as_array().unwrap(),
                "{policy:?}, support={receiver_supports}"
            );
            assert_eq!(
                item.snapshot_fingerprint,
                snapshot_fingerprint(SnapshotSource::ClaudeCode, &item)
            );
        }
    }
}

/// [money] A title or a label that holds the shape of a key is left out, one
/// at a time and all together. The fact and its id, the requests and the usage
/// are as in the same body without that text, and the fingerprint names it.
#[test]
fn a_title_or_label_with_a_key_shape_is_left_out_and_the_rest_is_unchanged() {
    const LABELS: [(&str, &str); 4] = [
        ("agent_kind", "agent_label"),
        ("template_group_id", "prompt_prefix"),
        ("skill_id", "skill_name"),
        ("schedule_definition_id", "scheduler_label"),
    ];
    // Made here, so that the repository holds no such text.
    let shaped = format!("Rotate api_key: {}", "a1b2".repeat(3));
    let policy = every_policy().last().expect("every switch on");
    let sent = |mut item: SnapshotItem| {
        item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
        crate::upload_policy::apply_upload_policy_with_scheduler_labels(
            SnapshotSource::ClaudeCode,
            std::slice::from_mut(&mut item),
            policy,
            true,
            false,
        );
        crate::session_attribution::validate_fact_limits(&item.attribution_facts).unwrap();
        (wire(&item, policy), item.snapshot_fingerprint)
    };
    // Places 0 to 3 are the labels, 4 is the title, 5 is all of them.
    for place in 0..=5 {
        let mut item = seeded();
        let fact = item.attribution_facts.remove(0);
        item.attribution_facts = LABELS
            .iter()
            .map(|(field, source)| {
                let mut fact = fact.clone();
                fact.field = field.to_string();
                fact.display_label_source = Some(source.to_string());
                fact
            })
            .collect();
        let mut without = item.clone();
        for (at, fact) in item.attribution_facts.iter_mut().enumerate() {
            if place == at || place == 5 {
                fact.display_label = Some(shaped.clone());
                without.attribution_facts[at].display_label = None;
                without.attribution_facts[at].display_label_source = None;
            }
        }
        if place >= 4 {
            item.session_display_name = Some(shaped.clone());
            without.session_display_name = None;
            without.session_display_name_source = None;
        }
        let (body, fingerprint) = sent(item);
        assert!(!body.contains("api_key"), "place {place}");
        assert_eq!((body, fingerprint), sent(without), "place {place}");
    }
}

/// [money] A tool whose name holds the shape of a key goes up under the shared
/// hidden name of its kind, its calls added to what is there. Such a skill is
/// left out, and the list then no longer says that it is whole. Under every
/// policy the body equals the one of a session that had those names already.
#[test]
fn a_tool_or_skill_with_a_key_shape_is_hidden_and_no_call_is_lost() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    let total = |rows: &[SnapshotActivityCount]| rows.iter().map(|row| row.count).sum::<u64>();
    for policy in every_policy() {
        for (version, after) in [
            (None, None),
            (
                Some("agent_capability_usage:v2"),
                Some("agent_capability_usage:v1"),
            ),
        ] {
            let mut item = seeded();
            let summary = item.activity_summary.as_mut().unwrap();
            summary.capability_collection_version = version.map(str::to_string);
            summary.tool_counts = vec![
                count(&format!("{shaped}_one"), 7),
                count("Read", 5),
                count("other", 3),
                count(&format!("run.{shaped}"), 1),
            ];
            summary.mcp_tool_counts = vec![
                count(&format!("{shaped}.list"), 4),
                count("server.list", 3),
                count(&format!("server.{shaped}"), 2),
            ];
            summary.skills = vec!["review".to_string(), shaped.clone()];
            item.tool_usage = Some(vec![
                usage(&format!("mcp__{shaped}__list"), 9),
                usage(&format!("{shaped}_one"), 7),
                usage("Read", 5),
                usage(&format!("mcp__server__{shaped}"), 4),
                usage("other", 3),
                usage("mcp__server__list", 2),
                usage(&format!("run.{shaped}"), 1),
            ]);

            let mut hidden = item.clone();
            let summary = hidden.activity_summary.as_mut().unwrap();
            // Without skill labels the whole list is left out, whatever it holds.
            if policy.private_labels() {
                summary.capability_collection_version = after.map(str::to_string);
            }
            summary.tool_counts = vec![count("other", 11), count("Read", 5)];
            summary.mcp_tool_counts = vec![count(HIDDEN_MCP_NAME, 6), count("server.list", 3)];
            summary.skills = vec!["review".to_string()];
            hidden.tool_usage = Some(vec![
                usage(HIDDEN_MCP_NAME, 13),
                usage("other", 11),
                usage("Read", 5),
                usage("mcp__server__list", 2),
            ]);

            let calls = total(item.tool_usage.as_ref().unwrap());
            let sent = |mut item: SnapshotItem| {
                item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
                let items = std::slice::from_mut(&mut item);
                apply_upload_policy(SnapshotSource::ClaudeCode, items, policy);
                item
            };
            let (item, hidden) = (sent(item), sent(hidden));
            assert!(!wire(&item, policy).contains(&shaped), "{policy:?}");
            assert_eq!(wire(&item, policy), wire(&hidden, policy), "{policy:?}");
            assert_eq!(total(item.tool_usage.as_ref().unwrap()), calls);
        }
    }
}

#[test]
fn names_on_body_is_byte_identical_to_the_released_filter() {
    for policy in every_policy().filter(|policy| policy.names()) {
        let item = filtered(policy);
        let mut released = vec![seeded()];
        apply_upload_policy_v1(SnapshotSource::ClaudeCode, &mut released, policy);
        assert_eq!(wire(&item, policy), wire(&released[0], policy));
        assert_eq!(item.snapshot_fingerprint, released[0].snapshot_fingerprint);
        assert!(wire(&item, policy).contains(NAME));
    }
}

#[test]
fn a_fingerprint_changes_only_when_the_body_does() {
    let policy = SnapshotUploadPolicy::MOST_PRIVATE;
    let item = filtered(policy);
    assert_eq!(
        item.snapshot_fingerprint,
        snapshot_fingerprint(SnapshotSource::ClaudeCode, &item)
    );
    let mut released = vec![seeded()];
    apply_upload_policy_v1(SnapshotSource::ClaudeCode, &mut released, policy);
    assert_ne!(item.snapshot_fingerprint, released[0].snapshot_fingerprint);
}

/// Everything but the fields a rule may change, so a money or placement field
/// that a later rule touches fails here.
fn ungated_fields(item: &SnapshotItem) -> Value {
    let mut value = serde_json::to_value(item).unwrap();
    let body = value.as_object_mut().unwrap();
    for gated in [
        "session_display_name",
        "session_display_name_source",
        "workspace_display_label",
        "workspace_label_source",
        "repository_label",
        "repository_label_source",
        "session_artifacts",
        "attribution_facts",
        "tool_usage",
        "origin",
        "session_start",
        "snapshot_fingerprint",
    ] {
        body.remove(gated);
    }
    let summary = body["activity_summary"].as_object_mut().unwrap();
    for gated in ["tool_counts", "mcp_tool_counts", "skills"] {
        summary.remove(gated);
    }
    value
}

#[test]
fn money_placement_and_totals_are_equal_under_every_policy() {
    let unfiltered = ungated_fields(&seeded());
    assert_eq!(unfiltered["workspace_hash"], "workspace-hash");
    assert_eq!(unfiltered["repository_hash"], "repository-hash");
    for policy in every_policy() {
        assert_eq!(ungated_fields(&filtered(policy)), unfiltered, "{policy:?}");
    }
}

/// The server's rules for a snapshot activity or tool name, and its MCP name split.
#[test]
fn the_merged_mcp_name_passes_the_server_snapshot_grammar() {
    assert!(HIDDEN_MCP_NAME.len() <= 96);
    assert!(HIDDEN_MCP_NAME
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '-')));
    let (server, tool) = HIDDEN_MCP_NAME
        .strip_prefix("mcp__")
        .and_then(|rest| rest.split_once("__"))
        .expect("server and tool segments");
    assert!(!server.is_empty() && !tool.is_empty());
}

const OFF: SnapshotUploadPolicy = SnapshotUploadPolicy {
    session_attribution_enabled: true,
    ..SnapshotUploadPolicy::MOST_PRIVATE
};
const ON: SnapshotUploadPolicy = SnapshotUploadPolicy {
    session_titles_enabled: true,
    workspace_labels_enabled: true,
    ..OFF
};

/// `rows` in both lists of a session, after the upload filter.
fn sent_tools(rows: &[(&str, u64)], policy: SnapshotUploadPolicy) -> Vec<(String, u64)> {
    let rows: Vec<_> = rows.iter().map(|(name, n)| count(name, *n)).collect();
    let mut item = seeded();
    item.activity_summary.as_mut().unwrap().tool_counts = rows.clone();
    item.tool_usage = Some(rows);
    let mut items = vec![item];
    apply_upload_policy(SnapshotSource::Codex, &mut items, policy);
    let summary = items[0].activity_summary.as_ref().unwrap();
    assert_eq!(items[0].tool_usage.as_ref(), Some(&summary.tool_counts));
    let sent = wire(&items[0], policy);
    let mut again = items.clone();
    apply_upload_policy(SnapshotSource::Codex, &mut again, policy);
    assert_eq!(
        wire(&again[0], policy),
        sent,
        "a second pass changes nothing"
    );
    summary
        .tool_counts
        .iter()
        .map(|row| (row.name.clone(), row.count))
        .collect()
}

#[test]
fn names_off_sends_only_listed_tool_names() {
    let rows = [
        ("exec_command", 9),
        ("SENTINEL_custom", 4),
        // How a Codex code cell calls an MCP tool and the listed `web.run`.
        ("SENTINEL_server__SENTINEL_tool", 3),
        ("web__run", 2),
        ("web.run", 1),
        ("mcp__SENTINEL_server__a", 2),
        ("tools.mcp__SENTINEL_server__b", 1),
        // Never a prefix, a suffix or another case of a listed name.
        ("Bash.SENTINEL", 1),
        ("bash__SENTINEL", 1),
        ("BASH", 1),
    ];
    let expected = [
        ("other", 10),
        ("exec_command", 9),
        (HIDDEN_MCP_NAME, 3),
        ("web.run", 3),
    ];
    let expected: Vec<_> = expected.map(|(name, n)| (name.to_string(), n)).into();
    assert_eq!(sent_tools(&rows, OFF), expected);
    // Either label setting alone is not enough to send a name.
    for policy in every_policy().filter(|policy| !policy.names()) {
        assert_eq!(sent_tools(&rows, policy), expected, "{policy:?}");
    }
    let unchanged: Vec<_> = rows.map(|(name, n)| (name.to_string(), n)).into();
    assert_eq!(sent_tools(&rows, ON), unchanged);
}

#[test]
fn names_off_keeps_every_listed_tool_name() {
    let listed: Vec<_> = crate::upload_policy::WINDOW_BUILTINS
        .split_ascii_whitespace()
        .map(|name| (name, 1))
        .collect();
    assert!(listed.len() > 100);
    let expected: Vec<_> = listed
        .iter()
        .map(|(name, n)| (name.to_string(), *n))
        .collect();
    assert_eq!(sent_tools(&listed, OFF), expected);
}

/// From the transcript to the wire: what a Codex session's calls may say.
#[test]
fn a_codex_transcript_sends_no_tool_name_the_user_chose() {
    let dir = crate::test_scratch::ScratchDir::new("codex-labels-off-tools");
    let path = dir.join("session.jsonl");
    let call = |second: u32, kind: &str, name: &str, input: &str| {
        let field = if kind == "function_call" {
            "arguments"
        } else {
            "input"
        };
        json!({"timestamp": format!("2026-08-02T06:00:{second:02}Z"), "type": "response_item",
            "payload": {"type": kind, "name": name, "call_id": format!("call-{second}"), field: input}})
    };
    let lines = [
        json!({"timestamp":"2026-08-02T06:00:00Z","type":"session_meta","payload":{"id":"labels-off-tools"}}),
        call(1, "function_call", "SENTINEL_custom", "{}"),
        call(2, "function_call", "exec_command", "{\"cmd\":\"ls\"}"),
        call(
            3,
            "custom_tool_call",
            "exec",
            "await tools.SENTINEL_server__SENTINEL_tool({}); await tools.web__run({}); \
             my_tools.SENTINEL_word(1)",
        ),
        json!({"timestamp":"2026-08-02T06:01:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":2,"request_count":1},"model":"gpt-5.6"}}}),
    ];
    let text: Vec<_> = lines.iter().map(ToString::to_string).collect();
    std::fs::write(&path, text.join("\n")).unwrap();
    let mut items =
        parse_codex_jsonl_file(&path, "2026-08-02T06:02:00Z", "fp".to_string()).unwrap();
    let before = items[0].activity_summary.clone().unwrap();
    assert!(
        wire(&items[0], ON).contains("SENTINEL"),
        "the names are read"
    );

    apply_upload_policy(SnapshotSource::Codex, &mut items, OFF);
    assert!(!wire(&items[0], OFF).contains("SENTINEL"));
    assert_eq!(
        items[0].tool_usage,
        Some(vec![
            usage("other", 3),
            usage("exec_command", 1),
            usage("web.run", 1)
        ])
    );
    let after = items[0].activity_summary.as_ref().unwrap();
    assert_eq!(after.tool_calls, before.tool_calls);
    assert_eq!(after.mcp_calls, before.mcp_calls);
    assert_eq!(after.shell_commands, before.shell_commands);
}

/// [regress] A finished MCP call whose app name the counts cannot take is
/// listed by its server and tool, spelled as a call's text has them, so the
/// list adds up to the total. With names off it joins the hidden ones.
#[test]
fn a_finished_mcp_call_is_listed_whatever_its_app_is_called() {
    let dir = crate::test_scratch::ScratchDir::new("codex-app-names");
    let path = dir.join("session.jsonl");
    let app = |app: &str, action: &str, tool: &str| {
        json!({"type":"item_completed","item":{"type":"McpToolCall","id":tool,
            "server":"codex_apps","tool":tool,"appName":app,"actionName":action}})
    };
    let payloads = [
        ("session_meta", json!({"id":"app-names"})),
        (
            "response_item",
            json!({"type":"custom_tool_call","name":"exec",
                "input":"await tools.mcp__codex_apps__google_drive_get_document_text({})"}),
        ),
        (
            "event_msg",
            app(
                "Google Drive",
                "get_document_text",
                "google_drive.get_document_text",
            ),
        ),
        ("event_msg", app("Q&A", "ask", "q&a.ask")),
        (
            "event_msg",
            app("GitHub", "get_pr_info", "github.get_pr_info"),
        ),
        (
            "event_msg",
            json!({"type":"item_completed","item":{"type":"CommandExecution","id":"c"}}),
        ),
        (
            "event_msg",
            json!({"type":"token_count","info":{"total_token_usage":{"input_tokens":10,"output_tokens":2},"model":"gpt-5.6"}}),
        ),
    ];
    let text: Vec<_> = (0..)
        .zip(payloads)
        .map(|(ordinal, (kind, payload))| {
            json!({"timestamp":"2026-08-02T06:00:00Z","ordinal":ordinal,"type":kind,"payload":payload})
                .to_string()
        })
        .collect();
    std::fs::write(&path, text.join("\n")).unwrap();
    let items = parse_codex_jsonl_file(&path, "2026-08-02T06:02:00Z", "fp".to_string()).unwrap();
    let sent = |policy| {
        let mut items = items.clone();
        apply_upload_policy(SnapshotSource::Codex, &mut items, policy);
        let summary = items[0].activity_summary.as_ref().unwrap();
        let rows = items[0].tool_usage.clone().unwrap();
        let listed = |rows: &[SnapshotActivityCount]| rows.iter().map(|row| row.count).sum::<u64>();
        assert_eq!(
            rows.iter().map(|row| row.count).sum::<u64>(),
            summary.tool_calls
        );
        assert_eq!(listed(&summary.mcp_tool_counts), summary.mcp_calls);
        assert_eq!((summary.tool_calls, summary.mcp_calls), (4, 3));
        (rows, wire(&items[0], policy))
    };

    let (rows, body) = sent(every_policy().last().unwrap());
    assert_eq!(
        rows,
        [
            usage("exec_command", 1),
            usage("mcp__GitHub__get_pr_info", 1),
            usage("mcp__codex_apps__google_drive_get_document_text", 1),
            usage("mcp__codex_apps__q_a_ask", 1),
        ]
    );
    assert!(!body.contains("Google Drive") && !body.contains("Q&A"));

    let (rows, body) = sent(OFF);
    assert_eq!(rows, [usage(HIDDEN_MCP_NAME, 3), usage("exec_command", 1)]);
    for name in [
        "google_drive",
        "Google",
        "document",
        "q_a",
        "Q&A",
        "codex_apps",
        "GitHub",
        "pr_info",
    ] {
        assert!(!body.contains(name), "{name}");
    }
}

/// An opening file waits with both identities until the first pass picks one:
/// the row it then sends follows the list too.
#[test]
fn names_off_sends_only_listed_tool_names_for_opening_files() {
    let kept = [
        "Read",
        "exec",
        "mcp",
        "unknown",
        "nested_memory",
        "hook_additional_context",
    ];
    let tools = || kept.iter().chain(&["SENTINEL_custom"]);
    for (policy, custom) in [(OFF, "other"), (ON, "SENTINEL_custom")] {
        let policy = SnapshotUploadPolicy {
            session_attribution_enabled: true,
            ..policy
        };
        let mut item = seeded();
        let start = item.session_start.as_mut().unwrap();
        start.policy_applied = false;
        start.opening_request_count = Some(1);
        start.opening_files = Vec::new();
        start.file_candidates = tools()
            .map(|tool| session_start::OpeningFileCandidate {
                row: session_start::SnapshotOpeningFile {
                    request: 2,
                    tool: tool.to_string(),
                    ..Default::default()
                },
                path_hash: Some("hash".to_string()),
                ..Default::default()
            })
            .collect();
        let mut items = vec![item];
        // The second pass meets rows that are already picked.
        for pass in 1..=2 {
            apply_upload_policy(SnapshotSource::Codex, &mut items, policy);
            let sent = &items[0].session_start.as_ref().unwrap().opening_files;
            let sent: Vec<_> = sent.iter().map(|file| file.tool.as_str()).collect();
            let expected: Vec<_> = kept.iter().copied().chain([custom]).collect();
            assert_eq!(sent, expected, "pass {pass}");
        }
        assert_eq!(
            wire(&items[0], policy).contains("SENTINEL_custom"),
            policy.names()
        );
    }
}

/// [privacy] Of the skills a command lists in braces, one with the shape of a
/// key is left out and the others stay, also when it was invoked as well.
#[test]
fn a_skill_in_braces_with_a_key_shape_is_left_out() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}IA{}", "AK", "7Q2M".repeat(4));
    let policy = every_policy().last().unwrap();
    for invoked in [false, true] {
        let mut read = SnapshotAccumulator::new(SnapshotSource::ClaudeCode);
        if invoked {
            read.note_provider_skill(Some(shaped.clone()));
        }
        read.claude_skill_call(
            &serde_json::json!({"id":"read","input":{
                "command":format!("cat skills/{{first,{shaped}}}/SKILL.md")
            }}),
            "Bash",
        );
        assert!(read.skill_detector_incomplete);
        // Also cover a name kept by an older head.
        read.activity_skills.insert(shaped.clone());
        let mut item = seeded();
        item.activity_summary = read.activity_summary();
        assert_eq!(item.activity_summary.as_ref().unwrap().skills.len(), 2);
        apply_upload_policy(
            SnapshotSource::ClaudeCode,
            std::slice::from_mut(&mut item),
            policy,
        );
        let summary = item.activity_summary.unwrap();
        assert_eq!(summary.skills, ["first"], "{invoked}");
        assert_eq!(
            summary.capability_collection_version.as_deref(),
            Some("agent_capability_usage:v1")
        );
    }
}

/// [privacy] An agent's kind and role, the tool of an opening file and a link
/// that hold the shape of a key: the first three go by their shared name, the
/// link is left out, and so is the label of a folder. Under each policy the
/// body equals the one of a session with the shared names, and a second pass
/// changes nothing.
#[test]
fn a_kind_role_opening_tool_or_link_with_a_key_shape_is_hidden() {
    // Made here, so that the repository holds no such text.
    let shaped = format!("{}p_{}", "gh", "kV7q".repeat(5));
    let link = |repository: &str| SessionArtifact {
        kind: "pull_request".to_string(),
        value: format!("https://github.com/example/{repository}/pull/7"),
    };
    let item = |name: &str, tools: [&str; 2], links: Vec<SessionArtifact>| {
        let mut item = seeded();
        // "custom" stands for a hidden name, which has no label.
        let label = Some(name).filter(|name| *name != "custom");
        item.workspace_display_label = label.map(str::to_string);
        item.workspace_label_source = label.map(|_| "fixture".to_string());
        item.repository_label = item.workspace_display_label.clone();
        item.repository_label_source = item.workspace_label_source.clone();
        item.attribution_facts[0].value = name.to_string();
        item.origin.as_mut().unwrap().agent_role = Some(name.to_string());
        item.session_artifacts.extend(links);
        let start = item.session_start.as_mut().unwrap();
        start.opening_request_count = Some(1);
        start.file_candidates = (tools.iter())
            .map(|tool| session_start::OpeningFileCandidate {
                row: session_start::SnapshotOpeningFile {
                    request: 2,
                    tool: tool.to_string(),
                    ..Default::default()
                },
                path_hash: Some("hash".to_string()),
                ..Default::default()
            })
            .collect();
        item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, &item);
        item
    };
    for policy in every_policy() {
        let sent = |mut item: SnapshotItem| {
            apply_upload_policy(
                SnapshotSource::ClaudeCode,
                std::slice::from_mut(&mut item),
                policy,
            );
            let once = wire(&item, policy);
            apply_upload_policy(
                SnapshotSource::ClaudeCode,
                std::slice::from_mut(&mut item),
                policy,
            );
            assert_eq!(wire(&item, policy), once, "{policy:?}");
            once
        };
        let connector = format!("mcp__{shaped}__open");
        let hidden = sent(item(
            &shaped,
            [&shaped, &connector],
            vec![link(&shaped), link("r")],
        ));
        assert!(!hidden.contains(&shaped), "{policy:?}");
        assert_eq!(
            hidden,
            sent(item("custom", ["other", "mcp"], vec![link("r")])),
            "{policy:?}"
        );
    }
    // The tool of an opening file alone gives no new fingerprint, so no upload.
    let mut opened = [item("custom", [&shaped, "mcp"], Vec::new())];
    let fingerprint = opened[0].snapshot_fingerprint.clone();
    let policy = every_policy().last().unwrap();
    apply_upload_policy(SnapshotSource::ClaudeCode, &mut opened, policy);
    assert!(!wire(&opened[0], policy).contains(&shaped));
    assert_eq!(opened[0].snapshot_fingerprint, fingerprint);
}
