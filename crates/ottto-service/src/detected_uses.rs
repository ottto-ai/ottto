//! Aggregation of local session snapshots into per-destination "detected uses".
//!
//! The Companion's "Detected Uses" panel lists every billing destination a
//! source has actually routed to, keyed by
//! `(gateway_provider, plan_fingerprint, account_identifier_hash)` — the same
//! triple the Swift `DetectedUse.id` joins on. This module turns the v6
//! snapshot batch (`usage_buckets` → per-hour `model_usage` rows with hoisted
//! attribution) into that grouped view.
//!
//! Quota fields are intentionally left `Unknown`/`None` here: live quota is the
//! authoritative `agent_status` channel and is overlaid onto the matching
//! destination in the daemon's health assembly (see `lib.rs`), never smeared
//! across historical destinations.
//!
//! The daemon's snapshot scan is incremental — a steady-state cycle only
//! re-parses files that changed — so [`aggregate_detected_uses`] over one
//! cycle's snapshots is a *delta*. [`merge_detected_uses`] folds that delta
//! into the persisted cache so historical destinations are not clobbered.

use std::collections::BTreeMap;

use ottto_protocol::{DetectedUse, DetectedUseQuotaWindowState, DetectedUseTokenSample};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

use crate::snapshots::{SnapshotItem, SnapshotModelUsage, SnapshotRequestEvidence};

/// Maximum number of token-volume sparkline points retained per destination,
/// most recent first dropped from the front. Bounds the cache file size.
const MAX_TOKEN_SAMPLES: usize = 24;

/// Destinations whose most recent activity is older than this window are pruned
/// on the next merge. The merge unions groups by key with no natural expiry, so
/// without this a stale or once-misclassified destination (e.g. a one-off
/// gateway misread months ago) would linger on the card forever. A pruned
/// destination re-appears the moment it is used again.
pub const DETECTED_USE_RETENTION_DAYS: i64 = 90;

/// Grouping key matching the Companion's `DetectedUse.id`:
/// `(gateway_provider, plan_fingerprint, account_identifier_hash)`, plus the
/// account's organization. The account is each row's proven account, or each
/// share's for a row split across accounts, and the organization is the one
/// its request evidence names. Usage with no proven account keys on empty
/// strings: one unidentified destination per gateway and plan, never folded
/// into a named account.
type GroupKey = (String, String, String, String);

/// Aggregate one scan cycle's snapshots into detected uses, one entry per
/// `(gateway_provider, plan_fingerprint, account_identifier_hash)` group.
pub fn aggregate_detected_uses(snapshots: &[SnapshotItem]) -> Vec<DetectedUse> {
    let mut groups: BTreeMap<GroupKey, GroupBuilder> = BTreeMap::new();
    for snapshot in snapshots {
        for bucket in &snapshot.usage_buckets {
            for row in &bucket.model_usage {
                let gateway_provider = row_gateway_provider(row);
                let plan_fingerprint = row_plan_fingerprint(row);
                let subscription_product = row_subscription_product(row);
                // last_seen prefers the bucket's last activity, then the
                // snapshot's, then the bucket start so the field is always set.
                let candidate = bucket
                    .last_activity_at
                    .clone()
                    .or_else(|| snapshot.source_last_activity_at.clone())
                    .unwrap_or_else(|| bucket.bucket_start.clone());
                for share in row_account_shares(row, &snapshot.request_evidence) {
                    let key = (
                        gateway_provider.clone(),
                        plan_fingerprint.clone().unwrap_or_default(),
                        share.account.clone().unwrap_or_default(),
                        share.organization.clone().unwrap_or_default(),
                    );
                    let builder = groups.entry(key).or_default();
                    builder.gateway_provider = gateway_provider.clone();
                    builder.account_identifier_hash = share.account;
                    builder.organization_identifier_hash = share.organization;
                    if builder.plan_fingerprint.is_none() {
                        builder.plan_fingerprint = plan_fingerprint.clone();
                    }
                    if builder.subscription_product.is_none() {
                        builder.subscription_product = subscription_product.clone();
                    }
                    *builder
                        .bucket_tokens
                        .entry(bucket.bucket_start.clone())
                        .or_insert(0) += share.tokens;
                    if builder
                        .last_seen_at
                        .as_ref()
                        .map(|current| &candidate > current)
                        .unwrap_or(true)
                    {
                        builder.last_seen_at = Some(candidate.clone());
                    }
                }
            }
        }
    }

    groups
        .into_values()
        .map(GroupBuilder::into_detected_use)
        .collect()
}

/// The persisted cache to merge into, or nothing when it predates per-account
/// destinations: a cache whose every entry lacks an account was written by a
/// daemon that never filled one, so its single record holds all of a source's
/// usage. It is dropped once a fresh delta names an account, so that record
/// does not linger as an "unidentified" destination for the whole retention.
pub fn without_pre_account_cache(
    existing: Vec<DetectedUse>,
    fresh: &[DetectedUse],
) -> Vec<DetectedUse> {
    let named = |entries: &[DetectedUse]| {
        entries
            .iter()
            .any(|entry| entry.account_identifier_hash.is_some())
    };
    if !existing.is_empty() && !named(&existing) && named(fresh) {
        Vec::new()
    } else {
        existing
    }
}

/// Fold a freshly aggregated delta into the persisted detected uses. Groups are
/// unioned by key; for an overlapping group the `fresh` scalar fields win
/// (it is the more recent observation) and token samples are merged by bucket
/// start — a re-scanned bucket overrides the stored value (the daemon recomputes
/// the whole session on any change), while buckets only present in `existing`
/// (older, no longer re-scanned) are retained.
pub fn merge_detected_uses(
    existing: Vec<DetectedUse>,
    fresh: Vec<DetectedUse>,
    now: OffsetDateTime,
    retention: Duration,
) -> Vec<DetectedUse> {
    let mut by_key: BTreeMap<GroupKey, DetectedUse> = BTreeMap::new();
    for entry in existing.into_iter().chain(fresh) {
        let key = detected_use_key(&entry);
        match by_key.remove(&key) {
            Some(previous) => {
                by_key.insert(key, merge_pair(previous, entry));
            }
            None => {
                by_key.insert(key, entry);
            }
        }
    }
    prune_stale_detected_uses(by_key.into_values().collect(), now, retention)
}

pub fn prune_stale_detected_uses(
    entries: Vec<DetectedUse>,
    now: OffsetDateTime,
    retention: Duration,
) -> Vec<DetectedUse> {
    let cutoff = now - retention;
    entries
        .into_iter()
        .filter(|entry| detected_use_is_fresh(entry, cutoff))
        .collect()
}

/// Retain a destination unless its last activity is strictly older than
/// `cutoff`. Empty or unparseable timestamps are kept — we never prune on an
/// ambiguous timestamp, only on one we can confirm is stale.
fn detected_use_is_fresh(entry: &DetectedUse, cutoff: OffsetDateTime) -> bool {
    match OffsetDateTime::parse(entry.last_seen_at.trim(), &Rfc3339) {
        Ok(seen) => seen >= cutoff,
        Err(_) => true,
    }
}

#[derive(Default)]
struct GroupBuilder {
    gateway_provider: String,
    plan_fingerprint: Option<String>,
    account_identifier_hash: Option<String>,
    organization_identifier_hash: Option<String>,
    subscription_product: Option<String>,
    bucket_tokens: BTreeMap<String, u64>,
    last_seen_at: Option<String>,
}

impl GroupBuilder {
    fn into_detected_use(self) -> DetectedUse {
        let account_label = self
            .subscription_product
            .as_deref()
            .map(|product| humanize_plan(product, &self.gateway_provider));
        DetectedUse {
            gateway_provider: self.gateway_provider,
            plan_fingerprint: self.plan_fingerprint,
            account_identifier_hash: self.account_identifier_hash,
            organization_identifier_hash: self.organization_identifier_hash,
            subscription_product: self.subscription_product,
            account_label,
            last_seen_at: self.last_seen_at.unwrap_or_default(),
            token_volume_recent: recent_samples(self.bucket_tokens),
            quota_window_state: DetectedUseQuotaWindowState::Unknown,
            quota_used_percent: None,
            quota_resets_at: None,
        }
    }
}

fn detected_use_key(entry: &DetectedUse) -> GroupKey {
    (
        entry.gateway_provider.clone(),
        entry.plan_fingerprint.clone().unwrap_or_default(),
        entry.account_identifier_hash.clone().unwrap_or_default(),
        entry
            .organization_identifier_hash
            .clone()
            .unwrap_or_default(),
    )
}

fn merge_pair(previous: DetectedUse, incoming: DetectedUse) -> DetectedUse {
    let mut samples: BTreeMap<String, u64> = previous
        .token_volume_recent
        .into_iter()
        .map(|sample| (sample.at, sample.tokens))
        .collect();
    for sample in incoming.token_volume_recent {
        samples.insert(sample.at, sample.tokens);
    }
    let last_seen_at = if incoming.last_seen_at >= previous.last_seen_at {
        incoming.last_seen_at
    } else {
        previous.last_seen_at
    };
    DetectedUse {
        gateway_provider: incoming.gateway_provider,
        plan_fingerprint: incoming.plan_fingerprint.or(previous.plan_fingerprint),
        account_identifier_hash: incoming
            .account_identifier_hash
            .or(previous.account_identifier_hash),
        organization_identifier_hash: incoming
            .organization_identifier_hash
            .or(previous.organization_identifier_hash),
        subscription_product: incoming
            .subscription_product
            .or(previous.subscription_product),
        account_label: incoming.account_label.or(previous.account_label),
        last_seen_at,
        token_volume_recent: recent_samples(samples),
        // Quota is overlaid live in the health assembly, not persisted, so the
        // aggregated (Unknown/None) values carry through unchanged.
        quota_window_state: incoming.quota_window_state,
        quota_used_percent: incoming.quota_used_percent,
        quota_resets_at: incoming.quota_resets_at,
    }
}

/// Keep the most recent [`MAX_TOKEN_SAMPLES`] buckets, in chronological order.
/// `BTreeMap` iterates ascending by bucket-start string (RFC3339, so lexical
/// order is chronological).
fn recent_samples(bucket_tokens: BTreeMap<String, u64>) -> Vec<DetectedUseTokenSample> {
    let skip = bucket_tokens.len().saturating_sub(MAX_TOKEN_SAMPLES);
    bucket_tokens
        .into_iter()
        .skip(skip)
        .map(|(at, tokens)| DetectedUseTokenSample { at, tokens })
        .collect()
}

/// Gateway for a row: its own `gateway_provider`, else `model_provider`
/// (Codex rows omit gateway but always carry `model_provider="openai"`), else
/// the Anthropic default.
fn row_gateway_provider(row: &SnapshotModelUsage) -> String {
    row.gateway_provider
        .clone()
        .filter(|value| !value.is_empty())
        .or_else(|| row.model_provider.clone().filter(|value| !value.is_empty()))
        .unwrap_or_else(|| "anthropic".to_string())
}

/// `subscription_product` for a row: top-level field first, then the
/// `subscription_product` selector — mirrors the backend's
/// `_subscription_product_from_item`.
fn row_subscription_product(row: &SnapshotModelUsage) -> Option<String> {
    row.subscription_product
        .clone()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            row.selector_context
                .get("subscription_product")
                .filter(|value| !value.is_empty())
                .cloned()
        })
}

/// `plan_fingerprint` for a row, matching the backend formula in
/// `session_snapshots/service.py`: `"{subscription_product}::{plan_window_bucket}"`
/// only when both halves are present and non-empty, else `None`.
fn row_plan_fingerprint(row: &SnapshotModelUsage) -> Option<String> {
    let subscription_product = row_subscription_product(row);
    let plan_window_bucket = row
        .selector_context
        .get("plan_window_bucket")
        .filter(|value| !value.is_empty());
    match (subscription_product, plan_window_bucket) {
        (Some(product), Some(bucket)) => Some(format!("{product}::{bucket}")),
        _ => None,
    }
}

/// One proven account's share of a row's tokens; `organization` only with an
/// account.
struct AccountShare {
    account: Option<String>,
    organization: Option<String>,
    tokens: u64,
}

/// A row's tokens by proven account: one share for a row with a single
/// identity (or none), or each exact share of a row split across accounts. The
/// organization is the one the share's request evidence names. An empty hash
/// is none.
fn row_account_shares(
    row: &SnapshotModelUsage,
    evidence: &[SnapshotRequestEvidence],
) -> Vec<AccountShare> {
    let share = |account: Option<&String>, evidence_ref: Option<u16>, tokens: u64| {
        let account = account.filter(|value| !value.is_empty()).cloned();
        let organization = account.as_ref().and_then(|_| {
            evidence
                .get(usize::from(evidence_ref?))?
                .provider_workspace_hash
                .clone()
                .filter(|value| !value.is_empty())
        });
        AccountShare {
            account,
            organization,
            tokens,
        }
    };
    match row.identity_parts.as_deref() {
        Some(parts) if !parts.is_empty() => parts
            .iter()
            .map(|part| {
                let tokens = part
                    .input_tokens
                    .saturating_add(part.output_tokens)
                    .saturating_add(part.cache_read_tokens)
                    .saturating_add(part.cache_creation_5m_tokens)
                    .saturating_add(part.cache_creation_1h_tokens)
                    .saturating_add(part.unattributed_total_tokens);
                share(
                    part.account_identifier_hash.as_ref(),
                    part.evidence_ref,
                    tokens,
                )
            })
            .collect(),
        _ => vec![share(
            row.account_identifier_hash.as_ref(),
            row.evidence_ref,
            row_total_tokens(row),
        )],
    }
}

/// Reasoning tokens are a part of `output_tokens` for Codex and Claude, so
/// they are not added again.
pub(crate) fn row_total_tokens(row: &SnapshotModelUsage) -> u64 {
    row.input_tokens
        .saturating_add(row.output_tokens)
        .saturating_add(row.cache_read_tokens)
        .saturating_add(row.cache_creation_5m_tokens)
        .saturating_add(row.cache_creation_1h_tokens)
        .saturating_add(row.unattributed_total_tokens)
}

/// Human-readable label for a plan slug. Known plans get a curated label; any
/// other value is title-cased so the panel never shows a bare lowercase slug.
/// A `chatgpt_`/`claude_` prefix is dropped. Plan ids keep their old names:
/// Claude `max_5x` is Max and `max_20x` is Ultra; ChatGPT `team` is Business
/// and `prolite`/`pro`/`promax` are Pro 100/200/500.
fn humanize_plan(product: &str, gateway_provider: &str) -> String {
    let product = product.trim();
    let lower = product.to_ascii_lowercase();
    let chatgpt = lower.starts_with("chatgpt_");
    let prefix = if chatgpt {
        "chatgpt_".len()
    } else if lower.starts_with("claude_") {
        "claude_".len()
    } else {
        0
    };
    let openai = chatgpt || gateway_provider.eq_ignore_ascii_case("openai");
    match &lower[prefix..] {
        "team" if openai => "Business".to_string(),
        "pro" if openai => "Pro 200".to_string(),
        "prolite" => "Pro 100".to_string(),
        "promax" => "Pro 500".to_string(),
        "max_5x" => "Max".to_string(),
        "max_20x" => "Ultra".to_string(),
        "max" => "Max or Ultra".to_string(),
        "pro" => "Pro".to_string(),
        "team" => "Team".to_string(),
        "team_standard" => "Team Standard".to_string(),
        "team_premium" => "Team Premium".to_string(),
        "plus" => "Plus".to_string(),
        "enterprise" => "Enterprise".to_string(),
        "business" => "Business".to_string(),
        "free" => "Free".to_string(),
        _ => title_case(&product[prefix..]),
    }
}

fn title_case(value: &str) -> String {
    value
        .split_whitespace()
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshots::{SnapshotProvenance, SnapshotUsageBucket};

    fn model_usage(
        gateway_provider: Option<&str>,
        model_provider: Option<&str>,
        subscription_product: Option<&str>,
        plan_window_bucket: Option<&str>,
        input_tokens: u64,
        output_tokens: u64,
    ) -> SnapshotModelUsage {
        let mut selector_context = BTreeMap::new();
        if let Some(bucket) = plan_window_bucket {
            selector_context.insert("plan_window_bucket".to_string(), bucket.to_string());
        }
        SnapshotModelUsage {
            evidence_ref: None,
            identity_parts: None,
            model: "test-model".to_string(),
            input_tokens,
            output_tokens,
            cache_read_tokens: 0,
            cache_creation_5m_tokens: 0,
            cache_creation_1h_tokens: 0,
            reasoning_output_tokens: 0,
            reasoning_effort: None,
            unattributed_total_tokens: 0,
            request_count: 1,
            selector_context,
            selector_sources: BTreeMap::new(),
            auth_mode: None,
            billing_channel: None,
            billing_provider: None,
            gateway_provider: gateway_provider.map(str::to_string),
            model_provider: model_provider.map(str::to_string),
            subscription_product: subscription_product.map(str::to_string),
            account_identifier_hash: None,
            cost_usd: None,
            input_cost_usd: None,
            output_cost_usd: None,
            cache_read_cost_usd: None,
            cache_creation_cost_usd: None,
        }
    }

    fn usage_bucket(
        bucket_start: &str,
        last_activity_at: &str,
        rows: Vec<SnapshotModelUsage>,
    ) -> SnapshotUsageBucket {
        SnapshotUsageBucket {
            bucket_start: bucket_start.to_string(),
            model_usage: rows,
            first_activity_at: Some(bucket_start.to_string()),
            last_activity_at: Some(last_activity_at.to_string()),
        }
    }

    fn snapshot(
        source_session_id: &str,
        source_last_activity_at: &str,
        usage_buckets: Vec<SnapshotUsageBucket>,
    ) -> SnapshotItem {
        SnapshotItem {
            evidence_basis: None,
            request_evidence: Vec::new(),
            request_identity_refusals: 0,
            claude_org_markers: None,
            claude_account_withheld_reason: None,
            claude_account_display: None,
            source_session_id: source_session_id.to_string(),
            snapshot_fingerprint: format!("fp-{source_session_id}"),
            status: "active".to_string(),
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_creation_5m_tokens: 0,
            cache_creation_1h_tokens: 0,
            reasoning_output_tokens: 0,
            unattributed_total_tokens: 0,
            request_count: 0,
            usage_accounting_contract: None,
            removed_request_count: None,
            removed_usage: None,
            telemetry_owned_complete: None,
            resolver_conflict_count: None,
            claude_money: None,
            session_account_evidence: None,
            claude_usage_request_ids: std::collections::BTreeSet::new(),
            claude_usage_occurrences: std::collections::BTreeMap::new(),
            request_contributions: Box::new([]),
            cache_observations: None,
            cache_pause_counts: None,
            context_size_counts: None,
            claude_subagent_builtin: None,
            cache_observations_state: None,
            cache_base_head_etag: None,
            cache_conflict_answer: None,
            cache_requests: Vec::new(),
            cache_requests_complete: true,
            avg_duration_ms: None,
            avg_time_to_first_token_ms: None,
            max_duration_ms: None,
            max_time_to_first_token_ms: None,
            peak_context_fill_tokens: None,
            first_turn_context_tokens: None,
            last_turn_context_tokens: None,
            context_request_count: None,
            active_seconds: None,
            claude_active_seconds: None,
            claude_counted_request_candidates: None,
            first_turn_context_window_tokens: None,
            peak_context_fill_window_tokens: None,
            last_turn_context_window_tokens: None,
            compaction_count: None,
            compaction_timestamps: Vec::new(),
            compaction_events: Vec::new(),
            first_own_request_at: None,
            local_context_points: Vec::new(),
            compaction_total_pre_tokens: None,
            compaction_total_post_tokens: None,
            compaction_total_cumulative_dropped_tokens: None,
            compaction_total_duration_ms: None,
            context_curve: None,
            claude_context_curve_boundaries: Vec::new(),
            claude_context_curve_identity_complete: false,
            claude_context_curve_request_index_complete: false,
            claude_context_curve_owned_start_proven: false,
            claude_file_birth: Default::default(),
            claude_file_birth_verdict: None,
            activity_summary: None,
            tool_usage: None,
            tool_usage_truncated: false,
            session_start: None,
            model_usage: Vec::new(),
            usage_buckets,
            cost: None,
            session_display_name: None,
            session_display_name_source: None,
            source_started_at: None,
            source_ended_at: None,
            source_last_activity_at: Some(source_last_activity_at.to_string()),
            collected_at: "2026-05-28T12:00:00Z".to_string(),
            workspace_hash: None,
            workspace_display_label: None,
            workspace_label_source: None,
            repository_hash: None,
            repository_label: None,
            repository_label_source: None,
            repository_identity_source: None,
            workspace_kind: None,
            source_file_fingerprint: None,
            session_artifacts: Vec::new(),
            provenance: SnapshotProvenance {
                collector: "test".to_string(),
                source_file_count: 1,
                input_token_scope: None,
                state_total_tokens: None,
                state_archived: None,
            },
            origin: None,
            originator: None,
            host_dispatch: None,
            attribution_facts: Vec::new(),
        }
    }

    #[test]
    fn aggregates_vertex_and_subscription_claude_into_two_groups() {
        // A single Claude Code session that mixed providers (the `cvon`/`cvoff`
        // case): some turns billed to Vertex, some to the 1P subscription. Each
        // turn's gateway comes from the message-id prefix; neither carries a
        // plan_window_bucket, so plan_fingerprint is None for both and the two
        // destinations differ only by gateway_provider.
        let snapshots = vec![snapshot(
            "claude-session",
            "2026-05-28T09:30:00Z",
            vec![
                usage_bucket(
                    "2026-05-28T08:00:00Z",
                    "2026-05-28T08:45:00Z",
                    vec![model_usage(
                        Some("vertex"),
                        Some("anthropic"),
                        None,
                        None,
                        1000,
                        200,
                    )],
                ),
                usage_bucket(
                    "2026-05-28T09:00:00Z",
                    "2026-05-28T09:30:00Z",
                    vec![model_usage(
                        Some("anthropic"),
                        Some("anthropic"),
                        None,
                        None,
                        500,
                        100,
                    )],
                ),
            ],
        )];

        let detected = aggregate_detected_uses(&snapshots);
        assert_eq!(detected.len(), 2);

        let vertex = detected
            .iter()
            .find(|use_entry| use_entry.gateway_provider == "vertex")
            .expect("vertex group present");
        assert_eq!(vertex.plan_fingerprint, None);
        assert_eq!(vertex.account_identifier_hash, None);
        assert_eq!(vertex.subscription_product, None);
        assert_eq!(vertex.account_label, None);
        assert_eq!(vertex.last_seen_at, "2026-05-28T08:45:00Z");
        assert_eq!(vertex.token_volume_recent.len(), 1);
        assert_eq!(vertex.token_volume_recent[0].at, "2026-05-28T08:00:00Z");
        assert_eq!(vertex.token_volume_recent[0].tokens, 1200);
        assert_eq!(
            vertex.quota_window_state,
            DetectedUseQuotaWindowState::Unknown
        );
        assert_eq!(vertex.quota_used_percent, None);

        let anthropic = detected
            .iter()
            .find(|use_entry| use_entry.gateway_provider == "anthropic")
            .expect("anthropic group present");
        assert_eq!(anthropic.token_volume_recent[0].tokens, 600);
        assert_eq!(anthropic.last_seen_at, "2026-05-28T09:30:00Z");
    }

    fn named_usage(
        account: Option<&str>,
        evidence_ref: Option<u16>,
        input_tokens: u64,
    ) -> SnapshotModelUsage {
        let mut row = model_usage(
            Some("anthropic"),
            Some("anthropic"),
            Some("claude_max_20x"),
            None,
            input_tokens,
            0,
        );
        row.account_identifier_hash = account.map(str::to_string);
        row.evidence_ref = evidence_ref;
        row
    }

    fn share(
        account: Option<&str>,
        evidence_ref: Option<u16>,
        input_tokens: u64,
    ) -> crate::snapshots::SnapshotIdentityPart {
        crate::snapshots::SnapshotIdentityPart {
            account_identifier_hash: account.map(str::to_string),
            evidence_ref,
            input_tokens,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_creation_5m_tokens: 0,
            cache_creation_1h_tokens: 0,
            reasoning_output_tokens: 0,
            unattributed_total_tokens: 0,
            request_count: 1,
            cost_usd: None,
            input_cost_usd: None,
            output_cost_usd: None,
            cache_read_cost_usd: None,
            cache_creation_cost_usd: None,
        }
    }

    fn organization(hash: &str) -> SnapshotRequestEvidence {
        SnapshotRequestEvidence {
            identity_basis: "telemetry".to_string(),
            provider_workspace_hash: Some(hash.to_string()),
            account_source: None,
        }
    }

    /// [behaviour] Claude usage is one destination per proven account and
    /// organization, with a split row divided by its exact shares. Usage with
    /// no proven account stays in its own unidentified destination, with no
    /// organization, never in a named one.
    #[test]
    fn claude_usage_is_a_destination_per_account_and_organization() {
        let mut split = named_usage(None, None, 0);
        split.identity_parts = Some(vec![
            share(Some("acct-a"), Some(1), 30),
            share(None, Some(1), 7),
        ]);
        let mut first = snapshot(
            "one",
            "2026-11-24T10:30:00Z",
            vec![usage_bucket(
                "2026-11-24T10:00:00Z",
                "2026-11-24T10:30:00Z",
                vec![
                    named_usage(Some("acct-a"), Some(0), 100),
                    named_usage(Some("acct-b"), Some(0), 40),
                    split,
                ],
            )],
        );
        first.request_evidence = vec![organization("org-1"), organization("org-2")];
        let second = snapshot(
            "two",
            "2026-11-24T10:40:00Z",
            vec![usage_bucket(
                "2026-11-24T10:00:00Z",
                "2026-11-24T10:40:00Z",
                vec![named_usage(None, None, 5), named_usage(Some(""), None, 1)],
            )],
        );

        let detected = aggregate_detected_uses(&[first, second]);
        let mut by_account = detected
            .iter()
            .map(|entry| {
                assert_eq!(entry.gateway_provider, "anthropic");
                assert_eq!(entry.plan_fingerprint, None);
                assert_eq!(
                    entry.subscription_product.as_deref(),
                    Some("claude_max_20x")
                );
                assert_eq!(entry.account_label.as_deref(), Some("Ultra"));
                (
                    entry.account_identifier_hash.as_deref(),
                    entry.organization_identifier_hash.as_deref(),
                    entry.token_volume_recent[0].tokens,
                )
            })
            .collect::<Vec<_>>();
        by_account.sort();
        assert_eq!(
            by_account,
            [
                (None, None, 13),
                (Some("acct-a"), Some("org-1"), 100),
                (Some("acct-a"), Some("org-2"), 30),
                (Some("acct-b"), Some("org-1"), 40),
            ]
        );
    }

    /// [behaviour] A cache from before per-account destinations holds all of
    /// a source's usage in unnamed records. It is dropped once a delta names
    /// an account, and kept otherwise.
    #[test]
    fn a_pre_account_cache_is_dropped_once_an_account_is_named() {
        let unnamed = detected_use("anthropic", "2026-11-24T09:00:00Z");
        let mut named = detected_use("anthropic", "2026-11-24T10:00:00Z");
        named.account_identifier_hash = Some("acct-a".to_string());

        let reset = without_pre_account_cache(vec![unnamed.clone()], std::slice::from_ref(&named));
        assert!(reset.is_empty());
        let unchanged =
            without_pre_account_cache(vec![unnamed.clone()], std::slice::from_ref(&unnamed));
        assert_eq!(unchanged, std::slice::from_ref(&unnamed));
        let current = without_pre_account_cache(
            vec![unnamed.clone(), named.clone()],
            std::slice::from_ref(&named),
        );
        assert_eq!(current.len(), 2, "a cache that names an account is current");
    }

    #[test]
    fn reasoning_tokens_are_not_counted_on_top_of_output() {
        let mut row = model_usage(Some("anthropic"), Some("anthropic"), None, None, 1000, 900);
        row.reasoning_output_tokens = 300;
        let snapshots = vec![snapshot(
            "claude-thinking",
            "2026-05-28T08:45:00Z",
            vec![usage_bucket(
                "2026-05-28T08:00:00Z",
                "2026-05-28T08:45:00Z",
                vec![row],
            )],
        )];

        let detected = aggregate_detected_uses(&snapshots);
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].token_volume_recent[0].tokens, 1900);
    }

    #[test]
    fn codex_personal_pro_and_team_surface_as_separate_detected_uses() {
        // THE KEY CASE: Codex history with a Personal Pro context and a Acme
        // Team context under the same OpenAI identity. plan_type and the
        // secondary-reset day bucket differ, so the plan_fingerprints differ and
        // the two MUST surface as distinct detected uses (never collapsed onto a
        // single account_id). Gateway falls back to model_provider="openai" for
        // both since Codex rows carry no gateway_provider.
        let snapshots = vec![
            snapshot(
                "codex-pro",
                "2026-05-27T10:30:00Z",
                vec![usage_bucket(
                    "2026-05-27T10:00:00Z",
                    "2026-05-27T10:30:00Z",
                    vec![model_usage(
                        None,
                        Some("openai"),
                        Some("pro"),
                        Some("20598"),
                        3000,
                        400,
                    )],
                )],
            ),
            snapshot(
                "codex-team",
                "2026-05-27T14:34:00Z",
                vec![usage_bucket(
                    "2026-05-27T14:00:00Z",
                    "2026-05-27T14:34:00Z",
                    vec![model_usage(
                        None,
                        Some("openai"),
                        Some("team"),
                        Some("20607"),
                        8000,
                        900,
                    )],
                )],
            ),
        ];

        let detected = aggregate_detected_uses(&snapshots);
        assert_eq!(detected.len(), 2);

        let pro = detected
            .iter()
            .find(|use_entry| use_entry.subscription_product.as_deref() == Some("pro"))
            .expect("personal pro group present");
        assert_eq!(pro.gateway_provider, "openai");
        assert_eq!(pro.plan_fingerprint.as_deref(), Some("pro::20598"));
        assert_eq!(pro.account_label.as_deref(), Some("Pro 200"));
        assert_eq!(pro.account_identifier_hash, None);

        let team = detected
            .iter()
            .find(|use_entry| use_entry.subscription_product.as_deref() == Some("team"))
            .expect("team group present");
        assert_eq!(team.gateway_provider, "openai");
        assert_eq!(team.plan_fingerprint.as_deref(), Some("team::20607"));
        assert_eq!(team.account_label.as_deref(), Some("Business"));

        // Distinct fingerprints prove the dual-destination split holds.
        assert_ne!(pro.plan_fingerprint, team.plan_fingerprint);
    }

    /// [behaviour] Plan labels use the current Claude and ChatGPT plan names
    /// while the plan ids keep their old names.
    #[test]
    fn humanize_plan_uses_current_plan_names() {
        for (product, gateway, label) in [
            ("max_5x", "anthropic", "Max"),
            ("claude_max_20x", "anthropic", "Ultra"),
            ("max", "anthropic", "Max or Ultra"),
            ("team", "anthropic", "Team"),
            ("team_premium", "anthropic", "Team Premium"),
            ("pro", "anthropic", "Pro"),
            ("team", "openai", "Business"),
            ("chatgpt_team", "", "Business"),
            ("pro", "openai", "Pro 200"),
            ("prolite", "openai", "Pro 100"),
            ("promax", "openai", "Pro 500"),
            ("chatgpt_plus", "openai", "Plus"),
            ("go", "openai", "Go"),
            ("edu", "openai", "Edu"),
            ("ChatGPT Plus", "openai", "ChatGPT Plus"),
        ] {
            assert_eq!(
                humanize_plan(product, gateway),
                label,
                "{product} on {gateway}"
            );
        }
    }

    #[test]
    fn subscription_product_falls_back_to_selector_context() {
        // The Codex contract also exposes subscription_product via the selector;
        // a row that only carries it there must still produce a fingerprint.
        let mut row = model_usage(None, Some("openai"), None, Some("20598"), 10, 1);
        row.selector_context
            .insert("subscription_product".to_string(), "pro".to_string());
        let detected = aggregate_detected_uses(&[snapshot(
            "codex",
            "2026-05-27T10:30:00Z",
            vec![usage_bucket(
                "2026-05-27T10:00:00Z",
                "2026-05-27T10:30:00Z",
                vec![row],
            )],
        )]);
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].plan_fingerprint.as_deref(), Some("pro::20598"));
        assert_eq!(detected[0].subscription_product.as_deref(), Some("pro"));
    }

    #[test]
    fn merge_unions_groups_and_refreshes_recent_samples() {
        let existing = vec![DetectedUse {
            gateway_provider: "openai".to_string(),
            plan_fingerprint: Some("pro::20598".to_string()),
            account_identifier_hash: None,
            organization_identifier_hash: None,
            subscription_product: Some("pro".to_string()),
            account_label: Some("Pro".to_string()),
            last_seen_at: "2026-05-26T10:00:00Z".to_string(),
            token_volume_recent: vec![
                DetectedUseTokenSample {
                    at: "2026-05-26T08:00:00Z".to_string(),
                    tokens: 100,
                },
                DetectedUseTokenSample {
                    at: "2026-05-26T09:00:00Z".to_string(),
                    tokens: 200,
                },
            ],
            quota_window_state: DetectedUseQuotaWindowState::Unknown,
            quota_used_percent: None,
            quota_resets_at: None,
        }];
        // Fresh re-scan: the pro group's 09:00 bucket recomputed (overrides 200),
        // plus a brand-new team group that must be added, not dropped.
        let fresh = aggregate_detected_uses(&[
            snapshot(
                "codex-pro",
                "2026-05-26T11:00:00Z",
                vec![usage_bucket(
                    "2026-05-26T09:00:00Z",
                    "2026-05-26T11:00:00Z",
                    vec![model_usage(
                        None,
                        Some("openai"),
                        Some("pro"),
                        Some("20598"),
                        999,
                        0,
                    )],
                )],
            ),
            snapshot(
                "codex-team",
                "2026-05-27T14:34:00Z",
                vec![usage_bucket(
                    "2026-05-27T14:00:00Z",
                    "2026-05-27T14:34:00Z",
                    vec![model_usage(
                        None,
                        Some("openai"),
                        Some("team"),
                        Some("20607"),
                        8000,
                        900,
                    )],
                )],
            ),
        ]);

        let now = OffsetDateTime::parse("2026-05-27T15:00:00Z", &Rfc3339).unwrap();
        let merged = merge_detected_uses(
            existing,
            fresh,
            now,
            Duration::days(DETECTED_USE_RETENTION_DAYS),
        );
        assert_eq!(merged.len(), 2);

        let pro = merged
            .iter()
            .find(|use_entry| use_entry.subscription_product.as_deref() == Some("pro"))
            .expect("pro group retained");
        assert_eq!(pro.token_volume_recent.len(), 2);
        // 08:00 bucket retained from the cache; 09:00 overridden by the recompute.
        assert_eq!(pro.token_volume_recent[0].at, "2026-05-26T08:00:00Z");
        assert_eq!(pro.token_volume_recent[0].tokens, 100);
        assert_eq!(pro.token_volume_recent[1].at, "2026-05-26T09:00:00Z");
        assert_eq!(pro.token_volume_recent[1].tokens, 999);
        assert_eq!(pro.last_seen_at, "2026-05-26T11:00:00Z");

        assert!(merged
            .iter()
            .any(|use_entry| use_entry.subscription_product.as_deref() == Some("team")));
    }

    fn detected_use(gateway: &str, last_seen_at: &str) -> DetectedUse {
        DetectedUse {
            gateway_provider: gateway.to_string(),
            plan_fingerprint: None,
            account_identifier_hash: None,
            organization_identifier_hash: None,
            subscription_product: None,
            account_label: None,
            last_seen_at: last_seen_at.to_string(),
            token_volume_recent: Vec::new(),
            quota_window_state: DetectedUseQuotaWindowState::Unknown,
            quota_used_percent: None,
            quota_resets_at: None,
        }
    }

    #[test]
    fn merge_evicts_destinations_older_than_retention() {
        // The "Anthropic API usage · 246d ago" phantom: an `anthropic` group
        // frozen months ago while a current `openai` group keeps refreshing.
        // After retention the stale group must be pruned, the fresh one kept.
        let existing = vec![
            detected_use("anthropic", "2025-10-05T13:12:31Z"),
            detected_use("openai", "2026-06-08T17:36:00Z"),
        ];
        let now = OffsetDateTime::parse("2026-06-08T18:00:00Z", &Rfc3339).unwrap();

        let merged = merge_detected_uses(
            existing,
            Vec::new(),
            now,
            Duration::days(DETECTED_USE_RETENTION_DAYS),
        );

        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].gateway_provider, "openai");
    }

    #[test]
    fn merge_keeps_destinations_with_unparseable_timestamps() {
        // Never prune on an ambiguous timestamp.
        let existing = vec![detected_use("openai", "")];
        let now = OffsetDateTime::parse("2026-06-08T18:00:00Z", &Rfc3339).unwrap();
        let merged = merge_detected_uses(existing, Vec::new(), now, Duration::days(90));
        assert_eq!(merged.len(), 1);
    }
}
