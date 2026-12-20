//! Claude API row validation, request ownership, and usage projections.

use crate::snapshots::*;

/// The legacy owner of each request, keyed by the request id's SHA-256: the
/// root whose own (root-member) API row and trace row claim it. Built root by
/// root in sorted root order, and the first refusal stops it, so the verdict
/// equals one pass over every root. Digests and a root ordinal keep a whole
/// corpus small; the fingerprint hashes the root STRING (kept in `roots`).
#[derive(Default)]
pub(crate) struct ClaudeLegacyRequestOwners {
    roots: Vec<String>,
    owners: BTreeMap<[u8; 32], (u32, [u8; 32])>,
    refusal: Option<IgnoredVeto>,
}

impl std::fmt::Debug for ClaudeLegacyRequestOwners {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaudeLegacyRequestOwners")
            .field("roots", &self.roots.len())
            .field("owners", &self.owners.len())
            .field("refusal", &self.refusal)
            .finish()
    }
}

impl ClaudeLegacyRequestOwners {
    /// Owned request hashes so far; a diagnostics scalar.
    pub(crate) fn owner_count(&self) -> usize {
        self.owners.len()
    }
    /// Adds one healthy root's rows. Call in sorted root order, once per root
    /// with API rows; after a refusal nothing more is added.
    pub(crate) fn add_root(
        &mut self,
        root_session_id: &str,
        api_rows: &[crate::claude_local_otel::ClaudeLocalOtelEvidence],
        trace_rows: Option<&Vec<crate::claude_local_otel::ClaudeTraceOwnershipEvidence>>,
    ) {
        if self.refusal.is_none() {
            if let Err(refusal) = self.try_add_root(root_session_id, api_rows, trace_rows) {
                self.refusal = Some(refusal);
            }
        }
    }

    fn try_add_root(
        &mut self,
        root_session_id: &str,
        api_rows: &[crate::claude_local_otel::ClaudeLocalOtelEvidence],
        trace_rows: Option<&Vec<crate::claude_local_otel::ClaudeTraceOwnershipEvidence>>,
    ) -> Result<(), IgnoredVeto> {
        let trace_rows = trace_rows.ok_or(IgnoredVeto::EvidenceGap)?;
        let members = std::iter::once(root_session_id.to_owned())
            .chain(
                trace_rows
                    .iter()
                    .filter(|row| !row.agent_id.trim().is_empty())
                    .map(|row| claude_trace_owner_session_id(root_session_id, &row.agent_id)),
            )
            .collect::<BTreeSet<_>>();
        // This graph reads request ids and fingerprints only; the canonical
        // reducer can borrow rows instead of cloning their payload strings.
        let reduced = classify_claude_usage_ledger_with_rows(
            root_session_id,
            &members,
            api_rows,
            trace_rows,
            |row| row,
        )?;
        let trace_by_request = trace_rows
            .iter()
            .map(|row| (row.request_id.as_str(), row))
            .collect::<BTreeMap<_, _>>();
        let root = u32::try_from(self.roots.len()).map_err(|_| IgnoredVeto::EvidenceGap)?;
        self.roots.push(root_session_id.to_owned());
        for row in reduced
            .rows_by_member
            .get(root_session_id)
            .ok_or(IgnoredVeto::EvidenceGap)?
        {
            let trace = trace_by_request
                .get(row.request_id.as_str())
                .ok_or(IgnoredVeto::EvidenceGap)?;
            if !trace.agent_id.trim().is_empty() {
                return Err(IgnoredVeto::EvidenceGap);
            }
            let request_hash = <[u8; 32]>::from(Sha256::digest(row.request_id.as_bytes()));
            let evidence_fingerprint = <[u8; 32]>::from(sha256_digest(&[
                "claude_legacy_request_owner:v1",
                root_session_id,
                crate::hex::encode(&request_hash).as_str(),
                row.fingerprint.as_str(),
                trace.fingerprint.as_str(),
            ]));
            if self
                .owners
                .insert(request_hash, (root, evidence_fingerprint))
                .is_some()
            {
                return Err(IgnoredVeto::MultiRootClaims);
            }
        }
        Ok(())
    }
}

/// The per-row checks of a strict Claude API sidecar row, in this order:
/// revision, root session, request id, model, one request, evidence
/// fingerprint, RFC 3339 clock. Duplicate request ids are the caller's check.
/// Shared by the live telemetry reducers.
pub(crate) fn validate_claude_api_row(
    row: &crate::claude_local_otel::ClaudeLocalOtelEvidence,
    root_session_id: &str,
) -> bool {
    &*row.capture_revision == "claude_api_request:v2"
        && &*row.session_id == root_session_id
        && !row.request_id.is_empty()
        && !row.model.is_empty()
        && row.request_count == 1
        && claude_api_evidence_fingerprint_is_valid(row)
        && OffsetDateTime::parse(&row.observed_at, &Rfc3339).is_ok()
}

fn classify_claude_usage_ledger_with_rows<'a, R>(
    root_session_id: &str,
    members: &BTreeSet<String>,
    api_rows: &'a [crate::claude_local_otel::ClaudeLocalOtelEvidence],
    trace_rows: &[crate::claude_local_otel::ClaudeTraceOwnershipEvidence],
    mut row_view: impl FnMut(&'a crate::claude_local_otel::ClaudeLocalOtelEvidence) -> R,
) -> Result<ReducedClaudeUsageLedger<R>, IgnoredVeto> {
    if !members.contains(root_session_id) || api_rows.is_empty() || trace_rows.is_empty() {
        return Err(IgnoredVeto::EvidenceGap);
    }
    let mut api_by_request = BTreeMap::new();
    for row in api_rows {
        if !validate_claude_api_row(row, root_session_id) {
            return Err(IgnoredVeto::InvalidRows);
        }
        if api_by_request
            .insert(row.request_id.as_str(), row)
            .is_some()
        {
            return Err(IgnoredVeto::DuplicateRows);
        }
    }
    let mut trace_by_request = BTreeMap::new();
    for row in trace_rows {
        if &*row.capture_revision != "claude_llm_request_ownership:v1"
            || &*row.session_id != root_session_id
            || row.request_id.is_empty()
            || !claude_trace_evidence_fingerprint_is_valid(row)
            || OffsetDateTime::parse(&row.observed_at, &Rfc3339).is_err()
        {
            return Err(IgnoredVeto::InvalidRows);
        }
        if trace_by_request
            .insert(row.request_id.as_str(), row)
            .is_some()
        {
            return Err(IgnoredVeto::DuplicateRows);
        }
    }
    if api_by_request.keys().ne(trace_by_request.keys()) {
        return Err(IgnoredVeto::EvidenceGap);
    }

    let mut rows_by_member = members
        .iter()
        .map(|member| (member.clone(), Vec::new()))
        .collect::<BTreeMap<_, _>>();
    for (request_id, api_row) in api_by_request {
        let trace_row = trace_by_request
            .get(&request_id)
            .ok_or(IgnoredVeto::EvidenceGap)?;
        if !api_row.client_request_id.is_empty()
            && !trace_row.client_request_id.is_empty()
            && api_row.client_request_id != trace_row.client_request_id
        {
            return Err(IgnoredVeto::ClientMismatch);
        }
        let owner = claude_trace_owner_session_id(root_session_id, &trace_row.agent_id);
        rows_by_member
            .get_mut(&owner)
            .ok_or(IgnoredVeto::EvidenceGap)?
            .push(row_view(api_row));
    }
    Ok(ReducedClaudeUsageLedger { rows_by_member })
}

pub(in crate::snapshots) fn claude_trace_owner_session_id(
    root_session_id: &str,
    agent_id: &str,
) -> String {
    let agent_id = agent_id.trim();
    if agent_id.is_empty() {
        return root_session_id.to_string();
    }
    let agent_id = agent_id.strip_prefix("agent-").unwrap_or(agent_id);
    format!("{root_session_id}_agent-{agent_id}")
}

/// Hashed once per row: the first caller fills the row's kept result.
pub(crate) fn claude_api_evidence_fingerprint_is_valid(
    row: &crate::claude_local_otel::ClaudeLocalOtelEvidence,
) -> bool {
    row.fingerprint_check.get_or_check(|| {
        let mut canonical = row.clone();
        canonical.fingerprint.clear();
        serialized_json_digest(&canonical, b"")
            .map(|digest| format!("sha256:{:x}", digest.finalize()))
            .as_deref()
            == Some(row.fingerprint.as_str())
    })
}

/// Hashed once per row: the first caller fills the row's kept result.
pub(crate) fn claude_trace_evidence_fingerprint_is_valid(
    row: &crate::claude_local_otel::ClaudeTraceOwnershipEvidence,
) -> bool {
    row.fingerprint_check.get_or_check(|| {
        let mut canonical = row.clone();
        canonical.fingerprint.clear();
        serialized_json_digest(&canonical, b"")
            .map(|digest| format!("sha256:{:x}", digest.finalize()))
            .as_deref()
            == Some(row.fingerprint.as_str())
    })
}

pub(in crate::snapshots) fn claude_snapshot_request_id_hashes(
    item: &SnapshotItem,
) -> Option<BTreeSet<String>> {
    let expected = usize::try_from(item.request_count).ok()?;
    if expected == 0 || item.claude_usage_request_ids.len() != expected {
        return None;
    }
    Some(
        item.claude_usage_request_ids
            .iter()
            .map(|request_id| format!("{:x}", Sha256::digest(request_id.as_bytes())))
            .collect(),
    )
}

// The same canonical serde_json bytes go directly into SHA-256. This replaces
// the discarded Vec used only for hashing; no body, witness or serialization
// schema is changed, and no second projection is built for resource pricing.
pub(in crate::snapshots) fn serialized_json_digest<T: Serialize + ?Sized>(
    value: &T,
    domain: &[u8],
) -> Option<Sha256> {
    struct DigestWriter(Sha256);
    impl std::io::Write for DigestWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = DigestWriter(Sha256::new());
    writer.0.update(domain);
    serde_json::to_writer(&mut writer, value).ok()?;
    Some(writer.0)
}

// Counts rejected interpretations, not unique requests: the same row can be
// checked during proof, account coverage and rebuild. No content or identity is
// retained, and this diagnostic never participates in an authority decision.
crate::local_resource_diagnostics::process_static!(fn with_claude_api_cache_creation_rejections:
    std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0));

pub(crate) fn claude_api_cache_creation_rejection_count() -> u64 {
    with_claude_api_cache_creation_rejections(|counter| {
        counter.load(std::sync::atomic::Ordering::Relaxed)
    })
}

/// New writers repeat the aggregate as a TTL split. Older writers expose only
/// the aggregate; preserve it without inventing a TTL. Contradictions and
/// overflow cannot authorize usage, even if their additive value would match.
pub(in crate::snapshots) fn claude_api_cache_creation(
    row: &crate::claude_local_otel::ClaudeLocalOtelEvidence,
) -> Option<(u64, u64, u64)> {
    use claude_request_money::CacheCreation;
    let interpreted = match claude_request_money::claude_cache_creation(
        row.cache_creation_tokens,
        row.cache_creation_5m_tokens,
        row.cache_creation_1h_tokens,
    ) {
        CacheCreation::Split { five_m, one_h } => Some((five_m, one_h, 0)),
        CacheCreation::Unattributed(total) => Some((0, 0, total)),
        CacheCreation::Contradictory => None,
    };
    if interpreted.is_none() {
        with_claude_api_cache_creation_rejections(|counter| {
            let _ = counter.try_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |count| count.checked_add(1),
            );
        });
    }
    interpreted
}

/// Borrowed compatibility inputs: the live witness and `e2` use one predicate.
#[derive(Clone, Copy)]
pub(crate) struct ClaudeTranscriptUsageOccurrenceView<'a> {
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_creation_5m_tokens: u64,
    cache_creation_1h_tokens: u64,
    reasoning_output_tokens: u64,
    model: Option<&'a str>,
    speed_mode: Option<&'a str>,
    reasoning_effort: Option<&'a str>,
}
#[cfg(test)]
impl<'a> From<&'a ClaudeTranscriptUsageOccurrenceWitness>
    for ClaudeTranscriptUsageOccurrenceView<'a>
{
    fn from(o: &'a ClaudeTranscriptUsageOccurrenceWitness) -> Self {
        Self {
            input_tokens: o.input_tokens,
            output_tokens: o.output_tokens,
            cache_read_tokens: o.cache_read_tokens,
            cache_creation_5m_tokens: o.cache_creation_5m_tokens,
            cache_creation_1h_tokens: o.cache_creation_1h_tokens,
            reasoning_output_tokens: o.reasoning_output_tokens,
            model: o.model.as_deref(),
            speed_mode: o.speed_mode.as_deref(),
            reasoning_effort: o.reasoning_effort.as_deref(),
        }
    }
}
impl<'a> From<&'a ClaudeTranscriptUsageOccurrence> for ClaudeTranscriptUsageOccurrenceView<'a> {
    fn from(o: &'a ClaudeTranscriptUsageOccurrence) -> Self {
        Self {
            input_tokens: o.usage.input_tokens,
            output_tokens: o.usage.output_tokens,
            cache_read_tokens: o.usage.cache_read_tokens,
            cache_creation_5m_tokens: o.usage.cache_creation_5m_tokens,
            cache_creation_1h_tokens: o.usage.cache_creation_1h_tokens,
            reasoning_output_tokens: o.usage.reasoning_output_tokens,
            model: o.model.as_deref(),
            speed_mode: o.selector.context.get("speed_mode").map(String::as_str),
            reasoning_effort: o.reasoning_effort.as_deref(),
        }
    }
}

pub(crate) fn claude_api_matches_transcript_occurrence<'a>(
    row: &crate::claude_local_otel::ClaudeLocalOtelEvidence,
    occurrence: impl Into<ClaudeTranscriptUsageOccurrenceView<'a>>,
) -> bool {
    let occurrence = occurrence.into();
    let Some(api_cache_creation) =
        claude_api_cache_creation(row).and_then(|(five_m, one_h, unattributed)| {
            five_m.checked_add(one_h)?.checked_add(unattributed)
        })
    else {
        return false;
    };
    let transcript_cache_creation = occurrence
        .cache_creation_5m_tokens
        .checked_add(occurrence.cache_creation_1h_tokens);
    let reported_speed = (!row.speed.trim().is_empty())
        .then(|| normalize_selector_raw("speed_mode", &Value::String(row.speed.to_string())))
        .flatten();
    let speed_matches = occurrence
        .speed_mode
        .zip(reported_speed.as_deref())
        .map_or(true, |(transcript, reported)| transcript == reported);
    let reported_effort = CLAUDE_EFFORT_TIERS
        .contains(&row.effort.as_ref())
        .then_some(row.effort.as_ref());
    let effort_matches = occurrence
        .reasoning_effort
        .zip(reported_effort)
        .map_or(true, |(transcript, reported)| transcript == reported);
    row.input_tokens == occurrence.input_tokens
        && row.output_tokens == occurrence.output_tokens
        && row.cache_read_tokens == occurrence.cache_read_tokens
        && claude_api_reasoning_matches(
            row.reasoning_output_tokens,
            occurrence.reasoning_output_tokens,
        )
        && Some(api_cache_creation) == transcript_cache_creation
        && occurrence.model.map_or(true, |model| model == &*row.model)
        && speed_matches
        && effort_matches
}

/// Claude Code's `api_request` event carries no thinking count, so the sidecar
/// reports 0 while the transcript holds the real count. Only a count the
/// sidecar actually reported must equal the transcript's.
pub(in crate::snapshots) fn claude_api_reasoning_matches(
    reported: impl Into<u128>,
    transcript: impl Into<u128>,
) -> bool {
    let reported = reported.into();
    reported == 0 || reported == transcript.into()
}

/// After an account owner retags rows. `e2` (gate on): the fold holds the
/// per-hour rows until emission, so the session rows are the body's only
/// rows and the owner has tagged them; rebuilding from no buckets would
/// drop them.
pub(in crate::snapshots) fn rebuild_retagged_model_usage(item: &mut SnapshotItem) {
    if item.usage_buckets.is_empty() && item.claude_money.is_some() {
        return;
    }
    rebuild_snapshot_model_usage(item);
}

fn rebuild_snapshot_model_usage(item: &mut SnapshotItem) {
    rebuild_snapshot_model_usage_with(item, &mut SelectorHashes::default());
}

pub(in crate::snapshots) fn rebuild_snapshot_model_usage_with(
    item: &mut SnapshotItem,
    hashes: &mut SelectorHashes,
) {
    let account_hashes = item
        .usage_buckets
        .iter()
        .flat_map(|bucket| &bucket.model_usage)
        .filter_map(|row| row.account_identifier_hash.as_deref())
        .collect::<BTreeSet<_>>();
    let has_missing_account_hash = item
        .usage_buckets
        .iter()
        .flat_map(|bucket| &bucket.model_usage)
        .any(|row| row.account_identifier_hash.is_none());
    let account_identifier_hash = (!has_missing_account_hash && account_hashes.len() == 1)
        .then(|| account_hashes.first().map(|value| (*value).to_string()))
        .flatten();
    drop(account_hashes);
    let mut session_rows: BTreeMap<RowKey, BucketRowAccumulator> = BTreeMap::new();
    for bucket in &item.usage_buckets {
        for row in &bucket.model_usage {
            let key = hashes.row_key(row);
            merge_session_row(
                &mut session_rows,
                key,
                BucketRowAccumulator {
                    selector_context: row.selector_context.clone(),
                    selector_sources: row.selector_sources.clone(),
                    usage: usage_totals_from_model_usage(row),
                    reasoning_effort: row.reasoning_effort.clone(),
                },
            );
        }
    }
    item.model_usage = session_rows
        .iter()
        .map(|(key, row)| model_usage_from_row(key, row))
        .collect();
    for row in &mut item.model_usage {
        row.account_identifier_hash = account_identifier_hash.clone();
    }
}

/// Raises the item's last-activity clock to `last` when it is missing or
/// earlier. A present end advances with it; a missing end stays missing.
pub(in crate::snapshots) fn widen_last_activity(item: &mut SnapshotItem, last: &str) {
    if item
        .source_last_activity_at
        .as_ref()
        .map_or(true, |current| timestamp_is_after(last, current))
    {
        item.source_last_activity_at = Some(last.to_owned());
    }
    if item
        .source_ended_at
        .as_ref()
        .is_some_and(|current| timestamp_is_after(last, current))
    {
        item.source_ended_at = Some(last.to_owned());
    }
}

fn semantic_attribution_facts(item: &SnapshotItem) -> Vec<Value> {
    let mut facts = item
        .attribution_facts
        .iter()
        .map(|fact| {
            json!({
                "field": &fact.field,
                "value": &fact.value,
                "display_label": &fact.display_label,
                "display_label_source": &fact.display_label_source,
                "evidence_kind": &fact.evidence.kind,
                "evidence_strength": &fact.evidence.strength,
            })
        })
        .collect::<Vec<_>>();
    facts.sort_by_key(Value::to_string);
    facts
}

pub(in crate::snapshots) fn semantic_attribution(item: &SnapshotItem) -> Value {
    #[cfg(not(test))]
    let identity_collector = claude_request_identity::COLLECTOR;
    #[cfg(test)]
    let identity_collector = claude_request_identity::cycle_contract(true);
    let account_identifier_hashes = item
        .model_usage
        .iter()
        .chain(
            item.usage_buckets
                .iter()
                .flat_map(|bucket| bucket.model_usage.iter()),
        )
        .filter_map(|row| row.account_identifier_hash.as_deref())
        .collect::<BTreeSet<_>>();
    let mut value = json!({
        "origin": &item.origin,
        "facts": semantic_attribution_facts(item),
    });
    if let Some(dispatch) = item.host_dispatch {
        value["host_dispatch"] = json!(dispatch);
    }
    if matches!(
        item.provenance.collector.as_str(),
        claude_request_accounts::COMPLETE
            | claude_request_accounts::UNKNOWN
            | claude_request_accounts::MIXED
    ) || item.provenance.collector == identity_collector
    {
        value
            .as_object_mut()
            .expect("semantic attribution is an object")
            .insert(
                "request_account_coverage".to_string(),
                json!(item.provenance.collector),
            );
    }
    if !account_identifier_hashes.is_empty() {
        value
            .as_object_mut()
            .expect("semantic attribution is an object")
            .insert(
                "account_identifier_hashes".to_string(),
                json!(account_identifier_hashes),
            );
    }
    value
}

pub(in crate::snapshots) fn semantic_model_usage(row: &SnapshotModelUsage) -> Value {
    // `account_identifier_hash` remains outside hash epoch 1. The account-keyed
    // Claude sidecar fingerprint changes `source_file_fingerprint`, and thus
    // `revision_v2_hash`, when exact evidence appears; changing epoch-1 content
    // semantics would reject older clients that already use this wire field.
    json!({
        "model": &row.model,
        "input_tokens": row.input_tokens,
        "output_tokens": row.output_tokens,
        "cache_read_tokens": row.cache_read_tokens,
        "cache_creation_5m_tokens": row.cache_creation_5m_tokens,
        "cache_creation_1h_tokens": row.cache_creation_1h_tokens,
        "reasoning_output_tokens": row.reasoning_output_tokens,
        "reasoning_effort": &row.reasoning_effort,
        "unattributed_total_tokens": row.unattributed_total_tokens,
        "request_count": row.request_count,
        "selector_context": &row.selector_context,
        "selector_sources": &row.selector_sources,
        "auth_mode": &row.auth_mode,
        "billing_channel": &row.billing_channel,
        "billing_provider": &row.billing_provider,
        "gateway_provider": &row.gateway_provider,
        "model_provider": &row.model_provider,
        "subscription_product": &row.subscription_product,
        "cost_usd": &row.cost_usd,
        "input_cost_usd": &row.input_cost_usd,
        "output_cost_usd": &row.output_cost_usd,
        "cache_read_cost_usd": &row.cache_read_cost_usd,
        "cache_creation_cost_usd": &row.cache_creation_cost_usd,
    })
}

pub(in crate::snapshots) fn semantic_usage_buckets(item: &SnapshotItem) -> Vec<Value> {
    item.usage_buckets
        .iter()
        .map(|bucket| {
            json!({
                "bucket_start": &bucket.bucket_start,
                "model_usage": bucket.model_usage.iter().map(semantic_model_usage).collect::<Vec<_>>(),
                "first_activity_at": &bucket.first_activity_at,
                "last_activity_at": &bucket.last_activity_at,
            })
        })
        .collect()
}
