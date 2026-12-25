//! Validate snapshot acknowledgements against the exact items sent.

use super::{
    declares_head_cas, settled_cache_state_echo, snapshot_ack_body_witness_version,
    snapshot_upload_body_witness, RefusedSnapshotIndexes, SnapshotAckRejected,
    SnapshotBatchRequest, SnapshotBatchResponse, SnapshotConflictRescan, SnapshotEntityRef,
    SnapshotItem, SnapshotSource, SNAPSHOT_ENTITY_ACK_CONTRACT,
};
use anyhow::{anyhow, Result};
use serde_json::json;
use std::borrow::Borrow;

impl SnapshotBatchResponse {
    /// Bind each challenged head-CAS conflict to the revision v2 hash its
    /// request body carried, recomputed with the same envelope function the
    /// serializer used. A later upload answers the challenge through the
    /// backend's existing rescan handshake. Call after ACK validation.
    pub(crate) fn bind_conflict_rescans(
        &mut self,
        request: &SnapshotBatchRequest<impl Borrow<SnapshotItem>>,
    ) {
        let Some(source) = SnapshotSource::from_api_slug(&request.source) else {
            return;
        };
        for reference in &self.conflict_entities {
            if !valid_snapshot_head_token(reference.head_challenge.as_deref())
                // Already bound to the copy that was sent.
                || self.conflict_rescans.contains_key(&reference.snapshot_fingerprint)
            {
                continue;
            }
            let Some(item) = request.items().find(|item| {
                item.source_session_id == reference.source_session_id
                    && item.snapshot_fingerprint == reference.snapshot_fingerprint
            }) else {
                continue;
            };
            let envelope =
                crate::snapshots::snapshot_semantic_envelope(source, item, request.upload_policy);
            self.conflict_rescans.insert(
                reference.snapshot_fingerprint.clone(),
                SnapshotConflictRescan {
                    revision_v2_hash: envelope.revision_v2_hash,
                    answered: envelope.conflict_head_challenge.is_some(),
                },
            );
        }
    }

    pub(crate) fn require_entity_ack_contract(&self) -> Result<(), SnapshotAckRejected> {
        let reason = match self.entity_ack_contract.as_deref() {
            Some(SNAPSHOT_ENTITY_ACK_CONTRACT) => return Ok(()),
            None => "snapshot response lacks the entity ACK contract",
            Some(_) => "snapshot response uses an unsupported entity ACK contract",
        };
        Err(SnapshotAckRejected { reason })
    }

    #[cfg(test)]
    pub fn validate_entity_ack(
        &self,
        request: &SnapshotBatchRequest<impl Borrow<SnapshotItem>>,
    ) -> Result<()> {
        self.validate_entity_ack_with_head_cas(request, false)
    }

    /// Reject malformed, short, duplicated, foreign, overlapping, or partial
    /// ACKs before any local checkpoint can advance.
    pub fn validate_entity_ack_with_head_cas(
        &self,
        request: &SnapshotBatchRequest<impl Borrow<SnapshotItem>>,
        enforce_head_cas: bool,
    ) -> Result<()> {
        self.validate_entity_ack_with_head_cas_inner(request, enforce_head_cas)
            .map_err(|error| {
                let rejected = anyhow::Error::new(SnapshotAckRejected::from_validation(&error));
                match error.downcast::<RefusedSnapshotIndexes>() {
                    Ok(named) => rejected.context(named),
                    Err(_) => rejected,
                }
            })
    }

    fn validate_entity_ack_with_head_cas_inner(
        &self,
        request: &SnapshotBatchRequest<impl Borrow<SnapshotItem>>,
        enforce_head_cas: bool,
    ) -> Result<()> {
        let enforce_head_cas = enforce_head_cas || request.items().any(declares_head_cas);
        if self.disabled {
            if self.accepted != 0
                || !self.accepted_entities.is_empty()
                || !self.unchanged_entities.is_empty()
                || !self.rejected_entities.is_empty()
                || !self.conflict_entities.is_empty()
            {
                return Err(anyhow!(
                    "disabled snapshot response contains entity outcomes"
                ));
            }
            return Ok(());
        }
        self.require_entity_ack_contract()?;
        self.validate_entity_ack_identities(request.items().map(|item| {
            (
                item.source_session_id.as_str(),
                item.snapshot_fingerprint.as_str(),
            )
        }))?;
        self.validate_head_cas_ack(enforce_head_cas)?;
        self.validate_usage_decrease_holds(request)?;
        self.validate_body_witness_ack(request)
    }

    /// A retryable hold names a request-owned literal body of a batch that
    /// declared `usage_decrease_hold_ack:v1`; any other one is foreign.
    fn validate_usage_decrease_holds(
        &self,
        request: &SnapshotBatchRequest<impl Borrow<SnapshotItem>>,
    ) -> Result<()> {
        let declared = crate::snapshots::declares_usage_decrease_hold_ack(request);
        for rejection in self
            .rejected_entities
            .iter()
            .filter(|r| !r.permanent && r.usage_decrease_hold())
        {
            let held_literal = declared
                && request.items().any(|item| {
                    item.source_session_id == rejection.source_session_id
                        && item.snapshot_fingerprint == rejection.snapshot_fingerprint
                        && crate::snapshots::claude_request_money::is_request_owned_literal(item)
                });
            if !held_literal {
                return Err(anyhow!(
                    "snapshot ACK holds a body that did not declare the hold contract"
                ));
            }
        }
        Ok(())
    }

    pub(super) fn validate_head_cas_ack(&self, enforce_head_cas: bool) -> Result<()> {
        let all_refs = self
            .accepted_entities
            .iter()
            .chain(&self.unchanged_entities)
            .chain(&self.conflict_entities);
        if !enforce_head_cas {
            if all_refs.clone().any(|reference| {
                reference.head_etag.is_some() || reference.head_challenge.is_some()
            }) {
                return Err(anyhow!(
                    "snapshot ACK returned head tokens for a request without the head-CAS contract"
                ));
            }
            return Ok(());
        }
        for reference in self
            .accepted_entities
            .iter()
            .chain(&self.unchanged_entities)
        {
            if !valid_snapshot_head_token(reference.head_etag.as_deref())
                || reference.head_challenge.is_some()
            {
                return Err(anyhow!(
                    "snapshot head-CAS ACK lacks an exclusive accepted head etag"
                ));
            }
        }
        for reference in &self.conflict_entities {
            if reference.head_etag.is_some()
                || !valid_snapshot_head_token(reference.head_challenge.as_deref())
            {
                return Err(anyhow!(
                    "snapshot head-CAS conflict lacks an exclusive head challenge"
                ));
            }
        }
        Ok(())
    }

    pub(super) fn validate_body_witness_ack(
        &self,
        request: &SnapshotBatchRequest<impl Borrow<SnapshotItem>>,
    ) -> Result<()> {
        let mut expected = std::collections::BTreeMap::new();
        let mut answered = std::collections::BTreeSet::new();
        for item in request.items() {
            let Some(public_version) = snapshot_ack_body_witness_version(item)? else {
                continue;
            };
            let key = (
                item.source_session_id.clone(),
                item.snapshot_fingerprint.clone(),
            );
            if item.cache_conflict_answer.is_some() {
                answered.insert(key.clone());
            }
            let proof = (public_version, snapshot_upload_body_witness(item));
            if expected
                .insert(key, (proof.clone(), item))
                .is_some_and(|(previous, _)| previous != proof)
            {
                return Err(anyhow!(
                    "snapshot request contains conflicting snapshot evidence body witnesses"
                ));
            }
        }
        let mut first = None;
        let mut bad_refs = 0_usize;
        let mut echo_settled = 0_usize;
        let mut named = std::collections::BTreeSet::new();
        let accepted = self.accepted_entities.iter().map(|r| ("accepted", r));
        let unchanged = self.unchanged_entities.iter().map(|r| ("unchanged", r));
        for (class, reference) in accepted.chain(unchanged) {
            let key = (
                reference.source_session_id.clone(),
                reference.snapshot_fingerprint.clone(),
            );
            let Some(((expected_version, expected_digest), item)) = expected.get(&key) else {
                continue;
            };
            let Some(reason) =
                body_witness_refusal_reason(reference, *expected_version, expected_digest)
            else {
                continue;
            };
            if reason == "digest_mismatch" && settled_cache_state_echo(reference, item).is_some() {
                echo_settled += 1;
                continue;
            }
            // Keep walking after the first refusal: every bad ref is named,
            // and the one diagnostic line counts them all.
            bad_refs += 1;
            named.insert((
                reference.source_session_id.as_str(),
                reference.snapshot_fingerprint.as_str(),
            ));
            if first.is_none() {
                first = Some((
                    reason,
                    class,
                    reference,
                    *expected_version,
                    answered.contains(&key),
                    *item,
                ));
            }
        }
        if echo_settled > 0 {
            eprintln!(
                "local snapshot ACK settled {echo_settled} body witness(es) through the server's echoed cache state"
            );
        }
        let Some((reason, class, reference, expected_version, answered, item)) = first else {
            return Ok(());
        };
        warn_body_witness_refusal(
            reason,
            class,
            reference,
            expected_version,
            answered,
            bad_refs,
            item,
        );
        Err(anyhow::Error::new(RefusedSnapshotIndexes(
            request
                .items()
                .enumerate()
                .filter(|(_, item)| {
                    named.contains(&(
                        item.source_session_id.as_str(),
                        item.snapshot_fingerprint.as_str(),
                    ))
                })
                .map(|(index, _)| index)
                .collect(),
        )))
    }

    pub(crate) fn validate_entity_ack_identities<'a>(
        &self,
        identities: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<()> {
        let mut requested = std::collections::BTreeMap::new();
        for (source_session_id, snapshot_fingerprint) in identities {
            *requested
                .entry((
                    source_session_id.to_string(),
                    snapshot_fingerprint.to_string(),
                ))
                .or_insert(0_u64) += 1;
        }
        let mut covered = std::collections::BTreeMap::new();
        let mut classifications = std::collections::BTreeMap::new();
        let mut accepted_or_unchanged = 0_u64;
        for (classification, references) in [
            ("accepted", self.accepted_entities.as_slice()),
            ("unchanged", self.unchanged_entities.as_slice()),
        ] {
            for reference in references {
                validate_snapshot_entity_ref(reference)?;
                record_snapshot_ack_occurrences(
                    &requested,
                    &mut covered,
                    &mut classifications,
                    reference.source_session_id.as_str(),
                    reference.snapshot_fingerprint.as_str(),
                    reference.occurrence_count,
                    classification,
                )?;
                accepted_or_unchanged = accepted_or_unchanged
                    .checked_add(reference.occurrence_count)
                    .ok_or_else(|| anyhow!("snapshot ACK accepted count overflow"))?;
            }
        }
        for rejection in &self.rejected_entities {
            let reference = SnapshotEntityRef {
                source_session_id: rejection.source_session_id.clone(),
                snapshot_fingerprint: rejection.snapshot_fingerprint.clone(),
                occurrence_count: rejection.occurrence_count,
                body_witness_version: None,
                body_witness_digest: None,
                head_etag: None,
                head_challenge: None,
                unchanged_basis: None,
                cache_observations_state: None,
            };
            validate_snapshot_entity_ref(&reference)?;
            if !rejection.permanent
                && !rejection.usage_decrease_hold()
                && !rejection.ordinary_retryable()
            {
                return Err(anyhow!("snapshot ACK contains invalid rejection"));
            }
            record_snapshot_ack_occurrences(
                &requested,
                &mut covered,
                &mut classifications,
                rejection.source_session_id.as_str(),
                rejection.snapshot_fingerprint.as_str(),
                rejection.occurrence_count,
                "rejected",
            )?;
        }
        for reference in &self.conflict_entities {
            validate_snapshot_entity_ref(reference)?;
            record_snapshot_ack_occurrences(
                &requested,
                &mut covered,
                &mut classifications,
                reference.source_session_id.as_str(),
                reference.snapshot_fingerprint.as_str(),
                reference.occurrence_count,
                "conflict",
            )?;
        }
        if covered != requested {
            return Err(anyhow!("snapshot ACK does not cover the request exactly"));
        }
        if self.accepted != accepted_or_unchanged {
            return Err(anyhow!("snapshot ACK accepted count mismatch"));
        }
        Ok(())
    }
}

/// The first check an ACK reference fails against its request body witness.
fn body_witness_refusal_reason(
    reference: &SnapshotEntityRef,
    expected_version: u64,
    expected_digest: &str,
) -> Option<&'static str> {
    match (
        reference.body_witness_version,
        reference.body_witness_digest.as_deref(),
    ) {
        (None, _) => Some("missing_version"),
        (Some(version), _) if version != expected_version => Some("version_mismatch"),
        (_, None) => Some("missing_digest"),
        (_, Some(digest)) if digest != expected_digest => Some("digest_mismatch"),
        _ => None,
    }
}

/// One line per refused body-witness ACK, naming the first failing reference
/// and how many failed. An answered head-CAS challenge recovers through the
/// next conflict. Only hashes, digest prefixes and versions are logged.
fn warn_body_witness_refusal(
    reason: &str,
    class: &str,
    reference: &SnapshotEntityRef,
    expected_version: u64,
    answered: bool,
    bad_refs: usize,
    item: &crate::snapshots::SnapshotItem,
) {
    use sha2::Digest;
    let parts = [
        json!(&item.session_account_evidence),
        json!((&item.tool_usage, item.tool_usage_truncated)),
        json!((&item.cache_observations, &item.cache_observations_state)),
    ]
    .map(|part| {
        format!(
            "{:x}",
            sha2::Sha256::digest(crate::canonical_json::canonicalize(&part).expect("witness part"))
        )
    });
    let line = format!(
        "warning: local snapshot ACK body witness refused: reason={reason} class={class} \
         session_hash={} fingerprint={} witness_version={expected_version} echoed_digest={} \
         echoed_witness_version={} bad_refs={bad_refs} answered={answered} \
         expected_digest={} account_part={} tool_part={} cache_part={}",
        crate::snapshot_sync::SessionHash::of(&reference.source_session_id),
        reference.snapshot_fingerprint.get(..8).unwrap_or_default(),
        reference
            .body_witness_digest
            .as_deref()
            .and_then(|digest| digest.get(..8))
            .unwrap_or("none"),
        reference
            .body_witness_version
            .map_or_else(|| "none".to_string(), |version| version.to_string()),
        &snapshot_upload_body_witness(item)[..8],
        &parts[0][..8],
        &parts[1][..8],
        &parts[2][..8],
    );
    eprintln!("{line}");
    #[cfg(test)]
    BODY_WITNESS_REFUSALS.with(|lines| lines.borrow_mut().push(line));
}

#[cfg(test)]
thread_local! {
    pub(crate) static BODY_WITNESS_REFUSALS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn valid_snapshot_head_token(value: Option<&str>) -> bool {
    value.is_some_and(crate::hex::is_sha256_lower)
}

pub(super) fn record_snapshot_ack_occurrences(
    requested: &std::collections::BTreeMap<(String, String), u64>,
    covered: &mut std::collections::BTreeMap<(String, String), u64>,
    classifications: &mut std::collections::BTreeMap<(String, String), &'static str>,
    source_session_id: &str,
    snapshot_fingerprint: &str,
    occurrence_count: u64,
    classification: &'static str,
) -> Result<()> {
    let key = (
        source_session_id.to_string(),
        snapshot_fingerprint.to_string(),
    );
    let Some(expected) = requested.get(&key) else {
        return Err(anyhow!("snapshot ACK contains a foreign entity"));
    };
    if occurrence_count == 0 {
        return Err(anyhow!("snapshot ACK occurrence_count must be positive"));
    }
    if classifications
        .insert(key.clone(), classification)
        .is_some()
    {
        return Err(anyhow!(
            "snapshot ACK contains a duplicate outcome identity"
        ));
    }
    let observed = covered.entry(key).or_insert(0);
    *observed = observed
        .checked_add(occurrence_count)
        .ok_or_else(|| anyhow!("snapshot ACK occurrence_count overflow"))?;
    if *observed > *expected {
        return Err(anyhow!("snapshot ACK over-counts an entity"));
    }
    Ok(())
}

fn validate_snapshot_entity_ref(reference: &SnapshotEntityRef) -> Result<()> {
    if reference.source_session_id.trim().is_empty()
        || reference.occurrence_count == 0
        || reference.snapshot_fingerprint.len() != 64
        || !reference
            .snapshot_fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(anyhow!("snapshot ACK entity identity is malformed"));
    }
    match (
        reference.body_witness_version,
        reference.body_witness_digest.as_deref(),
    ) {
        (None, None) => {}
        (Some(version), Some(digest))
            if matches!(version, 3..=20) && crate::hex::is_sha256_lower(digest) => {}
        _ => return Err(anyhow!("snapshot ACK body witness proof is malformed")),
    }
    Ok(())
}
