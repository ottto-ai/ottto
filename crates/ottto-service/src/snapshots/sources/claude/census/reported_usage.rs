//! Claude reported usage: the transcript reasoning-effort reader and its
//! evidence pass, the reported-usage entry points over the index and the
//! local API rows, and the family-root helpers they key by.

use crate::snapshots::usage::cache_observations::Operation;
use crate::snapshots::usage::cache_pause_counts::{CachePauseCounts, PauseRow};
use crate::snapshots::usage::context_size_counts::{bust, ContextSizeCounts};
use crate::snapshots::*;

/// The applied reasoning-effort tier recorded on this transcript record.
///
/// Claude Code writes it as a top-level `effort` field on assistant records.
/// Unknown or malformed values degrade to `None` (effort-unknown) rather than
/// inventing a tier, and the vocabulary check keeps a future Claude tier from
/// silently widening the column the backend stores this in.
pub(in crate::snapshots) fn claude_transcript_effort(value: &Value) -> Option<String> {
    let effort = string_at(value, &["effort"])?.trim().to_ascii_lowercase();
    CLAUDE_EFFORT_TIERS
        .contains(&effort.as_str())
        .then_some(effort)
}

/// Apply privacy-safe account identity reduced from Claude Code's local OTLP.
///
/// Reasoning effort comes only from each assistant transcript record. Local
/// OTLP evidence may stamp an exactly covered session from its own requests,
/// but it must never supply or split reasoning-effort tiers.
pub fn apply_claude_effort_evidence(
    snapshots: &mut [SnapshotItem],
    evidence_by_session: &BTreeMap<String, Vec<crate::claude_local_otel::ClaudeLocalOtelEvidence>>,
) {
    for item in snapshots.iter_mut() {
        let Some(evidence) = evidence_by_session.get(&item.source_session_id) else {
            continue;
        };
        let identity_changed = veto_claude_original_identity(item, evidence);
        let account_applied = apply_claude_account_evidence(item, evidence);
        if account_applied {
            crate::local_resource_diagnostics::change_reason::claude_account_evidence_applied(
                &item.source_session_id,
            );
        }
        if account_applied || identity_changed {
            rebuild_retagged_model_usage(item);
            item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, item);
        }
    }
}

pub fn apply_claude_effort_evidence_with_index(
    snapshots: &mut [SnapshotItem],
    evidence_by_session: &BTreeMap<String, Vec<crate::claude_local_otel::ClaudeLocalOtelEvidence>>,
    _index: &ScanIndex,
) {
    apply_claude_effort_evidence(snapshots, evidence_by_session);
}

/// The telemetry rows the file birth tripwire may hold per root.
const MAX_CLAUDE_TRIPWIRE_REQUESTS: usize = 250_000;

/// Apply file-birth posture and cache evidence to the current Claude bodies.
#[cfg(test)]
pub fn apply_claude_reported_usage_with_index(
    snapshots: &mut [SnapshotItem],
    api_report: &crate::claude_local_otel::ClaudeLocalOtelLoadReport,
    trace_report: &crate::claude_local_otel::ClaudeTraceOwnershipLoadReport,
    index: &mut ScanIndex,
) -> ClaudeUsageAuthorityDisposition {
    apply_claude_reported_usage_with_index_and_rows(
        snapshots,
        api_report,
        trace_report,
        index,
        ClaudeEvidenceRows::Whole(&BTreeMap::new()),
    )
}

/// Where the Claude fold finds the evidence of roots outside its reports.
#[derive(Clone, Copy)]
pub(crate) enum ClaudeEvidenceRows<'a> {
    /// The reports hold every healthy root; these are the API rows of roots
    /// whose pair was missing or unhealthy, which only veto the file birth rule.
    Whole(&'a ClaudeVetoApiRows),
    /// The reports hold the page roots; every root's cross-root answers were
    /// gathered while the pass read it, and other pairs are reread on demand.
    Streamed(&'a claude_cross_root_evidence::CrossRootEvidence),
}

pub(crate) fn apply_claude_reported_usage_to_scan_with_rows(
    scan: &mut SourceScanResult,
    api_report: &crate::claude_local_otel::ClaudeLocalOtelLoadReport,
    trace_report: &crate::claude_local_otel::ClaudeTraceOwnershipLoadReport,
    index: &ScanIndex,
    evidence_rows: ClaudeEvidenceRows<'_>,
) -> ClaudeUsageAuthorityDisposition {
    apply_claude_reported_usage_with_index_and_rows(
        &mut scan.snapshots,
        api_report,
        trace_report,
        index,
        evidence_rows,
    )
}

fn apply_claude_reported_usage_with_index_and_rows(
    snapshots: &mut [SnapshotItem],
    api_report: &crate::claude_local_otel::ClaudeLocalOtelLoadReport,
    trace_report: &crate::claude_local_otel::ClaudeTraceOwnershipLoadReport,
    index: &ScanIndex,
    evidence_rows: ClaudeEvidenceRows<'_>,
) -> ClaudeUsageAuthorityDisposition {
    // Only FE-published sealed prefixes are excluded. Ordinary
    // EOF-recomposed Tail/Unchanged bodies keep positive proof/posture behavior.
    // Request-census tail records used directly, without a complete current
    // native body, remain observation-only evidence.
    // Bind prefix provenance by exact revision as well as physical path: a
    // logical family can differ from its index key, and the census record can be missing.
    let uncertified_revisions = index
        .files
        .values()
        .filter(|entry| entry.has_prefix_provenance())
        .map(|entry| entry.source_file_fingerprint.as_str())
        .filter(|revision| !revision.is_empty())
        .collect::<BTreeSet<_>>();
    // An unverified record outside this batch (an ordinary Tail read) binds to
    // its own index entry at the record's revision, so an idle member keeps its
    // family's posture, counts and cache rows. It must be complete and current,
    // and its fingerprint must match. A verified record needs no binding here.
    let mut posture_uncertified_roots = {
        index
            .claude_request_census
            .records()
            .filter(|(key, record)| {
                let bound = |revision: &str| {
                    !uncertified_revisions.contains(revision)
                        && claude_request_census::fingerprint_matches(record, revision)
                };
                record.unverified_or_twin()
                    && !(record.can_bind_recomposed_body()
                        && (snapshots.iter().any(|item| {
                            item.source_file_fingerprint.as_deref().is_some_and(bound)
                        }) || index
                            .files
                            .get(key.as_str())
                            .is_some_and(|entry| bound(entry.source_file_fingerprint.as_str()))))
            })
            .map(|(key, _)| key)
            .chain(
                index
                    .files
                    .iter()
                    .filter(|(_, entry)| entry.has_prefix_provenance())
                    .map(|(key, _)| key),
            )
            .filter_map(|key| claude_index_path_family_member(Path::new(key)))
            .map(|(root, _)| root)
            .collect::<BTreeSet<_>>()
    };
    let mut prefix_excluded_bodies = 0u64;
    let prefix_roots = snapshots
        .iter()
        .filter(|item| {
            let prefix = item
                .source_file_fingerprint
                .as_deref()
                .is_some_and(|revision| uncertified_revisions.contains(revision));
            prefix_excluded_bodies = prefix_excluded_bodies.saturating_add(u64::from(prefix));
            prefix
        })
        .map(claude_snapshot_family_root)
        .collect::<Vec<_>>();
    posture_uncertified_roots.extend(prefix_roots);
    crate::local_resource_diagnostics::cache_lifecycle::add(
        crate::local_resource_diagnostics::cache_lifecycle::Event::PrefixExcludedBody,
        prefix_excluded_bodies,
    );
    drop(uncertified_revisions);
    for item in snapshots.iter_mut() {
        if item.claude_money.is_none() {
            item.usage_accounting_contract = None;
        }
    }

    // Every certified item keeps its own-only scalars by the file birth rule.
    // Loaded telemetry only vetoes them.
    let file_birth_tripwire = match evidence_rows {
        ClaudeEvidenceRows::Whole(veto_api_rows) => {
            sources::claude::context_file_birth::ClaudeTelemetryTripwire::build(
                snapshots,
                MAX_CLAUDE_TRIPWIRE_REQUESTS,
                api_report,
                trace_report,
                veto_api_rows,
            )
        }
        ClaudeEvidenceRows::Streamed(cross) => {
            cross.tripwire(snapshots, MAX_CLAUDE_TRIPWIRE_REQUESTS)
        }
    };

    let multi_file_members =
        sources::claude::context_file_birth::claude_multi_file_members(snapshots, index);
    let mut context_file_birth = ClaudeContextFileBirthCounts::default();
    #[cfg(test)]
    let mut posture_admissions = BTreeMap::new();
    let cache_ownerships = sources::claude::context_file_birth::cache_ownerships(snapshots);
    let outside = sources::claude::context_file_birth::OutsideFamilyRequests::new(snapshots, index);
    for (item, cache_ownership) in snapshots.iter_mut().zip(cache_ownerships) {
        let root_session_id = claude_snapshot_family_root(item);
        if posture_uncertified_roots.contains(&root_session_id) {
            clear_claude_context_posture(item);
            item.claude_file_birth_verdict = Some(ClaudeFileBirthVerdict::UnknownBirth);
        } else {
            let multi_file = multi_file_members.contains(&item.source_session_id);
            let verdict = sources::claude::context_file_birth::admit_claude_file_birth_posture(
                item,
                &root_session_id,
                &file_birth_tripwire,
                &mut sources::claude::context_file_birth::remembered_tripwire(),
                multi_file,
                &mut context_file_birth,
            );
            #[cfg(test)]
            posture_admissions.insert(
                item.source_session_id.clone(),
                ClaudePostureAdmission::FileBirth(verdict),
            );
            #[cfg(not(test))]
            let _ = verdict;
        }
        // Cache rows ship only for an owned file (an Admitted file birth),
        // and only its own requests: those not more than the copy slack
        // before its content birth. No content birth (no timed own response)
        // ships nothing. The pause and size counts read the same requests; the
        // money fold has already set copies aside, also those of a file outside
        // this batch, so they need only the Admitted verdict.
        let ownership = cache_ownership
            .filter(|_| item.claude_file_birth_verdict == Some(ClaudeFileBirthVerdict::Admitted));
        (item.cache_pause_counts, item.context_size_counts) = ownership
            .as_ref()
            .and_then(|ownership| claude_request_counts(item, ownership.birth))
            .map(|(pauses, sizes)| (Some(pauses), sizes))
            .unwrap_or_default();
        // A row whose request another family file holds too would be listed
        // under both. The root is preferred, then the subagent file on the page
        // that was created first. A record outside the page does not say which of two
        // subagent files was first: this one drops the row and says partial.
        // The rows are worked out first, so the item's next request keeps its
        // comparison.
        item.cache_observations = ownership.map(|ownership| {
            let mut undecided = false;
            let mut wire = cache_wire(
                &item.source_session_id,
                item.cache_requests.iter().filter(|request| {
                    sources::claude::context_file_birth::cache_owns(
                        ownership.birth,
                        &request.slot.occurred_at,
                    )
                }),
                item.cache_requests_complete,
            );
            wire.operations.retain(|operation| {
                let Operation::Upsert { observation } = operation else {
                    return true;
                };
                let request = observation.affected_request_ref.as_str();
                if ownership.held_earlier.contains(request) {
                    return false;
                }
                let holder = outside.holder(item, request);
                undecided |= holder == Some(false);
                holder.is_none()
            });
            if undecided {
                wire.coverage = "partial".into();
            }
            wire
        });
        // Context posture participates in semantic identity. Recompute after
        // the ownership fold.
        item.snapshot_fingerprint = snapshot_fingerprint(SnapshotSource::ClaudeCode, item);
    }
    note_claude_reemission_stop(&context_file_birth, file_birth_tripwire.over_bound_roots());

    let mut disposition = ClaudeUsageAuthorityDisposition {
        #[cfg(test)]
        posture_admissions,
        context_file_birth,
        ..ClaudeUsageAuthorityDisposition::default()
    };
    for item in snapshots.iter() {
        if item.usage_accounting_contract.as_deref() != Some("session_exclusive_reported_usage:v1")
        {
            disposition.context_file_birth.record_contractless(item);
        }
    }
    disposition
}

/// One owned file's pause and context size counts (`usage/cache_pause_counts.rs`): the
/// requests its cache rows read, less those the money fold does not count (a
/// set-aside copy, zero usage), keyed by each one's money hour, model and
/// context bucket. A request whose money key the cells cannot take is left
/// out and makes the list partial. None without a money fold.
fn claude_request_counts(
    item: &SnapshotItem,
    birth: i128,
) -> Option<(CachePauseCounts, Option<ContextSizeCounts>)> {
    use crate::snapshots::usage::cache_observations::{comparable, upload::unique_owned};
    let fold = item.claude_money.as_deref()?;
    let owned = unique_owned(item.cache_requests.iter().filter(|request| {
        sources::claude::context_file_birth::cache_owns(birth, &request.slot.occurred_at)
    }));
    let Some(owned) = owned.filter(|_| item.cache_requests_complete) else {
        return Some((
            CachePauseCounts::new(false, item.claude_subagent_builtin, &[]),
            None,
        ));
    };
    let mut complete =
        item.claude_context_curve_identity_complete && fold.entity.resolver_conflicts == 0;
    let mut rows = Vec::new();
    let mut previous: Option<&OwnedRequest> = None;
    let mut previous_sequence = None;
    let mut busts = item
        .claude_context_curve_request_index_complete
        .then_some(0u64);
    let markers = &item.claude_context_curve_boundaries;
    for request in &owned {
        let Some(occurrence) = item.claude_usage_occurrences.get(&request.slot.request_ref) else {
            complete = false;
            continue;
        };
        if fold.is_skipped(occurrence.sequence) || occurrence.usage.is_zero() {
            continue;
        }
        // An attached telemetry row may supply the money row's model; the
        // cells cannot see it, so they take only a transcript-named model.
        let key = (!occurrence.telemetry_attached || occurrence.model.is_some())
            .then(|| fold.occurrence_key(occurrence))
            .flatten();
        let Some((bucket_start, model, context)) = key else {
            complete = false;
            continue;
        };
        let context_bucket = match context.get("context_bucket").map(String::as_str) {
            None => None,
            Some("short") => Some("short"),
            Some("long") => Some("long"),
            Some(_) => {
                complete = false;
                continue;
            }
        };
        let usage = &occurrence.usage;
        let slot = &request.slot;
        // Iterations can contribute to billing without appearing in the
        // terminal slot. A missing or contradictory counter is not zero.
        if !occurrence.event_clock_complete
            || slot.cache_read_tokens != Some(usage.cache_read_tokens)
            || slot.cache_creation_tokens.is_none()
            || slot.cache_creation_tokens
                != usage
                    .cache_creation_5m_tokens
                    .checked_add(usage.cache_creation_1h_tokens)
            || slot.prompt_tokens != Some(occurrence.effective_input_context)
        {
            busts = None;
        }
        if let Some((prior, sequence)) = previous.zip(previous_sequence) {
            // Marker positions refer to all responses, including skipped copies
            // and zero rows. Only a counted request consumes a marker.
            let next = markers.partition_point(|marker| marker.response_count_before <= sequence);
            if sequence >= occurrence.sequence
                || cache_observations::elapsed(&prior.slot.occurred_at, &slot.occurred_at).is_none()
            {
                busts = None;
            } else if !markers
                .get(next)
                .is_some_and(|marker| marker.response_count_before <= occurrence.sequence)
            {
                busts = busts.and_then(|count| count.checked_add(bust(&prior.slot, slot)?));
            }
        }
        previous_sequence = Some(occurrence.sequence);
        rows.push(PauseRow {
            at: request.slot.occurred_at.clone(),
            bucket_start,
            model,
            context_bucket,
            requests: usage.request_count,
            effective_input_context: occurrence.effective_input_context,
            output: usage.output_tokens,
            input: usage.input_tokens,
            read: usage.cache_read_tokens,
            write_5m: usage.cache_creation_5m_tokens,
            write_1h: usage.cache_creation_1h_tokens,
            boundary: previous.is_some_and(|prior| !comparable(prior, request)),
        });
        previous = Some(request);
    }
    // A pre-birth response outside the cache window can still be billed
    // when no earlier holder proved a copy. An advisor part is billed under its
    // own model and prompt, which no cell holds. Never send a partial size list.
    let counted = || {
        item.claude_usage_occurrences.values().filter(|occurrence| {
            !fold.is_skipped(occurrence.sequence) && !occurrence.usage.is_zero()
        })
    };
    let sizes = (complete
        && rows.len() == counted().count()
        && counted().all(|occurrence| occurrence.advisor.is_empty()))
    .then(|| ContextSizeCounts::new(&rows, busts))
    .flatten();
    Some((
        CachePauseCounts::new(complete, item.claude_subagent_builtin, &rows),
        sizes,
    ))
}

pub(in crate::snapshots) fn claude_snapshot_family_root(item: &SnapshotItem) -> String {
    claude_snapshot_family_root_ref(item).to_owned()
}

pub(in crate::snapshots) fn claude_snapshot_family_root_ref(item: &SnapshotItem) -> &str {
    item.attribution_facts
        .iter()
        .find(|fact| fact.field == "root_session_ref")
        .map(|fact| fact.value.as_str())
        .or_else(|| {
            item.source_session_id
                .split_once("_agent-")
                .map(|(root, _)| root)
        })
        .unwrap_or(&item.source_session_id)
}
