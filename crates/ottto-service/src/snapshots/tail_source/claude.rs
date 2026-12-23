//! The Claude Code Tail codec.
//!
//! Head: the identity, the checkpoint certificate, the read report and the
//! three reduction scalars, the response selectors and every accumulator
//! field stored by its class. Pages: the responses (each beside its key, so
//! the index re-derives), the capability tool uses, the changed-file hashes,
//! the hourly capability buckets, the compaction observations and the session
//! facts. Finish-only and live fields are never stored. Content (`X`: title,
//! first prompt, workspace, opening settings with each opening call's file
//! paths by call id) is a session fact, never read back from the file. Skill
//! labels are stored as they are.
use super::{
    changed_files, decode_envelope, encode_envelope, fixed_pages, full_log_pages, hour, log,
    page_bytes, read_page, read_shared_page, read_slot_vec, shared_elements, shared_pages, slot,
    slot_start, CollectionSpec, DecodedHead, HeadIdentity, ReconstructCause, TailSource,
    CHANGED_FILES, SESSION_FACTS,
};
use crate::durable_tail_codec::{Durable, Refuse};
use crate::snapshots::state_v2::Collection;
use crate::snapshots::*;
use crate::transcript_acquisition::DurableCertificate;

const RESPONSES_G: u32 = 256;
const LOG_G: u32 = 256;
const COMPACTIONS_G: u32 = 64;

const COLLECTIONS: [CollectionSpec; 6] = [
    slot(Collection::Responses, RESPONSES_G),
    log(Collection::ToolUses, LOG_G),
    CHANGED_FILES,
    hour(Collection::CapabilityHours),
    slot(Collection::Compactions, COMPACTIONS_G),
    SESSION_FACTS,
];

pub(in crate::snapshots) use crate::snapshots::sources::claude::Claude;

impl TailSource for Claude {
    const SOURCE: SnapshotSource = SnapshotSource::ClaudeCode;

    fn retained_heap(index: &ScanIndex) -> Option<serde_json::Value> {
        claude_request_census::retained_heap(index)
    }

    fn collections() -> &'static [CollectionSpec] {
        &COLLECTIONS
    }

    fn elements(acc: &SnapshotAccumulator, collection: Collection) -> u64 {
        (match collection {
            Collection::Responses => acc.claude_responses.values().len(),
            Collection::ToolUses => acc.seen_claude_capability_tool_uses.len(),
            Collection::Compactions => acc.claude_compaction_observations.len(),
            _ => shared_elements(acc, collection),
        }) as u64
    }

    fn finish_field_nonempty(acc: &SnapshotAccumulator) -> Option<&'static str> {
        [
            (
                "claude_usage_request_ids",
                !acc.claude_usage_request_ids.is_empty(),
            ),
            (
                "claude_usage_occurrences",
                !acc.claude_usage_occurrences.is_empty(),
            ),
            ("claude_money", acc.claude_money.is_some()),
            ("cache_observations", acc.cache_observations.is_some()),
            ("cache_requests", !acc.cache_requests.is_empty()),
            ("usage_buckets", !acc.usage_buckets.is_empty()),
            (
                "accepted_usage_totals",
                acc.accepted_usage_totals != UsageTotals::default(),
            ),
            (
                "session_cumulative_usage",
                acc.session_cumulative_usage.is_some(),
            ),
            (
                "claude_desktop_identity",
                acc.claude_desktop_identity.is_some(),
            ),
            (
                "claude_desktop_spawn_lineage",
                acc.claude_desktop_spawn_lineage.is_some(),
            ),
            (
                "claude_desktop_scheduled_task",
                acc.claude_desktop_scheduled_task,
            ),
            (
                "claude_desktop_scheduled_task_id",
                acc.claude_desktop_scheduled_task_id.is_some(),
            ),
            (
                "account_identifier_hash",
                acc.account_identifier_hash.is_some(),
            ),
        ]
        .into_iter()
        .find_map(|(field, set)| set.then_some(field))
    }

    /// The capability tool uses; the changed files as every codec's.
    fn log_keys(acc: &SnapshotAccumulator, collection: Collection) -> Vec<&String> {
        match collection {
            Collection::ToolUses => acc.seen_claude_capability_tool_uses.keys().collect(),
            _ => changed_files::keys(acc),
        }
    }

    fn log_page(collection: Collection, keys: &[&String]) -> Result<Vec<u8>, Refuse> {
        match collection {
            Collection::ToolUses => page_bytes(keys.iter(), |id, e| id.put(e)),
            _ => changed_files::page(keys),
        }
    }

    fn log_page_keys(
        collection: Collection,
        bytes: &[u8],
    ) -> Result<Vec<String>, ReconstructCause> {
        if collection != Collection::ToolUses {
            return changed_files::page_keys(bytes);
        }
        let mut keys = Vec::new();
        read_page(bytes, LOG_G, |d| {
            keys.push(String::take(d)?);
            Ok(())
        })?;
        Ok(keys)
    }

    fn encode_head(
        view: &PreFinalization<'_>,
        certificate: &DurableCertificate,
        id: &HeadIdentity,
    ) -> Result<Vec<u8>, Refuse> {
        let selectors = &view.accumulator.claude_responses.selectors;
        encode_envelope(view, certificate, id, |e| selectors.put(e), |_| Ok(()))
    }

    fn encode_pages(
        acc: &SnapshotAccumulator,
        collection: Collection,
    ) -> Result<Vec<(u64, Vec<u8>)>, Refuse> {
        match collection {
            Collection::Responses => {
                let book = &acc.claude_responses;
                let entries: Vec<_> = book.slot_keys().into_iter().zip(book.values()).collect();
                fixed_pages(&entries, RESPONSES_G, |(key, response), e| {
                    e.len_prefixed(key.as_bytes())?;
                    response.put(e)
                })
            }
            Collection::ToolUses => full_log_pages::<Self>(acc, collection, LOG_G),
            Collection::Compactions => fixed_pages(
                &acc.claude_compaction_observations,
                COMPACTIONS_G,
                |observation, e| observation.put(e),
            ),
            _ => shared_pages::<Self>(acc, collection),
        }
    }

    fn decode_head(
        revision: u32,
        head: &[u8],
        into: &mut SnapshotAccumulator,
    ) -> Result<DecodedHead, ReconstructCause> {
        let (mut acc, selectors, (), decoded) =
            decode_envelope::<Self, _, _>(revision, head, ClaudeSelectorTable::take, |_| Ok(()))?;
        acc.claude_responses.selectors = selectors;
        *into = acc;
        Ok(decoded)
    }

    fn decode_page(
        collection: Collection,
        page: u64,
        bytes: &[u8],
        into: &mut SnapshotAccumulator,
    ) -> Result<(), ReconstructCause> {
        match collection {
            Collection::Responses => {
                let book = &mut into.claude_responses;
                slot_start(page, RESPONSES_G, book.values().len())?;
                read_page(bytes, RESPONSES_G, |d| {
                    let key = String::take(d)?;
                    let response = ClaudeResponseObservation::take(d)?;
                    if book.get_mut(&key).is_some() || !book.insert(key, response) {
                        return Err(ReconstructCause::Corrupt);
                    }
                    Ok(())
                })
            }
            Collection::ToolUses => read_page(bytes, LOG_G, |d| {
                let id = String::take(d)?;
                match into.seen_claude_capability_tool_uses.insert(id, ()) {
                    None => Ok(()),
                    Some(()) => Err(ReconstructCause::Corrupt),
                }
            }),
            Collection::Compactions => read_slot_vec(
                page,
                bytes,
                COMPACTIONS_G,
                &mut into.claude_compaction_observations,
            ),
            _ => read_shared_page(collection, page, bytes, into),
        }
    }

    /// Request boundaries and marker order: response sequences rise by slot
    /// and stay below the file's response count, and every marker or
    /// compaction position is at most that count. An advisor part carries the
    /// sequence of a response retained in an earlier slot, at any distance.
    fn facts(acc: &SnapshotAccumulator) -> Result<(), ReconstructCause> {
        let total = acc.claude_response_sequence;
        let mut next = 0;
        let advisor = acc.claude_responses.advisor_slots();
        let mut responses = Vec::new();
        for (slot, response) in acc.claude_responses.values().enumerate() {
            if advisor.get(slot).copied().unwrap_or(false) {
                if responses.binary_search(&response.sequence).is_err() {
                    return Err(ReconstructCause::Corrupt);
                }
                continue;
            }
            if response.sequence < next || response.sequence >= total {
                return Err(ReconstructCause::Corrupt);
            }
            next = response.sequence + 1;
            if !advisor.is_empty() {
                responses.push(response.sequence);
            }
        }
        let markers_in_order = match acc.claude_org_markers.as_ref() {
            Some(markers) => markers.positions().all(|position| position <= total),
            None => true,
        };
        let compactions_in_order = acc
            .claude_compaction_observations
            .iter()
            .all(|observation| observation.response_count_before <= total);
        if markers_in_order && compactions_in_order {
            Ok(())
        } else {
            Err(ReconstructCause::Corrupt)
        }
    }

    /// The one keyed field is the org markers' `session_context` digest,
    /// an HMAC under the attribution key.
    fn key_epoch() -> Option<[u8; 32]> {
        claude_request_identity::session_context_key_epoch()
    }
}

#[cfg(test)]
pub(super) mod tests;
