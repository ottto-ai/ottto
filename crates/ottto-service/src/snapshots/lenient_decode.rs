//! Persistence boundary only. Holds never grant proof, acceptance or retry.
use super::*;
use serde::ser::{SerializeMap, Serializer};
use serde_json::value::RawValue;
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::sync::Arc;

// Native raw custody is admitted before allocating bytes.
const HOLD_BYTES_MAX: u64 = 8 * 1024 * 1024;
const HOLD_COUNT_MAX: usize = 4096;
// Inline bookkeeping retained for each slot: key/map entries, shared payload
// and Arc counters, and both fixed-size scope keys. Tree-node slack remains
// O(1) per hold, as in the native typed maps; no corpus-sized metadata credit.
const HOLD_RECORD_OVERHEAD: u64 = (std::mem::size_of::<(String, Arc<HeldRaw>)>()
    + std::mem::size_of::<HeldRaw>()
    + 2 * std::mem::size_of::<usize>()
    + 2 * std::mem::size_of::<[u8; 32]>()
    + std::mem::size_of::<(&str, HeldSlots)>()) as u64;

type HeldSlots = BTreeMap<String, Arc<HeldRaw>>;
#[derive(Debug, Clone, Default)]
pub(super) struct Holds(
    BTreeMap<&'static str, HeldSlots>,
    RepairProvenance,
    BTreeSet<[u8; 32]>, // held file family roots; fixed-size metadata per hold
    BTreeSet<[u8; 32]>, // known protected owners; no reverse file scan
);
// Fixed-size multiset commitment to negative records repaired/dropped at the
// persistence boundary. Neither corpus size nor Clone adds retained allocations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RepairProvenance {
    sum: u128,
    count: u64,
}
impl RepairProvenance {
    fn entry(field: &str, key: &str, raw_hash: [u8; 32]) -> u128 {
        let mut hash = Sha256::new();
        hash.update((field.len() as u64).to_le_bytes());
        hash.update(field.as_bytes());
        hash.update((key.len() as u64).to_le_bytes());
        hash.update(key.as_bytes());
        hash.update(raw_hash);
        u128::from_le_bytes(hash.finalize()[..16].try_into().expect("digest prefix"))
    }
    fn add(&mut self, field: &str, key: &str, raw_hash: [u8; 32]) {
        self.sum = self.sum.wrapping_add(Self::entry(field, key, raw_hash));
        self.count = self
            .count
            .checked_add(1)
            .expect("input record count fits u64");
    }
    fn remove(&mut self, field: &str, key: &str, raw_hash: [u8; 32]) {
        self.sum = self.sum.wrapping_sub(Self::entry(field, key, raw_hash));
        self.count = self.count.checked_sub(1).expect("record was repaired");
    }
}
#[derive(Debug)]
struct HeldRaw(Box<RawValue>, Option<std::ops::Range<usize>>, u64); // admitted key/value/bookkeeping charge
impl HeldRaw {
    fn get(&self) -> &str {
        self.0.get()
    }
    fn owner(&self) -> Option<&str> {
        self.1
            .as_ref()
            .and_then(|span| self.get().get(span.clone()))
    }
}
impl crate::heap_layout_bound::HeapLayoutBound for HeldRaw {
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        // The optional owner is an inline range into this immutable raw slot.
        c.add(self.get().len())
    }
}
impl Holds {
    // Exact immutable custody access, without serializing HeldRaw.
    pub(super) fn v2_provenance(&self) -> (u128, u64) {
        (self.1.sum, self.1.count)
    }
    pub(super) fn v2_entries(
        &self,
    ) -> impl Iterator<Item = (&str, &str, &[u8], Option<std::ops::Range<usize>>, u64)> {
        self.0.iter().flat_map(|(field, slots)| {
            slots.iter().map(move |(key, raw)| {
                (
                    *field,
                    key.as_str(),
                    raw.get().as_bytes(),
                    raw.1.clone(),
                    raw.2,
                )
            })
        })
    }
    pub(super) fn v2_insert(
        &mut self,
        field: &str,
        key: String,
        bytes: Vec<u8>,
        owner: Option<std::ops::Range<usize>>,
        charge: u64,
    ) -> anyhow::Result<()> {
        let field = FIELDS
            .iter()
            .copied()
            .find(|f| *f == field)
            .or_else(|| (field == "growth_retention").then_some("growth_retention"))
            .ok_or_else(|| anyhow::anyhow!("state_v2_unknown_hold"))?;
        anyhow::ensure!(
            matches!(
                field,
                "files"
                    | "growth_retention"
                    | "claude_usage_family_witnesses"
                    | "claude_usage_authority_quarantine"
                    | "quarantined_snapshot_fingerprints"
            ),
            "state_v2_unknown_hold"
        );
        anyhow::ensure!(
            !key.is_empty() && bytes.len() as u64 <= HOLD_BYTES_MAX && charge >= bytes.len() as u64,
            "state_v2_hold_admission"
        );
        anyhow::ensure!(
            self.held_bytes()
                .checked_add(charge)
                .is_some_and(|n| n <= HOLD_BYTES_MAX)
                && self.0.values().map(BTreeMap::len).sum::<usize>() < HOLD_COUNT_MAX,
            "state_v2_hold_admission"
        );
        let text = String::from_utf8(bytes)?;
        let len = text.len();
        let raw = RawValue::from_string(text)?;
        anyhow::ensure!(raw.get().len() == len, "state_v2_hold_lexeme_changed");
        let expected_owner = (field == "files").then(|| held_file_owner(&raw)).flatten();
        anyhow::ensure!(owner == expected_owner, "state_v2_hold_owner_changed");
        let previous = self
            .0
            .entry(field)
            .or_default()
            .insert(key, Arc::new(HeldRaw(raw, owner, charge)));
        anyhow::ensure!(previous.is_none(), "state_v2_duplicate_hold");
        Ok(())
    }
    /// Attach synthetic raw custody using the same owner proof and admission as native rows.
    #[cfg(test)]
    pub(super) fn insert_fixture_raw(&mut self, field: &str, key: &str, raw: &str) {
        let owner = (field == "files")
            .then(|| held_file_owner(serde_json::from_str(raw).unwrap()))
            .flatten();
        let key_len = serde_json::to_string(key).unwrap().len();
        let charge = key_len as u64 + raw.len() as u64 + HOLD_RECORD_OVERHEAD;
        self.v2_insert(field, key.into(), raw.as_bytes().to_vec(), owner, charge)
            .unwrap();
        self.rebuild_scopes();
    }

    pub(super) fn v2_finish(&mut self, provenance: (u128, u64)) {
        self.1 = RepairProvenance {
            sum: provenance.0,
            count: provenance.1,
        };
        self.rebuild_scopes();
    }
    pub(super) fn file_keys(&self) -> impl Iterator<Item = &str> {
        self.0
            .get("files")
            .into_iter()
            .flat_map(|slots| slots.keys())
            .map(String::as_str)
    }

    fn rebuild_scopes(&mut self) {
        if self.0.is_empty() {
            // Removing the final repaired slot can leave an allocated empty
            // BTree root. Published empty Holds must own no container storage;
            // otherwise a repair-only corpus would retain that parser scratch.
            self.0 = BTreeMap::new();
            self.2 = BTreeSet::new();
            self.3 = BTreeSet::new();
            return;
        }
        let files = self.0.get("files");
        self.2 = files
            .into_iter()
            .flat_map(|slots| slots.keys())
            .filter_map(|key| {
                claude_index_path_member_ref(Path::new(key)).map(|member| repair_key(member.root))
            })
            .collect();
        self.3 = files
            .into_iter()
            .flat_map(|slots| slots.values())
            .filter_map(|raw| raw.owner().map(repair_key))
            .collect();
    }
    #[cfg(test)]
    pub(super) fn provenance_receipt(&self) -> (usize, u64, u128) {
        (
            std::mem::size_of::<RepairProvenance>(),
            self.1.count,
            self.1.sum,
        )
    }
    pub(super) fn contains(&self, field: &str, key: &str) -> bool {
        self.0.get(field).is_some_and(|map| map.contains_key(key))
    }
    // Admitted key/value/bookkeeping charge of every held slot.
    pub(super) fn held_bytes(&self) -> u64 {
        self.0
            .values()
            .flat_map(|slots| slots.values())
            .map(|raw| raw.2)
            .sum()
    }
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(super) fn same_as(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self.0.iter().all(|(field, map)| {
                other.0.get(field).is_some_and(|right| {
                    map.len() == right.len()
                        && map.iter().all(|(key, raw)| {
                            right.get(key).is_some_and(|value| raw.get() == value.get())
                        })
                })
            })
    }
}
impl crate::heap_layout_bound::HeapLayoutBound for Holds {
    // Both maps and the shared raw payloads are immutable without &mut self.
    const STABLE_HEAP: bool = true;
    fn heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        // Only Default/Clone or rebuild_scopes-published values escape the
        // decoder. Their empty containers have been replaced with fresh ones;
        // unlike arbitrary empty BTrees they cannot retain allocated roots.
        if self.0.is_empty() && self.2.is_empty() && self.3.is_empty() {
            return Some(());
        }
        crate::heap_layout_bound::HeapLayoutBound::heap_bound(&self.0, c)?;
        crate::heap_layout_bound::HeapLayoutBound::heap_bound(&self.2, c)?;
        crate::heap_layout_bound::HeapLayoutBound::heap_bound(&self.3, c)
    }
    fn completed_heap_bound(&self, c: &mut crate::heap_layout_bound::Counter) -> Option<()> {
        if self.0.is_empty() && self.2.is_empty() && self.3.is_empty() {
            return Some(());
        }
        crate::heap_layout_bound::HeapLayoutBound::completed_heap_bound(&self.0, c)?;
        crate::heap_layout_bound::HeapLayoutBound::completed_heap_bound(&self.2, c)?;
        crate::heap_layout_bound::HeapLayoutBound::completed_heap_bound(&self.3, c)
    }
}

/// The record map a field's codec writes.
trait Records {
    type Value: Serialize;
    fn records(&self) -> &BTreeMap<String, Self::Value>;
}
impl<T: Serialize> Records for BTreeMap<String, T> {
    type Value = T;
    fn records(&self) -> &Self {
        self
    }
}
impl<T: Serialize> Records for SharedMap<String, T> {
    type Value = Shared<T>;
    fn records(&self) -> &BTreeMap<String, Shared<T>> {
        self
    }
}
struct WireMap<'a, T>(&'a BTreeMap<String, T>, Option<&'a HeldSlots>);
impl<T: Serialize> Serialize for WireMap<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in self.0 {
            if !self.1.is_some_and(|held| held.contains_key(key)) {
                map.serialize_entry(key, value)?;
            }
        }
        if let Some(held) = self.1 {
            for (key, raw) in held {
                map.serialize_entry(key, raw.0.as_ref())?;
            }
        }
        map.end()
    }
}

impl Serialize for ScanIndex {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        macro_rules! field {
            ($name:ident) => {
                map.serialize_entry(stringify!($name), &self.$name)?
            };
            ($name:ident, $skip:path) => {
                if !$skip(&self.$name) {
                    field!($name);
                }
            };
            (held $name:ident) => {
                if !self.$name.is_empty() || self.decode_holds.0.contains_key(stringify!($name)) {
                    map.serialize_entry(
                        stringify!($name),
                        &WireMap(
                            Records::records(&self.$name),
                            self.decode_holds.0.get(stringify!($name)),
                        ),
                    )?;
                }
            };
        }
        field!(schema_version);
        field!(generation);
        map.serialize_entry(
            "files",
            &WireMap(&self.files, self.decode_holds.0.get("files")),
        )?;
        field!(session_account_bindings, BTreeMap::is_empty);
        field!(terminal_jsonl_dispositions, BTreeMap::is_empty);
        field!(known_configured_scan_roots, BTreeSet::is_empty);
        field!(legacy_unresolved_root_file_witnesses, BTreeSet::is_empty);
        field!(claude_desktop_title_files, BTreeMap::is_empty);
        field!(held claude_usage_family_witnesses);
        field!(claude_request_census, ClaudeRequestCensus::is_empty);
        field!(held claude_usage_authority_quarantine);
        field!(claude_account_deferred_holds, BTreeMap::is_empty);
        field!(claude_request_identity_contract, Option::is_none);
        field!(claude_desktop_store_cursor, Option::is_none);
        field!(claude_desktop_store_upper_bound, Option::is_none);
        field!(claude_desktop_store_sweep_had_errors);
        field!(claude_desktop_identity_census_complete);
        field!(claude_desktop_lineage_census_complete);
        field!(claude_desktop_store_retry_attempt);
        field!(
            claude_desktop_store_retry_not_before_unix_seconds,
            Option::is_none
        );
        field!(resume_after_path, Option::is_none);
        field!(resume_upper_bound_path, Option::is_none);
        field!(resume_census_window_end, Option::is_none);
        field!(bounded_sweep_had_unsettled_upload);
        field!(bounded_sweep_unsettled_causes, is_zero_u16);
        field!(traversal, Option::is_none);
        field!(scan_residue_witness, Option::is_none);
        field!(historical_replay_generation, Option::is_none);
        field!(confirmed_empty_files, BTreeSet::is_empty);
        field!(file_snapshot_fingerprints, BTreeMap::is_empty);
        field!(snapshot_activity_at, BTreeMap::is_empty);
        field!(accepted_snapshot_fingerprints, BTreeSet::is_empty);
        field!(accepted_snapshot_fingerprint_ledger_version, is_zero_u8);
        field!(held quarantined_snapshot_fingerprints);
        field!(claude_history_cutoff_unix_seconds, Option::is_none);
        field!(claude_history_gate_loaded, std::ops::Not::not);
        field!(claude_history_move_not_full, std::ops::Not::not);
        field!(claude_history_move_released, std::ops::Not::not);
        field!(accepted_incidence_pending_census, std::ops::Not::not);
        field!(accepted_rebuild_incidence, BTreeMap::is_empty);
        field!(accepted_rebuild_pending_since_unix_seconds, Option::is_none);
        field!(accepted_rebuild_last_alarm_unix_seconds, Option::is_none);
        field!(upload_ack_retirement_handoff, Option::is_none);
        field!(
            claude_money_birth_store,
            claude_money_birth_store::BirthStore::is_empty
        );
        field!(
            claude_desktop_store_inventory,
            claude_desktop_store_inventory_is_legacy
        );
        field!(
            claude_copy_removals,
            claude_request_money::copy_removals::CopyRemovals::is_unwritten
        );
        field!(
            upload_context_proof,
            upload_context_receipt::ProofState::is_empty
        );
        field!(copy_prefix_last_accepted_nonce, Option::is_none);
        field!(tail_discovery, TailDiscovery::is_empty);
        map.end()
    }
}

pub(super) const FIELDS: &[&str] = &[
    "schema_version",
    "generation",
    "upload_context_fingerprint", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "files",
    "session_account_bindings",
    "terminal_jsonl_dispositions",
    "known_configured_scan_roots",
    "legacy_unresolved_root_file_witnesses",
    "codex_state_only_snapshot_fingerprints", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "codex_state_only_blocked_session_ids", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "codex_state_only_blocked_by_file", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "codex_state_only_blocked_unattributed", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "codex_state_only_blocked_legacy", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "codex_state_only_blocked_attributed", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "codex_parent_ownership_refs",
    "codex_parent_ownership_ledgers",
    "codex_parent_side_requests",
    "codex_parent_side",
    "codex_parent_side_generation",
    "codex_parent_proof_wrap_epoch",
    "codex_parent_prefix_proofs",
    "codex_parent_proof_cursor",
    "codex_parent_side_cursor",
    "codex_parent_proof_seq",
    "codex_proof_index_incarnation",
    "claude_desktop_title_files",
    "claude_account_family_witnesses", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_account_family_pending", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_usage_family_witnesses",
    "claude_usage_family_pending", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_request_census",
    "claude_request_census_shadow", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_usage_authority_quarantine",
    "claude_retired_family_tombstones", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_retired_family_tombstones_initialized", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_retired_family_tombstones_uncertain", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_duplicate_request_owners", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_duplicate_request_witness_overflowed", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_owned_start_census", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_account_deferred_holds",
    "claude_duplicate_fence_rearm_attempt", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_duplicate_fence_next_full_rearm_unix_seconds", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_full_rearm_progress", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_request_identity_contract",
    "claude_request_identity_contract_changed", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_desktop_store_cursor",
    "claude_desktop_store_upper_bound",
    "claude_desktop_store_sweep_had_errors",
    "claude_desktop_identity_census_complete",
    "claude_desktop_lineage_census_complete",
    "claude_desktop_census_witness", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_desktop_store_retry_attempt",
    "claude_desktop_store_retry_not_before_unix_seconds",
    "resume_after_path",
    "resume_upper_bound_path",
    "resume_census_window_end",
    "bounded_sweep_had_unsettled_upload",
    "bounded_sweep_unsettled_causes",
    "traversal",
    "claude_stale_family_carry", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "scan_residue_witness",
    "historical_replay_generation",
    "context_curve_capability_enabled", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "context_curve_replay_epoch", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "completed_context_curve_replay_generation", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "confirmed_empty_files",
    "file_snapshot_fingerprints",
    "snapshot_activity_at",
    "accepted_snapshot_fingerprints",
    "accepted_snapshot_fingerprint_ledger_version",
    "legacy_settlement_reconcile_after_fingerprint", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "quarantined_snapshot_fingerprints",
    "claude_history_cutoff_unix_seconds",
    "claude_history_gate_loaded",
    "claude_history_move_not_full",
    "claude_history_move_released",
    "accepted_incidence_pending_census",
    "accepted_rebuild_incidence",
    "accepted_rebuild_pending_since_unix_seconds",
    "accepted_rebuild_last_alarm_unix_seconds",
    "codex_counting_tombstones",
    "reread_guard", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "codex_counting_evicted_legacy",
    "upload_ack_retirement_handoff",
    "held_audit_progress", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "claude_money_birth_store",
    "claude_desktop_store_inventory", // Only versioned cursor fences are serialized.
    "claude_copy_removals",
    "upload_context_proof",
    "archives",
    "archive_deferred_alarm_count",
    "copy_prefix_last_accepted_nonce",
    "claude_folder_login_ledger", // TOMBSTONE: retired; the name stays accepted in stored field presence.
    "tail_discovery",
];

/// An accepted ledger older than this build reads: held until a reset.
pub(super) const OLDER_LEDGER_REFUSAL: &str = "older accepted-ledger version";

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("scan index JSON syntax: {0}")]
    Syntax(serde_json::Error),
    #[error("scan index I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("scan index refused: {0}")]
    Refused(&'static str),
    #[error("lenient_hold_budget_exceeded")]
    HoldBudget,
}
#[derive(Default)]
struct Counts {
    drops: ScanIndexLoadDrops,
    held: usize,
    files: usize,
    families: usize,
    authority_repairs: usize,
}
struct Decoder<R> {
    reader: R,

    held_bytes: u64,
    held_count: usize,
    holds: Holds,
    counts: Counts,
    family_spans: BTreeMap<&'static str, Span>,

    // Hydrate keeps immutable raw evidence alive until freeze/drop analysis.
    original_holds: Option<Holds>,
}
#[derive(Clone, Copy)]
struct Span {
    start: u64,
    len: u64,
}

// Bound nesting before examining a native raw slot.
const MAX_JSON_DEPTH: usize = 256;
fn json_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}
fn syntax() -> Error {
    Error::Syntax(<serde_json::Error as serde::de::Error>::custom(
        "invalid scan index JSON",
    ))
}
fn peek<R: BufRead>(reader: &mut R) -> std::result::Result<Option<u8>, Error> {
    Ok(reader.fill_buf()?.first().copied())
}
fn whitespace<R: BufRead>(reader: &mut R) -> std::result::Result<Option<u8>, Error> {
    loop {
        let bytes = reader.fill_buf()?;
        let count = bytes.iter().take_while(|&&byte| json_ws(byte)).count();
        if count == 0 {
            return Ok(bytes.first().copied());
        }
        reader.consume(count);
    }
}
#[derive(Clone, Copy, Default)]
enum NumberState {
    #[default]
    None,
    Sign,
    Zero,
    Integer,
    Dot,
    Fraction,
    Exponent,
    ExponentSign,
    ExponentDigits,
}
impl NumberState {
    fn finish(&mut self) -> std::result::Result<(), Error> {
        if matches!(
            self,
            Self::Sign | Self::Dot | Self::Exponent | Self::ExponentSign
        ) {
            return Err(syntax());
        }
        *self = Self::None;
        Ok(())
    }
    fn byte(&mut self, byte: u8) -> std::result::Result<(), Error> {
        if json_ws(byte) || matches!(byte, b'{' | b'[' | b'}' | b']' | b',' | b':') {
            return self.finish();
        }
        *self = match (*self, byte) {
            (Self::None, b'-') => Self::Sign,
            (Self::None | Self::Sign, b'0') => Self::Zero,
            (Self::None | Self::Sign, b'1'..=b'9') => Self::Integer,
            (Self::Integer, b'0'..=b'9') => Self::Integer,
            (Self::Zero | Self::Integer, b'.') => Self::Dot,
            (Self::Dot | Self::Fraction, b'0'..=b'9') => Self::Fraction,
            (Self::Zero | Self::Integer | Self::Fraction, b'e' | b'E') => Self::Exponent,
            (Self::Exponent, b'+' | b'-') => Self::ExponentSign,
            (Self::Exponent | Self::ExponentSign | Self::ExponentDigits, b'0'..=b'9') => {
                Self::ExponentDigits
            }
            (Self::None, _) => Self::None, // strings/literals checked after the gate
            _ => return Err(syntax()),
        };
        Ok(())
    }
}
fn lexical_span<R: BufRead + Seek>(reader: &mut R) -> std::result::Result<Span, Error> {
    let first = whitespace(reader)?.ok_or_else(syntax)?;
    if matches!(first, b',' | b'}' | b']' | b':') {
        return Err(syntax());
    }
    let start = reader.stream_position()?;
    let compound = matches!(first, b'{' | b'[' | b'"');
    let mut len = 0u64;
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut number = NumberState::None;
    loop {
        let Some(byte) = peek(reader)? else {
            if depth != 0 || quoted {
                return Err(syntax());
            }
            break;
        };
        if len > 0 && depth == 0 && !quoted && (json_ws(byte) || matches!(byte, b',' | b'}' | b']'))
        {
            break;
        }
        reader.consume(1);
        len += 1;
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            number.byte(byte)?;
            match byte {
                b'"' => {
                    quoted = true;
                    number = NumberState::None;
                }
                b'{' | b'[' => {
                    depth = depth
                        .checked_add(1)
                        .ok_or(Error::Refused("nesting resource cap"))?;
                    if depth > MAX_JSON_DEPTH {
                        return Err(Error::Refused("main document nesting resource cap"));
                    }
                }
                b'}' | b']' => depth = depth.checked_sub(1).ok_or_else(syntax)?,
                _ => {}
            }
        }
        if compound && len > 0 && depth == 0 && !quoted {
            break;
        }
    }
    number.finish()?;
    Ok(Span { start, len })
}
// Complete raw-dependent repair and freezing before semantic drops and scope rebuilding.
fn finish_decode(
    index: &mut ScanIndex,
    holds: Holds,
    mut counts: Counts,
    stage: &str,
    source: &'static str,
) -> std::result::Result<(), Error> {
    controls(index, source)?;
    // Normalize on every successful read, including CAS. A bad
    // cutoff clears the loaded marker so prior-history signals re-derive it.
    index.drop_malformed_claude_history_cutoff();
    index.decode_holds = holds;
    index.decode_holds.rebuild_scopes();
    let semantic = index.drop_invalid_index_records();
    counts.drops.activity += semantic.activity;
    counts.drops.accepted += semantic.accepted;
    counts.drops.quarantine += semantic.quarantine;
    note_scan_index_record_drops_and_decode(
        stage,
        source,
        counts.drops,
        [
            counts.held,
            counts.files,
            counts.families,
            counts.authority_repairs,
        ],
    );
    index.drop_unbound_claude_authority_records(stage);
    Ok(())
}

// Only raw custody and siblings that will be frozen are materialized here.
// This is a bounded raw-field reader, never an encoded ScanIndex or CAS graph.
struct HydrateInput(Vec<u8>);
impl std::io::Write for HydrateInput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > HOLD_BYTES_MAX.saturating_sub(self.0.len() as u64) {
            return Err(std::io::Error::other("hydrate hold admission"));
        }
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let capacity = needed.next_power_of_two().min(HOLD_BYTES_MAX as usize);
            self.0.reserve_exact(capacity - self.0.len());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
struct RawSlots<'a>(&'a HeldSlots);
impl Serialize for RawSlots<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, raw) in self.0 {
            map.serialize_entry(key, raw.0.as_ref())?;
        }
        map.end()
    }
}
struct FamilyView<'a, T> {
    typed: &'a BTreeMap<String, T>,
    raw: Option<&'a HeldSlots>,
    roots: &'a BTreeSet<&'a str>,
}
impl<T: Serialize> Serialize for FamilyView<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in self.typed {
            if self.roots.contains(key.as_str())
                && !self.raw.is_some_and(|slots| slots.contains_key(key))
            {
                map.serialize_entry(key, value)?;
            }
        }
        if let Some(slots) = self.raw {
            for (key, raw) in slots {
                if self.roots.contains(key.as_str()) {
                    map.serialize_entry(key, raw.0.as_ref())?;
                }
            }
        }
        map.end()
    }
}
impl Decoder<std::io::Cursor<Vec<u8>>> {
    fn raw_hydrate_input(
        &mut self,
        field: &'static str,
    ) -> std::result::Result<Option<Span>, Error> {
        let Some(slots) = self.original_holds.as_ref().and_then(|h| h.0.get(field)) else {
            return Ok(None);
        };
        let mut input = HydrateInput(Vec::new());
        serde_json::to_writer(&mut input, &RawSlots(slots)).map_err(|_| Error::HoldBudget)?;
        let span = Span {
            start: 0,
            len: input.0.len() as u64,
        };
        self.reader = std::io::Cursor::new(input.0);
        Ok(Some(span))
    }
    fn hydrate_family_input(&mut self, index: &ScanIndex) -> std::result::Result<(), Error> {
        // Only held roots are serialized.
        let roots = family_hold_roots(&self.holds.0);
        let mut input = HydrateInput(Vec::new());
        self.family_spans.clear();
        macro_rules! field {
            ($field:ident) => {{
                let name = stringify!($field);
                let start = input.0.len() as u64;
                let view = FamilyView {
                    typed: Records::records(&index.$field),
                    raw: self.original_holds.as_ref().and_then(|h| h.0.get(name)),
                    roots: &roots,
                };
                serde_json::to_writer(&mut input, &view).map_err(|_| Error::HoldBudget)?;
                self.family_spans.insert(
                    name,
                    Span {
                        start,
                        len: input.0.len() as u64 - start,
                    },
                );
            }};
        }
        field!(claude_usage_family_witnesses);
        field!(claude_usage_authority_quarantine);
        self.reader = std::io::Cursor::new(input.0);
        Ok(())
    }
}

// Hash a typed v2 row view without buffering its potentially large members.
// Raw slots use their immutable original bytes instead, through the Decoder.
fn typed_record_hash(value: &impl Serialize) -> std::result::Result<[u8; 32], Error> {
    super::serialized_json_digest(value, &[])
        .map(|digest| digest.finalize().into())
        .ok_or(Error::Refused("typed row view"))
}

/// Normalize the mapped graph for native load and CAS.
/// The caller must supply the current storage snapshot, never a mutated working
/// graph. Original custody stays immutable until raw-dependent decisions end.
pub(super) fn post_decode_hydrated(
    index: &mut ScanIndex,
    stage: &str,
    source: &'static str,
) -> std::result::Result<(), Error> {
    controls(index, source)?;
    let original = std::mem::take(&mut index.decode_holds);
    let mut decoder = Decoder {
        reader: std::io::Cursor::new(Vec::new()),

        held_bytes: 0,
        held_count: 0,
        holds: Holds {
            1: original.1,
            ..Holds::default()
        },
        counts: Counts::default(),
        family_spans: BTreeMap::new(),

        original_holds: Some(original),
    };
    // Typed row views are already decoded. Re-run the exact record codecs for
    // every original raw slot, including valid siblings frozen by an old read.
    macro_rules! raw_map {
        ($field:ident, $method:ident) => {
            if let Some(span) = decoder.raw_hydrate_input(stringify!($field))? {
                for key in decoder.original_holds.as_ref().unwrap().0[stringify!($field)].keys() {
                    index.$field.remove(key);
                }
                index.$field.extend(decoder.$method(span)?);
            }
        };
    }
    macro_rules! records {
        ($field:ident) => {
            if let Some(span) = decoder.raw_hydrate_input(stringify!($field))? {
                let records = &mut index.$field;
                for key in decoder.original_holds.as_ref().unwrap().0[stringify!($field)].keys() {
                    records.remove(key);
                }
                records.extend(decoder.records(stringify!($field), span)?);
            }
        };
    }
    records!(files);
    // This debt exists only in authenticated v2 rows, never in the v1 codec.
    if let Some(span) = decoder.raw_hydrate_input("growth_retention")? {
        for key in decoder.original_holds.as_ref().unwrap().0["growth_retention"].keys() {
            index.v2_mut().growth_retention.remove(key);
        }
        index
            .v2_mut()
            .growth_retention
            .extend(decoder.records("growth_retention", span)?);
    }
    records!(claude_usage_family_witnesses);
    for (key, record) in &index.quarantined_snapshot_fingerprints {
        if !decoder
            .original_holds
            .as_ref()
            .unwrap()
            .contains("quarantined_snapshot_fingerprints", key)
            && !snapshot_quarantine_deadline_is_bounded(record)
        {
            decoder.holds.1.add(
                "quarantined_snapshot_fingerprints",
                key,
                typed_record_hash(record)?,
            );
        }
    }
    raw_map!(quarantined_snapshot_fingerprints, quarantines);
    raw_map!(claude_usage_authority_quarantine, authorities);
    migrate_carried_ack_debt(index)?;
    // The authority reader still contains ORIGINAL raw slots. Resolve unbound
    // repairs before selecting sibling views; no canonical repaired record can
    // replace the evidence tested by freeze_unbound_authority_repairs.
    decoder.family_spans.clear();
    if let Some(span) = decoder.raw_hydrate_input("claude_usage_authority_quarantine")? {
        decoder
            .family_spans
            .insert("claude_usage_authority_quarantine", span);
        decoder.freeze_unbound_authority_repairs(index)?;
    }
    decoder.hydrate_family_input(index)?;
    decoder.freeze_held_families(index)?;
    for (key, record) in &index.claude_usage_authority_quarantine {
        if authority_is_unbound(index, key) {
            decoder.holds.1.add(
                "claude_usage_authority_quarantine",
                key,
                match decoder.original_holds.as_ref().and_then(|holds| {
                    holds
                        .0
                        .get("claude_usage_authority_quarantine")
                        .and_then(|slots| slots.get(key))
                }) {
                    Some(raw) => repair_key(raw.get()),
                    None => typed_record_hash(record)?,
                },
            );
        }
    }
    finish_decode(index, decoder.holds, decoder.counts, stage, source)
}

/// Refuse a schema or accepted-ledger version this build does not read. Only
/// the current ledger loads: an older one is held for a reset, never migrated.
pub(super) fn controls(index: &ScanIndex, source: &'static str) -> std::result::Result<(), Error> {
    if index.schema_version != SCAN_INDEX_SCHEMA_VERSION {
        return Err(Error::Refused("schema_version"));
    }
    let version = index.accepted_snapshot_fingerprint_ledger_version;
    if version == SNAPSHOT_ACCEPTED_LEDGER_VERSION {
        return Ok(());
    }
    alarm_unsupported_scan_index_ledger(source, version);
    Err(Error::Refused(
        if version > SNAPSHOT_ACCEPTED_LEDGER_VERSION {
            "accepted-ledger version"
        } else {
            OLDER_LEDGER_REFUSAL
        },
    ))
}
fn family_hold_roots<'a>(holds: &'a BTreeMap<&'static str, HeldSlots>) -> BTreeSet<&'a str> {
    holds
        .iter()
        .filter(|(field, _)| field.starts_with("claude_"))
        .flat_map(|(_, slots)| slots.keys().map(String::as_str))
        .chain(
            holds
                .get("files")
                .into_iter()
                .flat_map(|slots| slots.keys())
                .filter_map(|key| {
                    claude_index_path_member_ref(Path::new(key)).map(|member| member.root)
                }),
        )
        .collect()
}

// CAS materializes only roots that can acquire raw sibling custody. Other
// authorities/quarantines are normalized one record/family at a time.
pub(super) fn cas_hold_roots(index: &ScanIndex) -> BTreeSet<String> {
    family_hold_roots(&index.decode_holds.0)
        .into_iter()
        .map(str::to_owned)
        .collect()
}
pub(super) fn add_cas_provenance(target: &mut ScanIndex, normalized: &ScanIndex) {
    target.decode_holds.1.sum = target
        .decode_holds
        .1
        .sum
        .wrapping_add(normalized.decode_holds.1.sum);
    target.decode_holds.1.count = target
        .decode_holds
        .1
        .count
        .checked_add(normalized.decode_holds.1.count)
        .expect("record admission");
}

fn authority_is_unbound(index: &ScanIndex, key: &str) -> bool {
    index
        .claude_usage_authority_quarantine
        .get(key)
        .is_some_and(|record| {
            !index
                .claude_usage_family_witnesses
                .get(key)
                .is_some_and(|witness| claude_usage_authority_preserves_pending(record, witness))
        })
}

fn migrate_carried_ack_debt(index: &mut ScanIndex) -> std::result::Result<(), Error> {
    // Migrate the old marker without granting later ACKs blanket retention.
    if index.accepted_incidence_pending_census && index.accepted_rebuild_incidence.is_empty() {
        index.accepted_rebuild_incidence.insert(
            String::new(),
            (*index.accepted_snapshot_fingerprints).clone(),
        );
    }
    index.admit_carried_ack_debt()?;
    Ok(())
}

impl<R: BufRead + Seek> Decoder<R> {
    fn ws(&mut self) -> std::result::Result<Option<u8>, Error> {
        loop {
            let bytes = self.reader.fill_buf()?;
            let skipped = bytes
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
            if skipped == 0 {
                return Ok(bytes.first().copied());
            }
            self.reader.consume(skipped);
        }
    }
    fn eat(&mut self, byte: u8) -> std::result::Result<(), Error> {
        if self.ws()? != Some(byte) {
            return Err(Error::Refused("unsupported shape"));
        }
        self.reader.consume(1);
        Ok(())
    }
    fn span(&mut self) -> std::result::Result<Span, Error> {
        lexical_span(&mut self.reader)
    }
    fn typed<T: serde::de::DeserializeOwned>(
        &mut self,
        span: Span,
    ) -> std::result::Result<T, Error> {
        self.reader.seek(SeekFrom::Start(span.start))?;
        let result = serde_json::from_reader((&mut self.reader).take(span.len))
            .map_err(|_| Error::Refused("record type"));
        self.reader.seek(SeekFrom::Start(span.start + span.len))?;
        result
    }
    fn check_hold_bytes(&self, bytes: u64) -> std::result::Result<(), Error> {
        if self
            .held_bytes
            .checked_add(bytes)
            .map_or(true, |total| total > HOLD_BYTES_MAX)
        {
            return Err(Error::HoldBudget);
        }
        Ok(())
    }
    fn record_key(&mut self, span: Span) -> std::result::Result<String, Error> {
        // A decoded key cannot exceed its original lexical length. Never let
        // serde allocate an oversized key/unescape buffer. For a damaged record
        // the caller also admits its full key/value charge before this call;
        // healthy native records do not spend the corruption allowance.
        if span.len > HOLD_BYTES_MAX {
            return Err(Error::HoldBudget);
        }
        self.typed(span)
    }
    fn hold_charge(key: Span, value: Span) -> std::result::Result<u64, Error> {
        key.len
            .checked_add(value.len)
            .and_then(|bytes| bytes.checked_add(HOLD_RECORD_OVERHEAD))
            .ok_or(Error::HoldBudget)
    }
    fn raw(&mut self, span: Span, charge: u64) -> std::result::Result<Box<RawValue>, Error> {
        self.check_hold_bytes(charge)?;
        if self.held_count >= HOLD_COUNT_MAX {
            return Err(Error::HoldBudget);
        }
        // Key, value and inline bookkeeping have all been checked
        // before retaining either raw bytes or the already bounded record key.
        self.reader.seek(SeekFrom::Start(span.start))?;
        let mut bytes = String::with_capacity(span.len as usize);
        (&mut self.reader)
            .take(span.len)
            .read_to_string(&mut bytes)?;
        RawValue::from_string(bytes).map_err(|_| Error::Refused("changed input"))
    }
    fn hold(
        &mut self,
        field: &'static str,
        key: String,
        key_span: Span,
        span: Span,
    ) -> std::result::Result<(), Error> {
        if (field == "quarantined_snapshot_fingerprints" && !is_snapshot_fingerprint(&key))
            || key.is_empty()
        {
            return Err(Error::Refused("unaddressable held identity"));
        }
        // Retain the lexical key charge, including escapes, so canonical output
        // can never require a larger restart admission. An intact file owner
        // is an inline range into the raw slot, never a second payload copy.
        if let Some(raw) = self
            .original_holds
            .as_ref()
            .and_then(|holds| holds.0.get(field))
            .and_then(|slots| slots.get(&key))
            .cloned()
        {
            self.check_hold_bytes(raw.2)?;
            if self.held_count >= HOLD_COUNT_MAX {
                return Err(Error::HoldBudget);
            }
            self.held_bytes += raw.2;
            self.held_count += 1;
            self.holds.0.entry(field).or_default().insert(key, raw);
            self.note_hold(field);
            return Ok(());
        }
        let charge = Self::hold_charge(key_span, span)?;
        let raw = self.raw(span, charge)?;
        self.held_bytes += charge;
        self.held_count += 1;
        let owner = (field == "files").then(|| held_file_owner(&raw)).flatten();
        self.holds
            .0
            .entry(field)
            .or_default()
            .insert(key, Arc::new(HeldRaw(raw, owner, charge)));
        self.note_hold(field);
        Ok(())
    }
    fn note_hold(&mut self, field: &str) {
        self.counts.held += 1;
        if field == "files" {
            self.counts.files += 1;
        } else if field != "quarantined_snapshot_fingerprints" {
            self.counts.families += 1;
        }
    }
    fn records<T: serde::de::DeserializeOwned>(
        &mut self,
        field: &'static str,
        span: Span,
    ) -> std::result::Result<BTreeMap<String, T>, Error> {
        self.records_checked(field, span, |_| false)
    }
    fn records_checked<T: serde::de::DeserializeOwned>(
        &mut self,
        field: &'static str,
        span: Span,
        repaired: impl Fn(&T) -> bool,
    ) -> std::result::Result<BTreeMap<String, T>, Error> {
        self.reader.seek(SeekFrom::Start(span.start))?;
        if self.ws()? != Some(b'{') {
            return Err(Error::Refused("unkeyed negative collection"));
        }
        self.eat(b'{')?;
        let mut values = BTreeMap::new();
        while self.ws()? != Some(b'}') {
            let key_span = self.span()?;
            self.eat(b':')?;
            let value = self.span()?;
            // Decode the value first: only actual opaque debt spends hold
            // admission. Its full charge is checked before allocating the key.
            let decoded = if field == "growth_retention" && value.len > 4096 {
                // Four numeric fields: bound malformed strings before Serde
                // scratch allocation. Preserve opaque pacing debt as a hold.
                Err(Error::Refused("growth retention record size"))
            } else {
                self.typed(value)
            };
            if decoded.is_err() {
                self.check_hold_bytes(Self::hold_charge(key_span, value)?)?;
                if self.held_count >= HOLD_COUNT_MAX {
                    return Err(Error::HoldBudget);
                }
            }
            let key = self.record_key(key_span)?;
            if values.contains_key(&key) || self.holds.contains(field, &key) {
                return Err(Error::Refused("duplicate record key"));
            }
            match decoded {
                Ok(decoded) => {
                    if repaired(&decoded) {
                        let hash = self.hash_span(value)?;
                        self.holds.1.add(field, &key, hash);
                    }
                    values.insert(key, decoded);
                }
                Err(_) => self.hold(field, key, key_span, value)?,
            }
            self.reader.seek(SeekFrom::Start(value.start + value.len))?;
            if self.ws()? == Some(b',') {
                self.eat(b',')?;
            } else {
                break;
            }
        }
        self.eat(b'}')?;
        Ok(values)
    }
    fn quarantines(
        &mut self,
        span: Span,
    ) -> std::result::Result<BTreeMap<String, SnapshotQuarantineRecord>, Error> {
        let mut values = self.records_checked(
            "quarantined_snapshot_fingerprints",
            span,
            |record: &SnapshotQuarantineRecord| !snapshot_quarantine_deadline_is_bounded(record),
        )?;
        self.repair_held(
            "quarantined_snapshot_fingerprints",
            &mut values,
            repaired_quarantine,
        )?;
        Ok(values)
    }
    fn authorities(
        &mut self,
        span: Span,
    ) -> std::result::Result<BTreeMap<String, ClaudeUsageAuthorityQuarantineRecord>, Error> {
        let mut values = self.records("claude_usage_authority_quarantine", span)?;
        self.repair_held(
            "claude_usage_authority_quarantine",
            &mut values,
            repaired_authority,
        )?;
        Ok(values)
    }
    fn repair_held<T>(
        &mut self,
        field: &'static str,
        values: &mut BTreeMap<String, T>,
        repair: impl Fn(&RawValue) -> Option<T>,
    ) -> std::result::Result<(), Error> {
        if let Some(held) = self.holds.0.remove(field) {
            for (key, raw) in held {
                if let Some(value) = repair(&raw.0) {
                    self.holds.1.add(field, &key, repair_key(raw.get()));
                    values.insert(key, value);
                    self.held_count -= 1;
                    self.held_bytes -= raw.2;
                    self.counts.held -= 1;
                    if field == "quarantined_snapshot_fingerprints" {
                        self.counts.drops.quarantine += 1;
                    } else {
                        self.counts.families -= 1;
                        self.counts.authority_repairs += 1;
                    }
                } else {
                    self.holds.0.entry(field).or_default().insert(key, raw);
                }
            }
        }
        Ok(())
    }
    fn hash_span(&mut self, span: Span) -> std::result::Result<[u8; 32], Error> {
        self.reader.seek(SeekFrom::Start(span.start))?;
        let mut remaining = span.len;
        let mut hash = Sha256::new();
        while remaining > 0 {
            let bytes = self.reader.fill_buf()?;
            let count = bytes.len().min(remaining as usize);
            if count == 0 {
                return Err(Error::Refused("changed repair input"));
            }
            hash.update(&bytes[..count]);
            self.reader.consume(count);
            remaining -= count as u64;
        }
        Ok(hash.finalize().into())
    }
    fn freeze_unbound_authority_repairs(
        &mut self,
        index: &mut ScanIndex,
    ) -> std::result::Result<(), Error> {
        if self.counts.authority_repairs == 0 {
            return Ok(());
        }
        let field = "claude_usage_authority_quarantine";
        let Some(span) = self.family_spans.get(field).copied() else {
            return Ok(());
        };
        self.reader.seek(SeekFrom::Start(span.start))?;
        self.eat(b'{')?;
        while self.ws()? != Some(b'}') {
            let key_span = self.span()?;
            let key = self.record_key(key_span)?;
            self.eat(b':')?;
            let value = self.span()?;
            let unbound = authority_is_unbound(index, &key);
            if unbound
                && self
                    .typed::<ClaudeUsageAuthorityQuarantineRecord>(value)
                    .is_err()
            {
                let hash = self.hash_span(value)?;
                self.holds.1.remove(field, &key, hash);
                self.counts.authority_repairs -= 1;
                index.claude_usage_authority_quarantine.remove(&key);
                self.hold(field, key, key_span, value)?;
            }
            self.reader.seek(SeekFrom::Start(value.start + value.len))?;
            if self.ws()? == Some(b',') {
                self.eat(b',')?;
            } else {
                break;
            }
        }
        self.eat(b'}')?;
        Ok(())
    }
    fn freeze_held_families(&mut self, index: &mut ScanIndex) -> std::result::Result<(), Error> {
        // A held family proof/pending slot also freezes any intact correction
        // and exclusion state for that family. Existing reproof/prune code may
        // not erase its debt just because its typed witness is now absent.
        // Admit unbound type repairs as raw holds first, so all sibling maps
        // share their root fence without a corpus-sized temporary key set.
        self.freeze_unbound_authority_repairs(index)?;
        let original = std::mem::take(&mut self.holds.0);
        let roots = family_hold_roots(&original);
        let fields = std::mem::take(&mut self.family_spans);
        for (field, span) in fields {
            self.reader.seek(SeekFrom::Start(span.start))?;
            self.eat(b'{')?;
            while self.ws()? != Some(b'}') {
                let key_span = self.span()?;
                let key = self.record_key(key_span)?;
                self.eat(b':')?;
                let value = self.span()?;
                let root_held = roots.contains(key.as_str());
                // Inspect only one original record at a time. No per-repair key
                // set survives this pass (or exists transiently for the corpus).
                let repaired = field == "claude_usage_authority_quarantine"
                    && self.counts.authority_repairs > 0
                    && root_held
                    && index.claude_usage_authority_quarantine.contains_key(&key)
                    && self
                        .typed::<ClaudeUsageAuthorityQuarantineRecord>(value)
                        .is_err();
                if root_held
                    && !original
                        .get(field)
                        .is_some_and(|slots| slots.contains_key(&key))
                    && !self.holds.contains(field, &key)
                {
                    if repaired {
                        let hash = self.hash_span(value)?;
                        self.holds.1.remove(field, &key, hash);
                        self.counts.authority_repairs -= 1;
                    }
                    match field {
                        "claude_usage_family_witnesses" => {
                            index.claude_usage_family_witnesses.remove(&key);
                        }
                        "claude_usage_authority_quarantine" => {
                            index.claude_usage_authority_quarantine.remove(&key);
                        }
                        _ => return Err(Error::Refused("unhandled index field")),
                    }
                    self.hold(field, key, key_span, value)?;
                }
                self.reader.seek(SeekFrom::Start(value.start + value.len))?;
                if self.ws()? == Some(b',') {
                    self.eat(b',')?;
                } else {
                    break;
                }
            }
            self.eat(b'}')?;
        }
        drop(roots);
        for (field, slots) in original {
            self.holds.0.entry(field).or_default().extend(slots);
        }
        Ok(())
    }
}

impl ScanIndex {
    pub(super) fn decode_repairs_match(&self, working: &Self) -> bool {
        // Working domain transitions leave the load-time commitment intact.
        // Thus accepting/removing/advancing a repaired record after load does
        // not mistake our own native edits for new on-disk damage. A canonical
        // save rewrites ALL repaired/dropped records; an empty current digest
        // is safe (the old per-record iteration was vacuously true here too).
        self.decode_holds.1.count == 0 || self.decode_holds.1 == working.decode_holds.1
    }
    pub(super) fn stored_proof_decode_hold_count(&self) -> usize {
        [
            "claude_usage_family_witnesses",
            "claude_usage_authority_quarantine",
        ]
        .into_iter()
        .filter_map(|field| self.decode_holds.0.get(field))
        .map(HeldSlots::len)
        .sum()
    }
    pub(super) fn decode_holds_family(&self, root: &str) -> bool {
        self.decode_holds.2.contains(&repair_key(root))
            || [
                "claude_usage_authority_quarantine",
                "claude_usage_family_witnesses",
            ]
            .iter()
            .any(|field| self.decode_holds.contains(field, root))
    }
    pub(crate) fn decode_holds_file(&self, key: &str) -> bool {
        self.decode_holds.contains("files", key)
            || claude_index_path_member_ref(Path::new(key))
                .is_some_and(|member| self.decode_holds_family(member.root))
    }
    pub(crate) fn decode_held_file_keys(&self) -> impl Iterator<Item = &str> {
        self.decode_holds.file_keys()
    }
    // Missing incidence is UNKNOWN, not an empty set. Keep existing ACKs as
    // possible prior members without inventing membership for emission/manifests.
    pub(super) fn decode_has_opaque_file_incidence(&self) -> bool {
        self.decode_held_file_keys()
            .any(|key| !self.file_snapshot_fingerprints.contains_key(key))
    }
    // Exact entity holds and file/family holds have separate keyed queries.
    // Consumers with a file key must retain that context rather than reverse
    // scanning every incidence set for each fingerprint.
    pub(crate) fn decode_holds_entity(&self, fingerprint: &str) -> bool {
        self.decode_holds
            .contains("quarantined_snapshot_fingerprints", fingerprint)
    }
    pub(crate) fn eligible_snapshot_fingerprint_refs(&self) -> impl Iterator<Item = &str> {
        let exact = self
            .file_snapshot_fingerprints
            .iter()
            .filter(|(key, _)| !self.decode_holds_file(key))
            .flat_map(|(_, values)| values.iter().map(String::as_str));
        let legacy = self
            .files
            .iter()
            .filter(|(key, _)| {
                !self.file_snapshot_fingerprints.contains_key(*key) && !self.decode_holds_file(key)
            })
            .filter_map(|(_, entry)| entry.last_snapshot_fingerprint.as_deref());
        exact.chain(legacy)
    }
    pub(super) fn decode_holds_indexed_entity(&self, key: &str, fingerprint: &str) -> bool {
        self.decode_holds_file(key) || self.decode_holds_entity(fingerprint)
    }
    #[cfg(test)]
    pub(super) fn decode_held_codex_owners(&self) -> impl Iterator<Item = Option<&str>> {
        self.decode_held_codex_files().map(|(_, owner)| owner)
    }
    pub(super) fn decode_held_codex_files(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.decode_holds
            .0
            .get("files")
            .into_iter()
            .flat_map(|slots| slots.iter())
            .map(|(key, raw)| (key.as_str(), raw.owner()))
    }
    pub(super) fn preserve_decode_held_files(
        &mut self,
        source: SnapshotSource,
        snapshots: &[SnapshotItem],
        pending: &mut [PendingIndexFinalization],
    ) {
        if self.decode_holds.is_empty() {
            return;
        }
        for file in pending {
            if !snapshots.iter().any(|item| {
                item.source_file_fingerprint.as_deref()
                    == Some(file.source_file_fingerprint.as_str())
                    && self.decode_holds_snapshot(source, item)
            }) {
                continue;
            }
            file.parse_complete = false;
            self.confirmed_empty_files.remove(&file.index_key);
            if let Some(entry) = self.files.get_mut(&file.index_key) {
                entry.last_snapshot_fingerprint = file.previous_snapshot_fingerprint.clone();
                entry.last_upload_body_witness = file.previous_upload_body_witness.clone();
            }
            for item in snapshots {
                if item.source_file_fingerprint.as_deref()
                    == Some(file.source_file_fingerprint.as_str())
                    && self.decode_holds_snapshot(source, item)
                {
                    self.file_snapshot_fingerprints
                        .entry(file.index_key.clone())
                        .or_default()
                        .insert(item.snapshot_fingerprint.clone());
                }
            }
            self.mark_bounded_sweep_unsettled();
        }
    }
    pub(super) fn decode_holds_snapshot(
        &self,
        source: SnapshotSource,
        item: &SnapshotItem,
    ) -> bool {
        if self.decode_holds_entity(&item.snapshot_fingerprint) {
            return true;
        }
        if source == SnapshotSource::ClaudeCode
            && self.decode_holds_family(claude_snapshot_family_root_ref(item))
        {
            return true;
        }
        if source == SnapshotSource::Codex
            && self
                .decode_holds
                .3
                .contains(&repair_key(&codex_protected_owner(&item.source_session_id)))
        {
            return true;
        }
        false
    }
}

// Extension contract for the ledger's independently owned field: its record codec
// must drop/count only the bad selection and leave that file recensus-due.
// Ledger/version/decode errors return Err with the file unchanged. Add the
// field policy here when the ledger composes its codec, together with the ScanIndex
// serializer and FIELDS registry. Never default a failed ledger read, quarantine
// its file, or borrow census/parser-copy credit for it.

// Raw scalars borrow the admitted one-record capture. A malformed-present null
// must stay distinguishable from a missing legacy count.
fn present_raw<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(d).map(Some)
}
#[derive(Deserialize)]
struct QuarantineRepair<'a> {
    witness: SnapshotQuarantineWitness,
    #[serde(borrow)]
    retry_after_unix_seconds: &'a RawValue,
    #[serde(default)]
    upload_body_witness: Option<String>,
    #[serde(default, borrow, deserialize_with = "present_raw")]
    failed_reconstruction_count: Option<&'a RawValue>,
    #[serde(default)]
    disposition: SnapshotQuarantineDisposition,
}
fn repaired_quarantine(raw: &RawValue) -> Option<SnapshotQuarantineRecord> {
    let wire: QuarantineRepair<'_> = serde_json::from_str(raw.get()).ok()?;
    let terminal = wire.disposition != SnapshotQuarantineDisposition::RetryPending;
    let failed_reconstruction_count = wire.failed_reconstruction_count.map_or(1, |raw| {
        serde_json::from_str(raw.get()).unwrap_or(if terminal {
            MAX_SNAPSHOT_RECONSTRUCTION_FAILURES
        } else {
            MAX_SNAPSHOT_RECONSTRUCTION_FAILURES - 1
        })
    });
    let mut record = SnapshotQuarantineRecord {
        witness: wire.witness,
        retry_after_unix_seconds: serde_json::from_str(wire.retry_after_unix_seconds.get())
            .unwrap_or(0),
        upload_body_witness: wire.upload_body_witness,
        failed_reconstruction_count,
        disposition: wire.disposition,
    };
    normalize_snapshot_quarantine_record(&mut record, sampled_scan::now_seconds());
    Some(record)
}
#[derive(Deserialize)]
struct AuthorityRepair<'a> {
    contract: String,
    proven_witness_fingerprint: String,
    member_source_file_fingerprints: BTreeMap<String, String>,
    #[serde(default, borrow, deserialize_with = "present_raw")]
    failed_reconstruction_count: Option<&'a RawValue>,
    #[serde(default)]
    disposition: ClaudeUsageAuthorityQuarantineDisposition,
    #[serde(borrow)]
    retry_after_unix_seconds: &'a RawValue,
    #[serde(default)]
    proof_correction: Option<ClaudeAuthorityProofCorrection>,
}
fn repaired_authority(raw: &RawValue) -> Option<ClaudeUsageAuthorityQuarantineRecord> {
    let wire: AuthorityRepair<'_> = serde_json::from_str(raw.get()).ok()?;
    let terminal = wire.disposition == ClaudeUsageAuthorityQuarantineDisposition::UnprovenTerminal;
    let count: u8 = wire.failed_reconstruction_count.map_or(1, |raw| {
        serde_json::from_str(raw.get()).unwrap_or(if terminal {
            MAX_CLAUDE_USAGE_AUTHORITY_FAILURES
        } else {
            MAX_CLAUDE_USAGE_AUTHORITY_FAILURES - 1
        })
    });
    let mut record = ClaudeUsageAuthorityQuarantineRecord {
        contract: wire.contract,
        proven_witness_fingerprint: wire.proven_witness_fingerprint,
        member_source_file_fingerprints: wire.member_source_file_fingerprints,
        failed_reconstruction_count: if terminal {
            MAX_CLAUDE_USAGE_AUTHORITY_FAILURES
        } else {
            count.clamp(1, MAX_CLAUDE_USAGE_AUTHORITY_FAILURES - 1)
        },
        disposition: wire.disposition,
        proof_correction: wire.proof_correction,
        retry_after_unix_seconds: if terminal {
            0
        } else {
            serde_json::from_str(wire.retry_after_unix_seconds.get()).unwrap_or(0)
        },
    };
    if record.retry_after_unix_seconds
        > sampled_scan::now_seconds()
            .saturating_add(CLAUDE_USAGE_AUTHORITY_RETRY_SECONDS.saturating_mul(2))
    {
        record.retry_after_unix_seconds = 0;
    }
    claude_authority_record_contract_is_valid(&record).then_some(record)
}

fn held_file_owner(raw: &RawValue) -> Option<std::ops::Range<usize>> {
    #[derive(Deserialize)]
    struct Owner<'a> {
        #[serde(default, borrow)]
        codex_protected_owner: Option<&'a str>,
    }
    let owner: Owner<'_> = serde_json::from_str(raw.get()).ok()?;
    if let Some(owner) = owner.codex_protected_owner {
        if !valid_codex_protected_owner(owner) {
            return None;
        }
        // Serde's borrowed &str is within the immutable raw allocation. Store
        // only its checked byte range; Arc clones keep the backing slot alive.
        let start = (owner.as_ptr() as usize).checked_sub(raw.get().as_ptr() as usize)?;
        let end = start.checked_add(owner.len())?;
        raw.get().get(start..end).filter(|value| *value == owner)?;
        return Some(start..end);
    }
    // Filename hints are not ownership proof for captured/joined history.
    // Without an intact owner disclosure, keep the state-only domain unknown.
    None
}

/// A full 256-bit key over the exact string: equal strings give equal keys
/// (spelling-sensitive), so a holder or join never keeps the strings.
pub(super) fn repair_key(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

#[cfg(test)]
#[test]
fn repair_commitment_is_order_independent_and_removes_frozen_records() {
    let mut left = RepairProvenance::default();
    left.add("quarantined_snapshot_fingerprints", "a", [1; 32]);
    left.add("claude_usage_authority_quarantine", "b", [2; 32]);
    let mut right = RepairProvenance::default();
    right.add("claude_usage_authority_quarantine", "b", [2; 32]);
    right.add("quarantined_snapshot_fingerprints", "a", [1; 32]);
    assert_eq!(left, right);
    right.remove("claude_usage_authority_quarantine", "b", [2; 32]);
    let mut only_native = RepairProvenance::default();
    only_native.add("quarantined_snapshot_fingerprints", "a", [1; 32]);
    assert_eq!(right, only_native);
}
