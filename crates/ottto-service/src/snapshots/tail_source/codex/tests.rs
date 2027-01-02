//! The Codex Tail codec on real parses of synthetic rollouts: every field home
//! round-trips across page boundaries, dictionary slots keep their place through
//! removal and reinsertion, content comes back from the session facts, damaged
//! state is a classified reconstruction, the finish-field list is Codex's own,
//! and live installation waits or rebuilds as its evidence says.
use super::super::page_bytes;
use super::super::seam::tests::{copy, load, parse_lines, stage_full, stage_reduction};
use super::*;
use crate::durable_tail_codec::Enc;
use crate::snapshots::sampled_jsonl::CachedJsonlReduction;
use crate::snapshots::state_v2::StagedFile;
use serde_json::json;

#[cfg(unix)]
mod per_file_carry;

pub(in crate::snapshots) const SESSION: &str = "019a0c2a-8e11-7222-8333-944445555777";

fn at(minute: usize) -> String {
    format!("2026-10-18T{:02}:{:02}:00Z", 10 + minute / 60, minute % 60)
}

fn header() -> String {
    json!({"timestamp":at(0),"type":"session_meta","payload":{"id":SESSION,
        "timestamp":at(0),"source":"cli","cwd":"/tmp/tail-codex"}})
    .to_string()
}

fn event(minute: usize, payload: serde_json::Value) -> String {
    json!({"timestamp":at(minute),"type":"event_msg","payload":payload}).to_string()
}

fn tokens(scale: usize) -> serde_json::Value {
    json!({"input_tokens":100 * scale,"cached_input_tokens":0,"cache_write_input_tokens":0,
        "output_tokens":10 * scale,"reasoning_output_tokens":0,"total_tokens":110 * scale})
}

/// One turn: start, context, a tool call (every fifth stays open), a usage
/// record, its completion, and every fourth turn a compaction and a patch.
fn turn(i: usize) -> Vec<String> {
    let id = format!("turn-{i:04}");
    let mut lines = vec![
        event(i, json!({"type":"task_started","turn_id":id})),
        json!({"timestamp":at(i),"type":"turn_context","payload":{"turn_id":id,"model":"gpt-5"}})
            .to_string(),
        json!({"timestamp":at(i),"type":"response_item","payload":{"type":"function_call",
            "name":format!("tool_{}", i % 3),"call_id":format!("call-{i:04}"),"arguments":"{}"}})
        .to_string(),
    ];
    if i % 5 != 4 {
        lines.push(
            json!({"timestamp":at(i),"type":"response_item","payload":{
                "type":"function_call_output","call_id":format!("call-{i:04}")}})
            .to_string(),
        );
    }
    lines.push(event(
        i,
        json!({"type":"token_count","info":{"last_token_usage":tokens(1),
            "total_token_usage":tokens(i + 1),"model":"gpt-5"}}),
    ));
    if i % 4 == 3 {
        lines.push(event(
            i,
            json!({"type":"patch_apply_end","changes":{format!("src/{i}.rs"):{"unified_diff":"+a"}}}),
        ));
        lines.push(json!({"type":"compacted","timestamp":at(i)}).to_string());
    }
    lines.push(event(i, json!({"type":"task_complete","turn_id":id})));
    lines
}

/// A rollout of `turns` closed turns. Each count's lines are a prefix of the next.
pub(in crate::snapshots) fn lines(turns: usize) -> Vec<String> {
    std::iter::once(header())
        .chain((0..turns).flat_map(turn))
        .collect()
}

/// A cold positioned Full read: the PRE-finalization reduction and the
/// checkpoint's certificate.
fn parse(lines: &[String]) -> (CachedJsonlReduction, DurableCertificate) {
    parse_lines(
        SnapshotSource::Codex,
        lines,
        &format!("rollout-2026-10-18T10-00-00-{SESSION}.jsonl"),
    )
}

fn identity() -> HeadIdentity {
    let root = Path::new("/home/sessions");
    HeadIdentity::new(
        Path::new("/state/scan-index.json"),
        SnapshotSource::Codex,
        root,
        &root.join("rollout.jsonl"),
        false,
    )
}

fn loaded(staged: &StagedFile) -> SnapshotAccumulator {
    let mut into = SnapshotAccumulator::new(SnapshotSource::Codex);
    assert_eq!(load::<Codex>(staged, &mut into).err(), None);
    into
}

fn cause(staged: &StagedFile) -> Option<ReconstructCause> {
    let mut into = SnapshotAccumulator::new(SnapshotSource::Codex);
    load::<Codex>(staged, &mut into).err()
}

/// The content comes back from the session facts alone, never from the file;
/// the loaded state then encodes to exactly the stored rows.
fn assert_reencodes(
    reduction: &CachedJsonlReduction,
    certificate: &DurableCertificate,
    staged: &StagedFile,
) {
    let (acc, _, _) = reduction.finish_view();
    let mut restored = SnapshotAccumulator::new(SnapshotSource::Codex);
    let head = load::<Codex>(staged, &mut restored).expect("the rows load");
    assert_eq!(head.certificate, *certificate);
    assert_eq!(restored.title, acc.title);
    assert_eq!(restored.first_prompt_title, acc.first_prompt_title);
    assert_eq!(restored.first_prompt_material, acc.first_prompt_material);
    assert_eq!(restored.workspace_path, acc.workspace_path);
    assert_eq!(restored.codex_agent_label, acc.codex_agent_label);
    assert_eq!(
        restored.session_start.has_codex_prelude(),
        acc.session_start.has_codex_prelude()
    );
    let view = PreFinalization::new(&restored, &head.report, head.scalars);
    let again = stage_full::<Codex>(&view, &head.certificate, &identity());
    assert!(again.head == staged.head, "the head re-encodes exactly");
    assert!(again.pages == staged.pages, "the pages re-encode exactly");
    assert!(again.collections == staged.collections);
}

/// [format] Every Codex field home round-trips, including every slot collection
/// across a page boundary and parse-time totals, with no finish field at the seam.
#[test]
fn every_codex_field_home_round_trips_through_head_and_pages() {
    let (mut reduction, certificate) = parse(&lines(300));
    let acc = reduction.accumulator_for_test();
    acc.codex_observed_priority_turns = Some(
        (0..300)
            .map(|n| (format!("turn-{n:04}"), n % 7 == 0))
            .collect(),
    );
    for n in 0..300 {
        acc.codex_dictionary_slots
            .priority_turns
            .note(&format!("turn-{n:04}"));
    }
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let (acc, _, _) = reduction.finish_view();
    assert_eq!(Codex::finish_field_nonempty(acc), None);
    assert_eq!(Codex::elements(acc, Collection::CodexActiveTurns), 300);
    assert!(acc.cache_active_turns.is_empty());
    for spec in Codex::collections().iter().filter(|spec| spec.g > 0) {
        let pages = staged
            .pages
            .keys()
            .filter(|(collection, _)| *collection == spec.collection)
            .count() as u64;
        assert_eq!(
            pages,
            Codex::elements(acc, spec.collection).div_ceil(u64::from(spec.g)),
            "{:?}",
            spec.collection
        );
    }
    for collection in [
        Collection::CodexActiveTurns,
        Collection::CodexOpenCalls,
        Collection::PriorityTurns,
    ] {
        assert!(
            staged.pages.contains_key(&(collection, 1)),
            "{collection:?}"
        );
    }

    let back = loaded(&staged);
    assert_eq!(back.accepted_usage_totals, acc.accepted_usage_totals);
    assert_eq!(back.session_cumulative_usage, acc.session_cumulative_usage);
    assert_eq!(
        back.usage_buckets.keys().collect::<Vec<_>>(),
        acc.usage_buckets.keys().collect::<Vec<_>>()
    );
    assert!(back.session_cumulative_usage.is_some());
    assert_eq!(back.activity_tool_counts, acc.activity_tool_counts);
    assert_eq!(back.activity_mcp_call_ids, acc.activity_mcp_call_ids);
    assert_eq!(
        back.activity_call_tools
            .keys()
            .map(|call| &call.id)
            .collect::<Vec<_>>(),
        acc.activity_call_tools
            .keys()
            .map(|call| &call.id)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        back.codex_observed_priority_turns,
        acc.codex_observed_priority_turns
    );
    assert_eq!(*back.compaction_timestamps, *acc.compaction_timestamps);
    assert_eq!(
        back.activity_changed_file_hashes,
        acc.activity_changed_file_hashes
    );
    assert_eq!(
        back.activity_capability_buckets,
        acc.activity_capability_buckets
    );
    assert_eq!(
        back.codex_dictionary_slots.open_calls.ordered(),
        acc.codex_dictionary_slots.open_calls.ordered()
    );
    // Live inputs never come back from storage.
    assert!(back.codex_tier_replay.is_none());
    assert_reencodes(&reduction, &certificate, &staged);
}

/// [format] A turn removed and started again keeps its first slot, whatever its
/// sort position; an earlier page does not move when a later slot tombstones.
#[test]
fn a_reinserted_turn_keeps_its_slot_and_earlier_pages_stay() {
    let mut rollout = vec![header()];
    for (minute, kind, turn) in [
        (1, "task_started", "z-first"),
        (2, "task_started", "a-second"),
        (3, "task_complete", "z-first"),
        (4, "task_started", "m-third"),
        (5, "task_started", "z-first"),
    ] {
        rollout.push(event(minute, json!({"type":kind,"turn_id":turn})));
    }
    let (reduction, certificate) = parse(&rollout);
    let (acc, _, _) = reduction.finish_view();
    let slots = &acc.codex_dictionary_slots.active_turns;
    assert_eq!(slots.ordered(), ["z-first", "a-second", "m-third"]);
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let back = loaded(&staged);
    assert_eq!(
        back.codex_dictionary_slots.active_turns.ordered(),
        ["z-first", "a-second", "m-third"]
    );
    assert_eq!(back.cache_active_turns, acc.cache_active_turns);

    let (mut reduction, _) = parse(&lines(70));
    let acc = reduction.accumulator_for_test();
    let before = Codex::encode_pages(acc, Collection::CodexActiveTurns).unwrap();
    let last = "turn-0069".to_owned();
    acc.cache_active_turns.insert(last.clone());
    let during = Codex::encode_pages(acc, Collection::CodexActiveTurns).unwrap();
    assert_eq!(before[0], during[0], "an earlier page keeps its bytes");
    assert_ne!(before[1], during[1]);
    acc.cache_active_turns.remove(&last);
    assert_eq!(
        before,
        Codex::encode_pages(acc, Collection::CodexActiveTurns).unwrap(),
        "the tombstone restores the same bytes"
    );
}

/// [format] A pending MCP call is not a deletion, completion is its own value,
/// and a removed call is a counted tombstone that takes its slot back.
#[test]
fn mcp_call_states_survive_and_a_gone_call_is_a_tombstone() {
    let (mut reduction, certificate) = parse(&lines(1));
    let acc = reduction.accumulator_for_test();
    let slots_before = acc.codex_dictionary_slots.open_calls.len();
    for (call, completed) in [("mcp-pending", false), ("mcp-done", true)] {
        acc.codex_dictionary_slots.open_calls.note(&call.to_owned());
        acc.activity_mcp_call_ids.insert(call.to_owned(), completed);
    }
    acc.codex_dictionary_slots
        .open_calls
        .note(&"mcp-gone".to_owned());
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let back = loaded(&staged);
    assert_eq!(back.activity_mcp_call_ids.get("mcp-pending"), Some(&false));
    assert_eq!(back.activity_mcp_call_ids.get("mcp-done"), Some(&true));
    assert_eq!(back.activity_mcp_call_ids.get("mcp-gone"), None);
    let open_calls = &back.codex_dictionary_slots.open_calls;
    assert_eq!(open_calls.len(), slots_before + 3);
    assert!(open_calls.contains(&"mcp-gone".to_owned()));
    assert_reencodes(&reduction, &certificate, &staged);
}

/// [format] A removed native tool count remains a tombstone in its slot.
#[test]
fn a_removed_tool_count_is_a_tombstone() {
    let (mut reduction, certificate) = parse(&lines(1));
    let acc = reduction.accumulator_for_test();
    acc.note_activity_tool("gone");
    acc.activity_tool_counts.remove("gone");
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let back = loaded(&staged);
    assert_eq!(back.activity_tool_counts.get("gone"), None);
    assert!(back
        .codex_dictionary_slots
        .name_counts
        .contains(&(CodexCountMap::Tool, "gone".to_owned())));
    assert_reencodes(&reduction, &certificate, &staged);
}

/// [money] A native insert that missed its slot would vanish at load: it refuses
/// this file's stage instead of storing a short dictionary.
#[test]
fn a_live_key_without_a_slot_refuses_the_stage() {
    let (mut reduction, certificate) = parse(&lines(1));
    reduction
        .accumulator_for_test()
        .cache_active_turns
        .insert("no-slot".into());
    let (acc, report, scalars) = reduction.finish_view();
    let view = PreFinalization::new(acc, report, scalars);
    assert!(matches!(
        super::super::seam::TailBase::default().stage::<Codex>(
            &view,
            &certificate,
            &identity(),
            crate::snapshots::state_v2::Change::Reset
        ),
        Err(Refuse::NonEmpty(_))
    ));
}

/// [format] No decisions and an empty decision map stay apart.
#[test]
fn priority_none_and_empty_stay_apart() {
    let (mut reduction, certificate) = parse(&lines(1));
    reduction
        .accumulator_for_test()
        .codex_observed_priority_turns = None;
    let none = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    assert!(loaded(&none).codex_observed_priority_turns.is_none());
    let acc = reduction.accumulator_for_test();
    acc.codex_observed_priority_turns = Some(BTreeMap::new());
    acc.codex_dictionary_slots.priority_turns = Default::default();
    let empty = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    assert_eq!(
        loaded(&empty).codex_observed_priority_turns,
        Some(BTreeMap::new())
    );
    assert_ne!(none.head, empty.head);
}

/// [format] Repeated compaction timestamps each keep a slot; sizes sort and
/// deduplicate on their own in the head and are never zipped to them.
#[test]
fn duplicate_compaction_timestamps_stay_apart_from_sizes() {
    let (mut reduction, certificate) = parse(&lines(8));
    let acc = reduction.accumulator_for_test();
    let repeated = acc.compaction_timestamps[0].clone();
    acc.compaction_timestamps.push(repeated.clone());
    acc.compaction_timestamps.push(repeated);
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let (acc, _, _) = reduction.finish_view();
    assert_eq!(acc.compaction_timestamps.len(), 4);
    assert_eq!(
        *loaded(&staged).compaction_timestamps,
        *acc.compaction_timestamps
    );
    assert_reencodes(&reduction, &certificate, &staged);
}

/// [format] Damaged stored state is a classified reconstruction, never a
/// default-empty success.
#[test]
fn damaged_state_is_classified() {
    let (reduction, certificate) = parse(&lines(70));
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    assert_eq!(cause(&staged), None);

    let mut short = copy(&staged);
    short.head.pop();
    assert_eq!(cause(&short), Some(ReconstructCause::Corrupt));

    let mut trailing = copy(&staged);
    trailing
        .pages
        .get_mut(&(Collection::CodexActiveTurns, 0))
        .unwrap()
        .push(0);
    assert_eq!(cause(&trailing), Some(ReconstructCause::Corrupt));

    // A page that starts past the slots held leaves a gap.
    let mut gap = copy(&staged);
    gap.pages.remove(&(Collection::CodexActiveTurns, 0));
    assert_eq!(cause(&gap), Some(ReconstructCause::Corrupt));

    let mut count = copy(&staged);
    count
        .collections
        .get_mut(&Collection::CodexActiveTurns)
        .unwrap()
        .elements += 1;
    assert_eq!(cause(&count), Some(ReconstructCause::Incomplete));

    let mut foreign = copy(&staged);
    let meta = foreign.collections[&Collection::Signatures];
    foreign.collections.insert(Collection::Responses, meta);
    assert_eq!(cause(&foreign), Some(ReconstructCause::Corrupt));

    // One slot twice.
    let mut into = SnapshotAccumulator::new(SnapshotSource::Codex);
    Codex::decode_head(staged.revision, &staged.head, &mut into).unwrap();
    let repeat = page_bytes(
        [
            CodexActiveTurn {
                turn_id: "t".into(),
                active: true,
            },
            CodexActiveTurn {
                turn_id: "t".into(),
                active: false,
            },
        ]
        .iter(),
        |turn, e| turn.put(e),
    )
    .unwrap();
    assert_eq!(
        Codex::decode_page(Collection::CodexActiveTurns, 0, &repeat, &mut into).err(),
        Some(ReconstructCause::Corrupt)
    );

    // Decisions under a head that recorded none contradict it.
    let mut into = SnapshotAccumulator::new(SnapshotSource::Codex);
    into.codex_observed_priority_turns = None;
    let decisions = page_bytes(
        [CodexPriorityTurn {
            turn_id: "t".into(),
            priority: true,
        }]
        .iter(),
        |turn, e| turn.put(e),
    )
    .unwrap();
    assert_eq!(
        Codex::decode_page(Collection::PriorityTurns, 0, &decisions, &mut into).err(),
        Some(ReconstructCause::Corrupt)
    );

    // Another source's head.
    let (mut reduction, certificate) = parse(&lines(1));
    reduction.accumulator_for_test().source = SnapshotSource::ClaudeCode;
    let other_source = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    assert_eq!(cause(&other_source), Some(ReconstructCause::Corrupt));
}

/// [behaviour] Codex's finish list names the walk's `I` fields it never
/// stores; its parse-time totals, buckets and requests are ordinary head and
/// page state, and Claude's stored fields are the walk's.
#[test]
fn the_finish_list_is_codex_own() {
    let new = || SnapshotAccumulator::new(SnapshotSource::Codex);
    let mut acc = new();
    acc.accepted_usage_totals.input_tokens = 1;
    acc.session_cumulative_usage = Some(UsageTotals::default());
    acc.usage_buckets.insert("hour".into(), Default::default());
    acc.claude_last_user_ts = Some(at(0));
    assert_eq!(Codex::finish_field_nonempty(&acc), None);

    let mut acc = new();
    acc.claude_usage_request_ids.insert("r".into());
    assert_eq!(
        Codex::finish_field_nonempty(&acc),
        Some("claude_usage_request_ids")
    );
    let mut acc = new();
    acc.account_identifier_hash = Some("a".repeat(64));
    assert_eq!(
        Codex::finish_field_nonempty(&acc),
        Some("account_identifier_hash")
    );
}

/// [format] Priority decisions keep their first-seen slot by turn, not their
/// sort order, and a decision restated later does not move.
#[test]
fn priority_decisions_are_slots_by_first_seen_turn() {
    let (mut reduction, certificate) = parse(&lines(1));
    let acc = reduction.accumulator_for_test();
    let mut observed = BTreeMap::new();
    let mut slots = crate::snapshots::codex_dictionary_slots::CodexDictionarySlots::default();
    for turn in ["z-first", "a-second", "z-first", "m-third"] {
        slots.priority_turns.note(&turn.to_owned());
        observed.insert(turn.to_owned(), turn == "a-second");
    }
    acc.codex_dictionary_slots.priority_turns = slots.priority_turns;
    acc.codex_observed_priority_turns = Some(observed);
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let back = loaded(&staged);
    assert_eq!(
        back.codex_dictionary_slots.priority_turns.ordered(),
        ["z-first", "a-second", "m-third"]
    );
    let (acc, _, _) = reduction.finish_view();
    assert_eq!(
        back.codex_observed_priority_turns,
        acc.codex_observed_priority_turns
    );
    assert_reencodes(&reduction, &certificate, &staged);

    // A decision without its slot refuses the stage.
    reduction
        .accumulator_for_test()
        .codex_observed_priority_turns
        .as_mut()
        .unwrap()
        .insert("no-slot".into(), false);
    let (acc, report, scalars) = reduction.finish_view();
    let view = PreFinalization::new(acc, report, scalars);
    assert!(matches!(
        super::super::seam::TailBase::default().stage::<Codex>(
            &view,
            &certificate,
            &identity(),
            crate::snapshots::state_v2::Change::Reset
        ),
        Err(Refuse::NonEmpty(_))
    ));
}

/// A candidate for `path` as discovery would list it.
pub(in crate::snapshots) fn candidate(path: &Path) -> CandidateFile {
    CandidateFile {
        physical_identity: None,
        scan_root: path.parent().unwrap().to_owned(),
        path: path.to_owned(),
        size_bytes: std::fs::metadata(path).map_or(0, |metadata| metadata.len()),
        modified_unix_seconds: 0,
        modified_unix_nanos: 0,
        source_file_fingerprint: "a".repeat(64),
        legacy_source_file_fingerprint: String::new(),
        legacy_config_reconciliation_required: false,
        opened_object_identity: String::new(),
        fingerprint_changed_nanos: 0,
        fingerprint_birth_nanos: 0,
        withheld_content_stamp: None,
    }
}

/// A rollout whose owning header names `SESSION`, written once.
fn owned_rollout() -> &'static Path {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("ottto-tail-codex-lineage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("rollout-2026-10-18T10-00-00-{SESSION}.jsonl"));
        std::fs::write(&path, lines(1).join("\n") + "\n").unwrap();
        path
    })
}

fn install(
    stored: &mut SnapshotAccumulator,
    live: &SnapshotAccumulator,
) -> Result<(), LiveLoadError> {
    Codex::install_live(stored, &candidate(owned_rollout()), live)
}

/// A stored head of `SESSION`'s lineage that every other check lets continue.
fn continuable() -> SnapshotAccumulator {
    let mut stored = SnapshotAccumulator::new(SnapshotSource::Codex);
    stored.codex_observed_priority_turns = Some(BTreeMap::new());
    stored.codex_creator_header_id = Some(SESSION.into());
    stored
}

/// [money] The lineage: a head continues only the session its owning
/// header named. Another id, or none stored, is a counted `Identity`
/// reconstruction; a header this read cannot read waits.
#[test]
fn install_live_continues_only_the_stored_lineage() {
    let live = SnapshotAccumulator::new(SnapshotSource::Codex);
    assert_eq!(install(&mut continuable(), &live), Ok(()));
    let identity = Err(LiveLoadError::Reconstruct(ReconstructCause::Identity));
    let mut other = continuable();
    other.codex_creator_header_id = Some("019a0c2a-8e11-7222-8333-944445555000".into());
    assert_eq!(install(&mut other, &live), identity);
    let mut none = continuable();
    none.codex_creator_header_id = None;
    assert_eq!(install(&mut none, &live), identity);
    let missing = candidate(&owned_rollout().with_file_name("rollout-missing.jsonl"));
    assert_eq!(
        Codex::install_live(&mut continuable(), &missing, &live),
        Err(LiveLoadError::Unavailable)
    );
}

/// `install_live` refused under the check counted as `label`.
fn incompatible(label: &'static str) -> Result<(), LiveLoadError> {
    Err(LiveLoadError::Reconstruct(ReconstructCause::Incompatible(
        label,
    )))
}

/// [behaviour] Every prior decision holding installs this cycle's inputs, and
/// the fresh parser keeps its own for the read's preparation.
#[test]
fn install_live_installs_when_evidence_holds() {
    let mut stored = continuable();
    stored
        .codex_observed_priority_turns
        .as_mut()
        .unwrap()
        .insert("plain".to_owned(), false);
    let mut live = SnapshotAccumulator::new(SnapshotSource::Codex);
    live.codex_sidecar_projected_next_ordinal = Some(7);
    assert_eq!(install(&mut stored, &live), Ok(()));
    assert_eq!(stored.codex_sidecar_projected_next_ordinal, Some(7));
}

/// [money] The stored projected ordinal against this read's: a missing one
/// waits, a lower one is another sidecar, a higher one is an append.
#[test]
fn install_live_compares_the_projected_ordinal() {
    let stored = || {
        let mut stored = continuable();
        stored.codex_sidecar_projected_next_ordinal = Some(5);
        stored
    };
    let live = |ordinal| {
        let mut live = SnapshotAccumulator::new(SnapshotSource::Codex);
        live.codex_sidecar_projected_next_ordinal = ordinal;
        live
    };
    assert_eq!(
        install(&mut stored(), &live(None)),
        Err(LiveLoadError::Unavailable)
    );
    assert_eq!(
        install(&mut stored(), &live(Some(4))),
        incompatible(INCOMPATIBLE_ORDINAL)
    );
    let mut grown = stored();
    assert_eq!(install(&mut grown, &live(Some(6))), Ok(()));
    assert_eq!(grown.codex_sidecar_projected_next_ordinal, Some(6));
}

/// [money] The counting rule and the priority decisions decide reuse: evidence
/// that disagrees rebuilds. A priority decision an earlier build applied from
/// Codex logs no longer holds, so its read rebuilds under its tier receipt.
#[test]
fn install_live_waits_on_missing_evidence_and_rebuilds_on_changed() {
    let live = SnapshotAccumulator::new(SnapshotSource::Codex);

    let mut stored = continuable();
    stored.codex_counting = None;
    assert_eq!(
        install(&mut stored, &live),
        incompatible(INCOMPATIBLE_COUNTING_VERSION)
    );

    let mut stored = SnapshotAccumulator::new(SnapshotSource::Codex);
    assert_eq!(
        install(&mut stored, &live),
        incompatible(INCOMPATIBLE_PRIORITY_WITNESS)
    );

    let decided = |priority: bool| {
        let mut stored = continuable();
        stored
            .codex_observed_priority_turns
            .as_mut()
            .unwrap()
            .insert("t".into(), priority);
        stored
    };
    assert_eq!(
        install(&mut decided(true), &live),
        incompatible(INCOMPATIBLE_PRIORITY_DECISION),
        "a logs-derived decision no longer holds"
    );
    assert_eq!(install(&mut decided(false), &live), Ok(()));
}

/// [behaviour] Each `install_live` refusal counts under its own label: a
/// stored head that differs from a continuable one in exactly one input
/// names that check on `tail_reconstruct`, so an incompatible Full says
/// which input changed.
#[test]
fn install_live_labels_each_incompatible_check() {
    /// Makes the stored head, or this read, differ in one input.
    type Differ = fn(&mut SnapshotAccumulator, &mut SnapshotAccumulator);
    let live = || SnapshotAccumulator::new(SnapshotSource::Codex);
    let rows: [(&'static str, Differ); 5] = [
        ("incompatible_sidecar_binding", |stored, _| {
            stored.codex_sidecar_binding = Some("another binding".into());
        }),
        ("incompatible_counting_version", |stored, _| {
            stored.codex_counting = None;
        }),
        ("incompatible_priority_witness", |stored, _| {
            stored.codex_observed_priority_turns = None;
        }),
        ("incompatible_priority_decision", |stored, _| {
            stored
                .codex_observed_priority_turns
                .as_mut()
                .unwrap()
                .insert("t".into(), true);
        }),
        ("incompatible_ordinal", |stored, live| {
            stored.codex_sidecar_projected_next_ordinal = Some(5);
            live.codex_sidecar_projected_next_ordinal = Some(4);
        }),
    ];
    for (label, differ) in rows {
        let (mut stored, mut live) = (continuable(), live());
        differ(&mut stored, &mut live);
        let Err(LiveLoadError::Reconstruct(cause)) = install(&mut stored, &live) else {
            panic!("{label}: a counted reconstruction");
        };
        assert_eq!(cause, ReconstructCause::Incompatible(label));
        assert_eq!(cause.label(), label, "the tail_reconstruct label");
    }
}

/// [format] Codex's content is session facts in the shared slot collection:
/// title, first prompt, workspace, the agent label (kind 4) and the prelude
/// parser (kind 5) and MCP roster (kind 6) each load from its own page. The
/// head stores none of them. A kind this build does not know is incompatible.
#[test]
fn codex_content_loads_back_from_its_session_facts() {
    let (mut reduction, certificate) = parse(&lines(3));
    let acc = reduction.accumulator_for_test();
    acc.title = Some("Ünïcödé title".into());
    acc.first_prompt_material = Some("the first prompt".into());
    acc.workspace_path = Some(PathBuf::from("/tmp/tail-codex"));
    acc.codex_agent_label = Some("explorer".into());
    assert!(
        acc.session_start.has_codex_prelude(),
        "the parse holds its prelude parser"
    );
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let facts: Vec<u64> = staged
        .pages
        .keys()
        .filter(|(collection, _)| *collection == Collection::SessionFacts)
        .map(|(_, page)| *page)
        .collect();
    for kind in [0, 1, 2, 4, 5, 6] {
        assert!(facts.contains(&kind), "fact kind {kind} is stored");
    }
    let head = String::from_utf8_lossy(&staged.head);
    for content in ["Ünïcödé title", "the first prompt", "explorer"] {
        assert!(!head.contains(content), "{content} stays out of the head");
    }
    let back = loaded(&staged);
    assert_eq!(back.title.as_deref(), Some("Ünïcödé title"));
    assert_eq!(
        back.first_prompt_material.as_deref(),
        Some("the first prompt")
    );
    assert_eq!(back.workspace_path, Some(PathBuf::from("/tmp/tail-codex")));
    assert_eq!(back.codex_agent_label.as_deref(), Some("explorer"));
    assert!(back.session_start.has_codex_prelude());
    assert!(back.session_start.has_mcp_roster());
    assert_reencodes(&reduction, &certificate, &staged);

    let mut into = SnapshotAccumulator::new(SnapshotSource::Codex);
    Codex::decode_head(staged.revision, &staged.head, &mut into).unwrap();
    let unknown = Enc::count_write(usize::MAX, |e| {
        e.varint(7)?;
        e.varint(1)
    })
    .unwrap();
    assert_eq!(
        Codex::decode_page(Collection::SessionFacts, 7, &unknown, &mut into).err(),
        Some(ReconstructCause::INCOMPATIBLE)
    );
}

/// [money] The Codex prelude fact. A start a non-counting build began is
/// version 1: it loads and saves back to its own bytes and sends today's
/// breakdown, with `counted_before_update`. This build writes version 2 for
/// a start it reads from its header: its layout-1 token state, open or
/// sealed. A sealed one loads with no hold and no Full, is written back byte
/// for byte, also after the file grows, and sends the breakdown it sealed
/// (or none). A later layout's sealed extension is kept opaque with its
/// breakdown; a later provisional one is dropped. An extension outside its
/// rules is corrupt; a newer fact version holds.
#[test]
fn a_sealed_codex_start_survives_a_rollback_unchanged() {
    use crate::snapshots::session_start::{
        CodexStartTokens, SessionStartState, CODEX_PARTS_METHOD,
    };
    let (mut reduction, certificate) = parse(&lines(3));
    let page = (Collection::SessionFacts, 5);
    // As a build that does not count wrote it.
    reduction
        .accumulator_for_test()
        .session_start
        .set_codex_tokens_for_test(CodexStartTokens::Unknown);
    let v1 = stage_reduction::<Codex>(&reduction, &certificate, &identity()).pages[&page].clone();
    assert_eq!(v1[..2], [5, 1], "kind 5, written as version 1");
    let staged = |version: u8, tail: &[u8]| {
        let mut staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
        let mut bytes = vec![5, version];
        bytes.extend_from_slice(&v1[2..]);
        bytes.extend_from_slice(tail);
        staged.pages.insert(page, bytes);
        staged
    };
    let len_prefixed =
        |bytes: &[u8]| Enc::count_write(usize::MAX, |e| e.len_prefixed(bytes)).unwrap();
    let saved = |acc: &SnapshotAccumulator| {
        super::super::fact_pages(acc)
            .unwrap()
            .into_iter()
            .find(|(kind, _)| *kind == 5)
            .unwrap()
            .1
    };
    let sent = |acc: &SnapshotAccumulator| {
        SessionStartState::clone(&acc.session_start)
            .finish(true, Some(100), CODEX_PARTS_METHOD, None, None, None)
            .map(|start| {
                (
                    start.first_request_uncached_input_tokens.map(|uncached| {
                        (
                            uncached,
                            start.first_request_cache_read_tokens,
                            start.first_request_cache_write_5m_tokens,
                            start.first_request_cache_write_1h_tokens,
                        )
                    }),
                    start.start_tokens_unavailable,
                    start.start_tokens_method,
                )
            })
    };
    let today = loaded(&staged(1, &[]));
    assert_eq!(
        saved(&today),
        v1,
        "v1 loads and saves back to its own bytes"
    );
    assert_eq!(
        today.session_start.codex_tokens_for_test(),
        CodexStartTokens::RestoredV1
    );
    let sent_today = sent(&today).expect("a start");
    assert!(sent_today.0.is_some(), "today's breakdown, unchanged");
    assert_eq!(sent_today.1, Some("counted_before_update"));
    let extension = SessionStartState::codex_tokens_extension_for_test;
    let opaque = SessionStartState::codex_start_extension_for_test;
    let sealed = [
        // This fixture logs no world state, so its chars (and so the
        // group) are not sent; the sealed breakdown is.
        (
            "layout 1, sealed proven",
            extension("proven").1,
            Some((7, Some(3), None, None)),
            None,
        ),
        (
            "layout 1, sealed unproven",
            extension("unproven").1,
            None,
            None,
        ),
        (
            "later layout, sealed proven",
            opaque(
                3,
                1,
                1,
                Some((7, 3, Some(2), None)),
                b"what a later layout appends",
            ),
            Some((7, Some(3), Some(2), None)),
            None,
        ),
    ];
    for (label, bytes, breakdown, method) in sealed {
        let file = staged(2, &len_prefixed(&bytes));
        assert_eq!(cause(&file), None, "{label}: loads, no hold, no Full");
        let mut back = loaded(&file);
        assert_eq!(
            saved(&back),
            file.pages[&page],
            "{label}: saved byte for byte"
        );
        let start = sent(&back).expect("a start");
        assert_eq!(start.0, breakdown, "{label}: the sealed breakdown");
        assert_eq!(start.2, method, "{label}");
        for line in turn(3) {
            apply_codex_line(&serde_json::from_str(&line).unwrap(), &mut back);
        }
        let grown = saved(&back);
        assert_eq!(grown[..2], [5, 2], "{label}: still version 2");
        assert!(
            grown.ends_with(&len_prefixed(&bytes)),
            "{label}: the extension is kept byte for byte"
        );
        assert_eq!(
            sent(&back).expect("a start").0,
            breakdown,
            "{label}: after growth"
        );
    }
    // An open start resumes from its stored state.
    let (open, bytes) = extension("open");
    let back = loaded(&staged(2, &len_prefixed(&bytes)));
    assert_eq!(back.session_start.codex_tokens_for_test(), open);
    assert_eq!(saved(&back), staged(2, &len_prefixed(&bytes)).pages[&page]);
    // A later layout's provisional extension is dropped: v1 again.
    let back = loaded(&staged(2, &len_prefixed(&opaque(3, 0, 0, None, b"more"))));
    assert_eq!(saved(&back), v1, "later provisional: written back as v1");
    assert_eq!(sent(&back), Some(sent_today));
    let mut trailing = extension("unproven").1;
    trailing.push(0);
    let unproven = extension("unproven").1;
    let garbage_state = opaque(1, 1, 2, None, &len_prefixed(b"token state"));
    for (label, tail) in [
        ("no extension", Vec::new()),
        ("short", vec![4, 1]),
        (
            "after the extension",
            [len_prefixed(&unproven), vec![0]].concat(),
        ),
        ("layout 0", len_prefixed(&opaque(0, 1, 2, None, &[]))),
        ("seal 2", len_prefixed(&opaque(1, 2, 2, None, &[]))),
        ("request1 3", len_prefixed(&opaque(1, 1, 3, None, &[]))),
        (
            "provisional with request1",
            len_prefixed(&opaque(1, 0, 2, None, &[])),
        ),
        (
            "proven without breakdown",
            len_prefixed(&opaque(1, 1, 1, None, &[])),
        ),
        (
            "layout 1, an unreadable token state",
            len_prefixed(&garbage_state),
        ),
        (
            "layout 1, bytes after the token state",
            len_prefixed(&trailing),
        ),
    ] {
        assert_eq!(
            cause(&staged(2, &tail)),
            Some(ReconstructCause::Corrupt),
            "{label}"
        );
    }
    assert_eq!(
        cause(&staged(3, &[0])),
        Some(ReconstructCause::INCOMPATIBLE)
    );
}

fn marker_line(minute: usize) -> serde_json::Value {
    json!({"type":"compacted","timestamp":at(minute)})
}

fn indices(acc: &SnapshotAccumulator) -> Vec<Option<u64>> {
    let indices = acc.codex_compaction_sizes.request_indices();
    indices
        .into_iter()
        .map(|index| index.map(std::num::NonZeroU64::get))
        .collect()
}

/// [behaviour] The counted requests, the alignment bit and every marker's
/// index round-trip through the revision-2 head, and a marker noted after
/// the restart takes the restored bit. An index list that does not match
/// the entries is corrupt.
#[test]
fn codex_counted_alignment_round_trips_a_restart() {
    for aligned in [true, false] {
        let (mut reduction, certificate) = parse(&lines(12));
        let acc = reduction.accumulator_for_test();
        acc.counted_requests
            .as_mut()
            .expect("a byte-zero walk counts")
            .aligned = aligned;
        let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
        assert_eq!(staged.revision, 2);
        let (acc, _, _) = reduction.finish_view();
        assert_eq!(
            acc.counted_requests.map(|counted| counted.count()),
            Some(12)
        );
        assert_eq!(indices(acc), [Some(4), Some(8), Some(12)]);
        let mut restored = loaded(&staged);
        assert_eq!(
            restored.counted_requests, acc.counted_requests,
            "aligned={aligned}"
        );
        assert_eq!(indices(&restored), indices(acc));
        apply_codex_line(&marker_line(30), &mut restored);
        assert_eq!(
            indices(&restored)[3],
            aligned.then_some(12),
            "aligned={aligned}"
        );
        assert_reencodes(&reduction, &certificate, &staged);
        // A revision-1 read of these bytes leaves the extension over.
        let mut into = SnapshotAccumulator::new(SnapshotSource::Codex);
        assert!(Codex::decode_head(1, &staged.head, &mut into).is_err());
    }
    let (reduction, _) = parse(&lines(12));
    let mut sizes = reduction.finish_view().0.codex_compaction_sizes.clone();
    assert!(sizes.restore_request_indices(vec![None; 4]).is_err());
    assert!(sizes.restore_request_indices(vec![None; 3]).is_ok());
}

/// [regress] Paginated history counts each command and MCP call when an item
/// records its end, whatever its call names. A read that stops between any two
/// lines has counted what ended so far, and goes on from its saved state.
#[test]
fn codex_finished_commands_count_once_at_every_restart() {
    let call = |payload| json!({"type":"response_item","payload":payload});
    let exec = |input: &str| call(json!({"type":"custom_tool_call","name":"exec","input":input}));
    let item = |item| json!({"type":"event_msg","payload":{"type":"item_completed","item":item}});
    let command = |id: &str, source: &str| {
        item(json!({"type":"CommandExecution","id":id,"source":source,"status":"completed"}))
    };
    let mut all = lines(1);
    let base = all.len();
    all.extend(
        [
            exec("await tools.exec_command({}); await tools.write_stdin({})"),
            command("a", "unified_exec_startup"),
            exec("await eval(load('helper'))({})"),
            command("b", "unified_exec_startup"),
            command("c", "agent"),
            command("d", "user_shell"),
            command("e", "unified_exec_interaction"),
            call(json!({"type":"function_call","name":"shell","call_id":"f","arguments":"{}"})),
            command("f", "agent"),
            exec("await tools.mcp__docs__search({})"),
            item(json!({"type":"McpToolCall","id":"g","server":"docs","tool":"search"})),
            call(json!({"type":"custom_tool_call","name":"mcp__docs__read","input":"{}"})),
            item(json!({"type":"McpToolCall","id":"h","server":"docs","tool":"read"})),
        ]
        .into_iter()
        .enumerate()
        .map(|(ordinal, mut line)| {
            line["timestamp"] = json!(at(1));
            line["ordinal"] = json!(ordinal + 1);
            line.to_string()
        }),
    );
    let count = |name: &str, count: u64| (name.to_string(), count);
    let ended = |lines: &[String]| {
        let agents = lines
            .iter()
            .filter(|line| line.contains("\"agent\"") || line.contains("_startup"));
        agents.count() as u64
    };
    for cut in base..=all.len() {
        let (reduction, certificate) = parse(&all[..cut]);
        let mut acc = loaded(&stage_reduction::<Codex>(
            &reduction,
            &certificate,
            &identity(),
        ));
        assert_eq!(
            acc.activity_tool_counts
                .get("exec_command")
                .copied()
                .unwrap_or_default(),
            ended(&all[base..cut]),
            "cut {cut}"
        );
        for line in &all[cut..] {
            apply_codex_line(&serde_json::from_str(line).unwrap(), &mut acc);
        }
        assert_eq!(
            acc.activity_tool_counts,
            [
                count("exec_command", 4),
                count("tool_0", 1),
                count("write_stdin", 1)
            ]
            .into(),
            "cut {cut}"
        );
        assert_eq!(
            acc.activity_mcp_tool_counts,
            [count("docs.read", 1), count("docs.search", 1)].into(),
            "cut {cut}"
        );
    }
}

/// [behaviour] A saved state may hold more compaction sizes than this version
/// keeps. It loads with the newest 256, sends those, and goes on: the next
/// compaction takes the place of the oldest, and the next state saves 256.
#[test]
fn a_saved_state_with_320_compaction_sizes_keeps_its_newest_256() {
    const SAVED: usize = 320;
    let item = |acc: SnapshotAccumulator| {
        let item = acc
            .into_items(owned_rollout(), &at(700), "fp".into(), None)
            .remove(0);
        validate_snapshot_item(0, &item).expect("the upload check takes the item");
        assert_eq!(item.compaction_events.len(), MAX_COMPACTION_TIMESTAMPS);
        let events: Vec<_> = item.compaction_events.iter().map(|e| &e.at).collect();
        assert_eq!(
            events,
            item.compaction_timestamps.iter().collect::<Vec<_>>()
        );
        item
    };
    let (mut reduction, certificate) = parse(&lines(1));
    let saved: Vec<String> = (0..SAVED).map(|n| at(100 + n)).collect();
    let acc = reduction.accumulator_for_test();
    acc.compaction_count = SAVED as u64;
    acc.compaction_timestamps = saved.clone().into();
    acc.codex_compaction_sizes = CodexCompactionSizes::of_any_length_for_test(&saved);
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());

    let mut restored = loaded(&staged);
    assert_eq!(indices(&restored), (65..=320).map(Some).collect::<Vec<_>>());
    let first = item(restored.clone());
    assert_eq!(first.compaction_count, Some(320));
    assert_eq!(first.compaction_events[0].at, saved[64]);
    assert_eq!(first.compaction_events[0].before, Some(1_065));
    assert_eq!(first.compaction_events[0].after, Some(65));

    apply_codex_line(&marker_line(500), &mut restored);
    let next = item(restored.clone());
    assert_eq!(next.compaction_count, Some(321));
    assert_eq!(next.compaction_events[..255], first.compaction_events[1..]);
    assert_eq!(next.compaction_events[255].at, at(500));
    assert_eq!(next.compaction_events[255].after, None);

    let (_, report, scalars) = reduction.finish_view();
    let view = PreFinalization::new(&restored, report, scalars);
    let staged = stage_full::<Codex>(&view, &certificate, &identity());
    let (_, (), (_, counted), _) = super::super::decode_envelope::<Codex, _, _>(
        staged.revision,
        &staged.head,
        |_| Ok(()),
        |d| Ok((Trailer::take(d)?, CountedTrailer::take(d)?)),
    )
    .expect("the staged head decodes");
    assert_eq!(counted.request_indices.len(), MAX_COMPACTION_TIMESTAMPS);
    let again = loaded(&staged);
    assert_eq!(indices(&again), indices(&restored));
    assert_eq!(item(again).compaction_events, next.compaction_events);
}

/// [behaviour] A saved state with 100 compaction times and only the newest 64
/// sizes goes on: a new compaction adds to both, and the 36 times without a
/// size stay without one.
#[test]
fn a_saved_state_with_fewer_sizes_than_times_goes_on() {
    let item = |acc: SnapshotAccumulator| {
        let item = acc
            .into_items(owned_rollout(), &at(700), "fp".into(), None)
            .remove(0);
        validate_snapshot_item(0, &item).expect("the upload check takes the item");
        item
    };
    let (mut reduction, certificate) = parse(&lines(1));
    let saved: Vec<String> = (0..100).map(|n| at(100 + n)).collect();
    let acc = reduction.accumulator_for_test();
    acc.compaction_count = 100;
    acc.compaction_timestamps = saved.clone().into();
    acc.codex_compaction_sizes = CodexCompactionSizes::of_any_length_for_test(&saved[36..]);
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());

    let mut restored = loaded(&staged);
    let first = item(restored.clone());
    assert_eq!(first.compaction_timestamps, saved);
    assert_eq!(first.compaction_events.len(), 64);
    assert_eq!(first.compaction_events[0].at, saved[36]);

    apply_codex_line(&marker_line(500), &mut restored);
    let next = item(restored.clone());
    assert_eq!(next.compaction_count, Some(101));
    assert_eq!(next.compaction_timestamps[..100], saved);
    assert_eq!(next.compaction_timestamps[100], at(500));
    assert_eq!(next.compaction_events[..64], first.compaction_events);
    assert_eq!(next.compaction_events.len(), 65);
    assert_eq!(next.compaction_events[64].at, at(500));

    let (_, report, scalars) = reduction.finish_view();
    let view = PreFinalization::new(&restored, report, scalars);
    let staged = stage_full::<Codex>(&view, &certificate, &identity());
    let again = item(loaded(&staged));
    assert_eq!(again.compaction_timestamps, next.compaction_timestamps);
    assert_eq!(again.compaction_events, next.compaction_events);
}

/// [format] A known zero count is not unknown: `Some` with count 0 comes back
/// from the revision-2 head as `Some`, never as `None`.
#[test]
fn codex_zero_counted_requests_round_trip_as_known() {
    let (mut reduction, certificate) = parse(&lines(12));
    reduction.accumulator_for_test().counted_requests = Some(Default::default());
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let restored = loaded(&staged).counted_requests;
    assert_eq!(restored, Some(Default::default()));
    assert_eq!(restored.map(|counted| counted.count()), Some(0));
    assert_reencodes(&reduction, &certificate, &staged);
}

/// [format] The retired parent-proof refusal, the only stored field whose type
/// can hold a `FullReason`, is written as `None`: the trailer read back from a
/// staged head carries no refusal and no proof, so no `FullReason` code reaches
/// stored bytes.
#[test]
fn a_staged_head_trailer_writes_no_parent_proof_refusal() {
    let (reduction, certificate) = parse(&lines(12));
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    let (_, (), trailer, _) = super::super::decode_envelope::<Codex, _, _>(
        staged.revision,
        &staged.head,
        |_| Ok(()),
        |d| {
            let trailer = Trailer::take(d)?;
            (staged.revision >= 2)
                .then(|| CountedTrailer::take(d))
                .transpose()?;
            Ok(trailer)
        },
    )
    .expect("the staged head decodes");
    assert!(trailer.codex_parent_proof_refusal.is_none());
    assert!(trailer.codex_parent_proof_used.is_none());
}

/// [behaviour] A released revision-1 head (real 0.1.261 writer bytes) holds
/// no counted curve: it decodes to unknown, a Tail continuation does not
/// invent one, and it round-trips through revision 2 still unknown. Only a
/// byte-zero Full counts. A revision-1 reader holds the revision-2 head.
#[test]
fn codex_revision_one_tail_has_no_counted_curve() {
    let (mut acc, frozen_lines, decoded) =
        super::super::historical_codex::decode(super::super::historical_codex::Frozen::RevisionOne);
    assert_eq!(frozen_lines, lines(12));
    assert_eq!(acc.counted_requests, None);
    assert_eq!(indices(&acc), [None; 3]);
    let grown = lines(16);
    for line in &grown[frozen_lines.len()..] {
        apply_codex_line(&serde_json::from_str(line).unwrap(), &mut acc);
    }
    assert_eq!(acc.counted_requests, None);
    assert_eq!(indices(&acc), [None; 4]);
    let view = PreFinalization::new(&acc, &decoded.report, decoded.scalars);
    let staged = stage_full::<Codex>(&view, &decoded.certificate, &identity());
    assert!(staged.revision > 1, "a revision-1 reader holds this head");
    let restored = loaded(&staged);
    assert_eq!(restored.counted_requests, None);
    assert_eq!(restored.codex_active, None);
    assert_eq!(indices(&restored), [None; 4]);
    let (full, _) = parse(&grown);
    let (full, _, _) = full.finish_view();
    assert_eq!(
        full.counted_requests.map(|counted| counted.count()),
        Some(16)
    );
    assert_eq!(indices(full), [Some(4), Some(8), Some(12), Some(16)]);
}

fn active_rows() -> Vec<String> {
    let usage = |minute, n| {
        json!({"timestamp":at(minute),"type":"token_usage_record","payload":{
        "thread_id":SESSION,"turn_id":"t","response_id":format!("r{n}"),
        "usage":tokens(1),"thread_token_usage":tokens(n)}})
        .to_string()
    };
    let result = |minute, kind: &str| {
        json!({"timestamp":at(minute),"type":"response_item",
        "payload":{"type":kind,"call_id":kind,"output":"ok"}})
        .to_string()
    };
    vec![
        header(),
        event(0, json!({"type":"task_started","turn_id":"t"})),
        json!({"timestamp":at(0),"type":"turn_context","payload":{"turn_id":"t","model":"gpt-5"}})
            .to_string(),
        event(1, json!({"type":"user_message","message":"go"})),
        usage(2, 1),
        event(6, json!({"type":"user_message","message":"continue"})),
        result(10, "function_call_output"),
        result(18, "custom_tool_call_output"),
        result(26, "local_shell_call_output"),
        usage(34, 2),
    ]
}

fn active_item(acc: SnapshotAccumulator) -> crate::snapshots::SnapshotItem {
    // Without a sidecar, use the unambiguous rollout name.
    let path = format!("rollout-{SESSION}.jsonl");
    acc.into_items(Path::new(&path), &at(400), "fp".into(), None)
        .remove(0)
}

/// [behaviour] The first wait and four capped gaps survive every restart.
/// A later prompt inside one of those gaps does not split it.
#[test]
fn codex_active_time_at_every_restart() {
    let rows = active_rows();
    let full = active_item(parse(&rows).0.finish_view().0.clone());
    assert_eq!(full.active_seconds, Some(21 * 60));
    for split in 1..=rows.len() {
        let (prefix, certificate) = parse(&rows[..split]);
        let staged = stage_reduction::<Codex>(&prefix, &certificate, &identity());
        assert_eq!(staged.revision, 2);
        assert_eq!(staged.pages[&CLOCK][..2], [9, 1]);
        assert_reencodes(&prefix, &certificate, &staged);
        let mut tail = loaded(&staged);
        assert_eq!(tail.codex_active, prefix.finish_view().0.codex_active);
        for row in &rows[split..] {
            apply_codex_line(&serde_json::from_str(row).unwrap(), &mut tail);
        }
        assert_eq!(
            active_item(tail).active_seconds,
            full.active_seconds,
            "split {split}"
        );
    }
}

const CLOCK: (Collection, u64) = (Collection::SessionFacts, 9);

/// [format] The clock has a page even before the first prompt. Only a
/// change to the clock restates it. Its presence leaves the head identical.
#[test]
fn codex_clock_page_tracks_the_saved_position() {
    use super::super::seam::TailBase;
    use crate::snapshots::state_v2::Change;

    let (mut prefix, certificate) = parse(&active_rows()[..3]);
    prefix.accumulator_for_test().title = Some("First".into());
    let staged = stage_reduction::<Codex>(&prefix, &certificate, &identity());
    assert_eq!(staged.pages[&CLOCK], [9, 1, 0, 0, 0]);
    let mut base = TailBase::new(&staged.head);
    for (&(collection, page), bytes) in &staged.pages {
        base.observe::<Codex>(collection, page, bytes).unwrap();
    }
    let stage = |prefix: &CachedJsonlReduction| {
        let (acc, report, scalars) = prefix.finish_view();
        let view = PreFinalization::new(acc, report, scalars);
        base.stage::<Codex>(&view, &certificate, &identity(), Change::Ordinary)
            .unwrap()
    };
    assert!(stage(&prefix).is_none());
    let clock = prefix.accumulator_for_test().codex_active.as_mut().unwrap();
    clock.note(1);
    clock.note(3);
    let changed = stage(&prefix).unwrap();
    assert_eq!(changed.head, staged.head);
    assert_eq!(changed.pages.len(), 1);
    assert_eq!(changed.pages[&CLOCK], [9, 1, 2, 1, 6, 2]);
    assert_eq!(changed.change, Change::Ordinary);
    prefix.accumulator_for_test().title = Some("Second".into());
    assert_eq!(stage(&prefix).unwrap().change, Change::DropsPrivate);
    prefix.accumulator_for_test().title = Some("First".into());
    prefix.accumulator_for_test().codex_active = None;
    let unknown = stage(&prefix).unwrap();
    assert_eq!(unknown.change, Change::DropsPrivate);
    assert!(unknown.obsolete.contains(&CLOCK));
    assert!(unknown.pages.is_empty());
}

/// [behaviour] A damaged clock payload loses only the duration.
#[test]
fn codex_continues_with_unknown_time_for_a_damaged_clock() {
    let (prefix, certificate) = parse(&active_rows());
    let mut staged = stage_reduction::<Codex>(&prefix, &certificate, &identity());
    for payload in [
        vec![],
        vec![0, 1],
        vec![0, 0, 0, 1],
        vec![0, 0, 1],
        vec![4, 1, 2, 0],
        vec![0, 1, 2, 2],
        vec![0, 1, 2, 0],
    ] {
        staged.pages.insert(CLOCK, [vec![9, 1], payload].concat());
        let restored = loaded(&staged);
        assert_eq!(restored.codex_active, None);
        assert_eq!(
            restored.accepted_usage_totals,
            prefix.finish_view().0.accepted_usage_totals
        );
    }
    staged.pages.insert(CLOCK, vec![9, 2]);
    assert_eq!(cause(&staged), Some(ReconstructCause::INCOMPATIBLE));
}

/// [behaviour] The skill result closes the saved read and advances a known clock.
#[test]
fn codex_skill_read_and_active_time_at_every_restart() {
    let mut rows = active_rows();
    rows.push(
        json!({"timestamp":at(35),"type":"response_item","payload":{
            "type":"function_call","name":"exec_command","call_id":"read",
            "arguments":json!({"cmd":"cat skills/paper-lantern/SKILL.md"}).to_string()
        }})
        .to_string(),
    );
    let open = rows.len();
    rows.push(
        json!({"timestamp":at(37),"type":"response_item","payload":{
            "type":"function_call_output","call_id":"read","output":"Fold a square."
        }})
        .to_string(),
    );

    let cold = active_item(parse(&rows).0.finish_view().0.clone());
    let skills = cold.activity_summary.unwrap().skills;
    assert_eq!(skills, ["paper-lantern"]);
    assert_eq!(cold.active_seconds, Some(24 * 60));
    for split in 1..=rows.len() {
        let (mut prefix, certificate) = parse(&rows[..split]);
        let staged = stage_reduction::<Codex>(&prefix, &certificate, &identity());
        let resume = |saved: &StagedFile| {
            let mut tail = loaded(saved);
            if split == open {
                assert!(!tail.skill_use.is_empty());
            }
            for row in &rows[split..] {
                apply_codex_line(&serde_json::from_str(row).unwrap(), &mut tail);
            }
            assert!(tail.skill_use.is_empty());
            assert!(tail.activity_skills.contains("paper-lantern"));
            let item = active_item(tail);
            assert_eq!(
                item.activity_summary.unwrap().skills,
                skills,
                "split {split}"
            );
            item.active_seconds
        };
        assert_eq!(resume(&staged), cold.active_seconds, "split {split}");
        if split == open {
            assert!(staged.pages.contains_key(&(Collection::SessionFacts, 8)));
            assert!(staged.pages.contains_key(&CLOCK));
            prefix.accumulator_for_test().codex_active = None;
            let skills_only = stage_reduction::<Codex>(&prefix, &certificate, &identity());
            assert_eq!(skills_only.head, staged.head);
            assert!(!skills_only.pages.contains_key(&CLOCK));
            assert_eq!(resume(&skills_only), None);
        }
    }
}

/// [behaviour] A saved position before the first prompt can resume with
/// counted requests and no clock, including across the next save.
#[test]
fn codex_revision_two_continues_with_unknown_active_time() {
    let rows = active_rows();
    let (mut prefix, certificate) = parse(&rows[..3]);
    prefix.accumulator_for_test().codex_active = None;
    let staged = stage_reduction::<Codex>(&prefix, &certificate, &identity());
    assert_eq!(staged.revision, 2);
    assert!(!staged.pages.contains_key(&CLOCK));
    let acc = prefix.finish_view().0;
    let mut tail = loaded(&staged);
    assert_eq!(tail.codex_active, None);
    assert_eq!(tail.counted_requests, acc.counted_requests);
    for row in &rows[3..] {
        apply_codex_line(&serde_json::from_str(row).unwrap(), &mut tail);
    }
    assert_eq!(tail.codex_active, None);
    let (_, report, scalars) = prefix.finish_view();
    let view = PreFinalization::new(&tail, report, scalars);
    let next = stage_full::<Codex>(&view, &certificate, &identity());
    assert!(!next.pages.contains_key(&CLOCK));
    let item = active_item(loaded(&next));
    assert_eq!(item.active_seconds, None);
    let cold = active_item(parse(&rows).0.finish_view().0.clone());
    assert_eq!(cold.active_seconds, Some(21 * 60));
    assert_eq!(item.context_request_count, cold.context_request_count);
    assert_eq!(item.context_size_counts, cold.context_size_counts);
}

/// [behaviour] Only the owned suffix contributes a first prompt and results.
#[test]
fn codex_fork_active_time_starts_with_its_own_prompt() {
    let mut rows = active_rows();
    rows.splice(..1, [
        json!({"timestamp":at(0),"type":"session_meta","payload":{"id":SESSION,
            "forked_from_id":"root","thread_source":"subagent","history_mode":"paginated",
            "subagent_history_start_ordinal":3}}).to_string(),
        event(0, json!({"type":"user_message","message":"parent"})),
        json!({"timestamp":at(30),"type":"response_item","payload":{"type":"function_call_output"}}).to_string(),
    ]);
    for (ordinal, row) in rows.iter_mut().enumerate() {
        let mut value: serde_json::Value = serde_json::from_str(row).unwrap();
        value["ordinal"] = json!(ordinal);
        *row = value.to_string();
    }
    let (full, _) = parse(&rows);
    assert_eq!(
        active_item(full.finish_view().0.clone()).active_seconds,
        Some(21 * 60)
    );
}

/// [behaviour] Missing start, incomplete time and mixed request evidence
/// each withhold the duration.
#[test]
fn codex_active_time_needs_the_complete_stream() {
    let (full, _) = parse(&active_rows());
    let copy = full.finish_view().0.clone().into_items(
        Path::new("copy.jsonl"),
        &at(400),
        "fp".into(),
        None,
    );
    assert_eq!(copy[0].active_seconds, None);
    let mut missing = active_rows();
    missing.remove(3);
    let mut untimed = active_rows();
    untimed[6] =
        json!({"type":"response_item","payload":{"type":"function_call_output"}}).to_string();
    let mut mixed = active_rows();
    mixed.push(mixed.last().unwrap().clone());
    let mut late = active_rows();
    late.insert(
        0,
        event(0, json!({"type":"user_message","message":"earlier"})),
    );
    let mut fork = active_rows();
    fork[0] = json!({"timestamp":at(0),"type":"session_meta","payload":{
        "id":SESSION,"forked_from_id":"parent"}})
    .to_string();
    for rows in [missing, untimed, mixed, late, fork] {
        assert_eq!(
            active_item(parse(&rows).0.finish_view().0.clone()).active_seconds,
            None
        );
    }
}

/// [money] Restore a native turn in progress. The saved slots and authority
/// counters must still admit the exact same pairs and reject a restatement.
#[test]
fn native_context_counts_survive_page_restore() {
    let record = |n: usize| {
        let mut usage = tokens(1);
        usage["cached_input_tokens"] = json!(40);
        let mut total = tokens(n);
        total["cached_input_tokens"] = json!(40 * n);
        json!({"timestamp":at(n),"type":"token_usage_record","payload":{
            "thread_id":SESSION,"turn_id":"t","response_id":format!("r{n}"),
            "usage":usage,"thread_token_usage":total}})
    };
    let mut rows = vec![
        header(),
        event(0, json!({"type":"task_started","turn_id":"t"})),
        json!({"timestamp":at(0),"type":"turn_context","payload":{"turn_id":"t","model":"gpt-5"}})
            .to_string(),
    ];
    rows.extend((1..=300).map(|n| record(n).to_string()));
    let restore = |lines: &[String]| {
        let (reduction, certificate) = parse(lines);
        loaded(&stage_reduction::<Codex>(
            &reduction,
            &certificate,
            &identity(),
        ))
    };
    let item = |acc: SnapshotAccumulator| {
        acc.into_items(owned_rollout(), &at(400), "fp".into(), None)
            .remove(0)
    };
    let mut tail = restore(&rows);
    let next = record(301);
    crate::snapshots::apply_codex_line(&next, &mut tail);
    rows.push(next.to_string());
    let full = item(parse(&rows).0.finish_view().0.clone());
    let member = json!(&full.context_size_counts);
    assert_eq!(member["bust_requests"], 0);
    assert_eq!(
        member["cells"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cell| cell["requests"].as_u64().unwrap())
            .sum::<u64>(),
        301
    );
    for actual in [item(tail), item(restore(&rows))] {
        assert_eq!(actual.context_size_counts, full.context_size_counts);
        assert_eq!(actual.cache_observations, full.cache_observations);
    }
    rows.push(next.to_string());
    assert!(item(restore(&rows)).context_size_counts.is_none());
}

/// [regress] A stop closes the turn, but only a request can start a new pause.
#[test]
fn stopped_turns_preserve_cache_order_and_pause_across_restart() {
    let start = |minute, id: &str| event(minute, json!({"type":"task_started","turn_id":id}));
    let request = |minute, id: &str, number: usize, read: u64, total_read: u64| {
        let mut usage = tokens(1000);
        usage["cached_input_tokens"] = json!(read);
        let mut total = tokens(1000 * number);
        total["cached_input_tokens"] = json!(total_read);
        json!({"timestamp":at(minute),"type":"token_usage_record","payload":{
            "turn_id":id,"thread_id":SESSION,"response_id":format!("resp-{id}"),
            "usage":usage,"thread_token_usage":total}})
    };
    let item = |acc: SnapshotAccumulator| {
        acc.into_items(owned_rollout(), &at(150), "fp".into(), None)
            .remove(0)
    };
    for (completed, sent, pause) in [
        (false, true, Some(600)),
        (true, false, Some(7200)),
        (false, false, None),
    ] {
        let first = if completed { "prior" } else { "stop" };
        let mut rows = vec![
            header(),
            start(0, first),
            json!({"timestamp":at(0),"type":"turn_context","payload":{"turn_id":first,"model":"gpt-5"}}).to_string(),
        ];
        let warm = completed || sent;
        if warm {
            rows.push(request(0, first, 1, 90_000, 90_000).to_string());
        }
        if completed {
            rows.push(event(0, json!({"type":"task_complete","turn_id":"prior"})));
            rows.push(start(120, "stop"));
        }
        let stop = if completed { 120 } else { 1 };
        rows.push(event(stop, json!({"type":"turn_aborted","turn_id":"stop"})));
        let (reduction, certificate) = parse(&rows);
        let mut restored = loaded(&stage_reduction::<Codex>(
            &reduction,
            &certificate,
            &identity(),
        ));
        let next = if completed { stop } else { stop + 10 };
        let count = if warm { 2 } else { 1 };
        let cold = request(next, "next", count, 0, if warm { 90_000 } else { 0 });
        for line in [start(next, "next"), cold.to_string()] {
            apply_codex_line(&serde_json::from_str(&line).unwrap(), &mut restored);
            rows.push(line);
        }
        let full = item(parse(&rows).0.finish_view().0.clone());
        let tail = item(restored);
        assert_eq!(tail.cache_observations, full.cache_observations);
        assert_eq!(tail.context_size_counts, full.context_size_counts);
        assert_eq!(tail.session_account_evidence, full.session_account_evidence);
        for actual in [&full, &tail] {
            assert_eq!(actual.request_count, count as u64);
            assert_eq!(actual.input_tokens, 100_000 * count as u64);
            assert_eq!(actual.cache_read_tokens, if warm { 90_000 } else { 0 });
        }
        let operations = &full.cache_observations.as_ref().unwrap().operations;
        let [cache_observations::Operation::Upsert { observation }] = operations.as_slice() else {
            panic!("expected one cold request");
        };
        assert_eq!(observation.ordering_confidence, "sequential");
        assert_eq!(observation.idle_seconds, pause);
        assert_eq!(
            observation.observation_kind,
            if warm {
                "unexpected_loss"
            } else {
                "cold_start"
            }
        );
        assert_eq!(
            json!(full.context_size_counts)["bust_requests"],
            u64::from(warm)
        );
    }
}

#[test]
fn a_wait_after_restart_receives_the_running_cells_skill_output() {
    let (mut reduction, certificate) = parse(&lines(1));
    let acc = reduction.accumulator_for_test();
    acc.codex_skill_item(
        &json!({"type":"custom_tool_call","name":"exec","call_id":"start",
        "input":"await tools.exec_command({cmd:'cat skills/paper-lantern/SKILL.md'})"}),
    );
    acc.codex_skill_item(&json!({"type":"custom_tool_call_output","call_id":"start",
        "output":"Script running with cell ID 41\nOutput:"}));
    let staged = stage_reduction::<Codex>(&reduction, &certificate, &identity());
    assert!(staged.pages.contains_key(&(Collection::SessionFacts, 8)));
    let mut acc = loaded(&staged);
    acc.codex_skill_item(
        &json!({"type":"function_call","name":"wait","call_id":"later",
        "arguments":json!({"cell_id":41}).to_string()}),
    );
    acc.codex_skill_item(&json!({"type":"function_call_output","call_id":"later",
        "output":[{"type":"text","text":"Script completed\nOutput:"},
            {"type":"text","text":"Fold a square."}]}));
    assert!(acc.skill_use.is_empty());
    assert!(acc.activity_skills.contains("paper-lantern"));
}
