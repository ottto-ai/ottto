//! Retained Claude response records (R1a): realistic per-response charge, the
//! per-step visit walk of a long tool-heavy session, and byte parity between a
//! retained-then-tailed read and an independent full read.
//! No fixture content comes from a provider account.
use crate::snapshots::*;
use crate::transcript_acquisition::{FullReason, ReadMode, Scope};
use crate::transcript_cache::Retained;
use std::fs::OpenOptions;
use std::io::Write;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

const NOW: &str = "2026-10-07T12:00:00Z";
const SESSION: &str = "5e551011-0000-4000-8000-00000000a1a1";
const MODEL: &str = "claude-fable-5-1";
const SHELL: &str = "Bash";
const CHROME: [&str; 3] = [
    "mcp__claude-in-chrome__computer",
    "mcp__claude-in-chrome__navigate",
    "mcp__claude-in-chrome__read_page",
];
static NEXT: AtomicU64 = AtomicU64::new(0);

fn unique_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "ottto-r1a-{label}-{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT.fetch_add(1, AtomicOrdering::Relaxed)
    ))
}

struct TempJsonl {
    dir: PathBuf,
    path: PathBuf,
}
impl TempJsonl {
    fn new(label: &str) -> Self {
        let dir = unique_dir(label);
        let root = dir.join("home/.claude/projects");
        fs::create_dir_all(&root).unwrap();
        let path = root.join(format!("{SESSION}.jsonl"));
        Self { dir, path }
    }
    fn append(&self, rows: &[Value]) {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .unwrap();
        for row in rows {
            serde_json::to_writer(&mut file, row).unwrap();
            file.write_all(b"\n").unwrap();
        }
    }
}
impl Drop for TempJsonl {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// `2026-10-06T..` with millisecond precision; `seconds` stays within the day.
fn at(seconds: u64, millis: u64) -> String {
    format!(
        "2026-10-06T{:02}:{:02}:{:02}.{millis:03}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn envelope(kind: &str, uuid: String, timestamp: String) -> Value {
    json!({
        "parentUuid": null,
        "isSidechain": false,
        "userType": "external",
        "cwd": "/work/r1a-fixture",
        "sessionId": SESSION,
        "version": "2.1.40",
        "gitBranch": "main",
        "type": kind,
        "uuid": uuid,
        "timestamp": timestamp,
    })
}

/// One Claude Code turn as current writers persist it: the user row that
/// prompted it, then one assistant row per content block (thinking, text, one
/// row per tool use) sharing the response ids, each with cumulative usage and
/// the usage-level selectors. Every tenth response is written Fable style: the
/// terminal block first, then the earlier partial blocks. Every tenth response
/// (another one) adds a selector only on its terminal block.
fn realistic_turn(index: usize, tools: &[&str]) -> Vec<Value> {
    let base = 20 * index as u64;
    let mut user = envelope("user", format!("u{index:07}"), at(base, 0));
    user["message"] = if index == 0 {
        json!({"role": "user", "content": "Check the compact record fixture."})
    } else {
        json!({"role": "user", "content": [{
            "type": "tool_result",
            "tool_use_id": format!("toolu_01{:08}00", index - 1),
            "content": "ok",
        }]})
    };
    let request_id = format!("req_011CU{index:019}");
    let message_id = format!("msg_01R1A{index:019}");
    let assistant = |block: usize, offset_millis: u64, content: Value, output: u64, late: bool| {
        let mut row = envelope(
            "assistant",
            format!("a{index:07}-{block}"),
            at(base + 1 + offset_millis / 1000, offset_millis % 1000),
        );
        row["requestId"] = json!(request_id);
        row["effort"] = json!("high");
        let mut usage = json!({
            "input_tokens": 4,
            "cache_creation_input_tokens": 300 + index as u64,
            "cache_read_input_tokens": 40_000 + 120 * index as u64,
            "cache_creation": {
                "ephemeral_5m_input_tokens": 0,
                "ephemeral_1h_input_tokens": 300 + index as u64,
            },
            "output_tokens": output,
            "service_tier": "standard",
            "speed": "standard",
        });
        if late {
            usage["inference_geo"] = json!("us");
        }
        row["message"] = json!({
            "id": message_id,
            "type": "message",
            "role": "assistant",
            "model": MODEL,
            "content": [content],
            "stop_reason": null,
            "stop_sequence": null,
            "usage": usage,
        });
        row
    };
    let late_selector = index % 10 == 3;
    let mut blocks = vec![
        assistant(
            0,
            0,
            json!({"type": "thinking", "thinking": "Plan the next step.", "signature": "c2ln"}),
            6,
            false,
        ),
        assistant(
            1,
            900,
            json!({"type": "text", "text": "Running the next check."}),
            6,
            false,
        ),
    ];
    for (tool_index, tool) in tools.iter().enumerate() {
        blocks.push(assistant(
            2 + tool_index,
            1800 + 700 * tool_index as u64,
            json!({
                "type": "tool_use",
                "id": format!("toolu_01{index:08}{tool_index:02}"),
                "name": tool,
                "input": {"command": "true"},
            }),
            120 + tool_index as u64,
            late_selector && tool_index + 1 == tools.len(),
        ));
    }
    if index % 10 == 7 {
        blocks.rotate_right(1);
    }
    let mut rows = vec![user];
    rows.extend(blocks);
    rows
}

fn title_rows() -> Vec<Value> {
    vec![
        json!({"type": "summary", "sessionId": SESSION, "summary": "Compact Claude records", "leafUuid": "u0000000"}),
        json!({"type": "ai-title", "sessionId": SESSION, "aiTitle": "R1a realistic fixture"}),
    ]
}

fn realistic_rows(responses: Range<usize>, tools: &[&str]) -> Vec<Value> {
    let mut rows = if responses.start == 0 {
        title_rows()
    } else {
        Vec::new()
    };
    for index in responses {
        rows.extend(realistic_turn(index, tools));
    }
    rows
}

fn native_parser(path: &Path) -> (OwnedJsonlParser, String) {
    let mut file = File::open(path).unwrap();
    let expected = opened_object_identity(SnapshotSource::ClaudeCode, &mut file).unwrap();
    let parser = OwnedJsonlParser::new(
        file,
        path,
        SnapshotSource::ClaudeCode,
        apply_claude_code_line,
        Some(&CodexTitleMetadata::default()),
    )
    .unwrap();
    (parser, expected)
}

/// One native acquisition: reuse `old` if the reader accepts it, read to EOF,
/// keep a copy of the sealed reduction (as a stored head would), then finish
/// natively.
pub(in crate::snapshots) fn acquire_items(
    path: &Path,
    old: Option<Retained<sampled_jsonl::CachedJsonlReduction>>,
    now: u64,
) -> (
    Option<Retained<sampled_jsonl::CachedJsonlReduction>>,
    ReadMode,
    Vec<SnapshotItem>,
) {
    let scope = Scope("r1a-native".into());
    let (mut parser, expected) = native_parser(path);
    let mode = parser
        .prepare_acquisition(old.map(Box::new), &scope, now)
        .unwrap();
    while !parser.step().unwrap() {}
    let acquisition = parser.retain_reduction(&scope, now).unwrap().unwrap();
    let retained = (!acquisition.unsealed).then(|| Retained {
        checkpoint: acquisition.checkpoint,
        state: parser.durable_test_reduction_copy(),
    });
    let parsed = parser
        .finish(
            &expected,
            path,
            NOW,
            "native-fixture".into(),
            Some(&CodexTitleMetadata::default()),
            Some(&ClaudeTitleMetadata::default()),
            None,
        )
        .unwrap();
    (retained, mode, parsed.snapshots)
}

fn acquire(
    path: &Path,
    old: Option<Retained<sampled_jsonl::CachedJsonlReduction>>,
    now: u64,
) -> (
    Option<Retained<sampled_jsonl::CachedJsonlReduction>>,
    ReadMode,
    Value,
) {
    let (retained, mode, mut items) = acquire_items(path, old, now);
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        &mut items,
        SnapshotUploadPolicy::default(),
    );
    (retained, mode, serde_json::to_value(items).unwrap())
}

fn oracle(path: &Path) -> Value {
    let mut items = parse_claude_code_jsonl_file(path, NOW, "native-fixture".into()).unwrap();
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        &mut items,
        SnapshotUploadPolicy::default(),
    );
    serde_json::to_value(items).unwrap()
}

/// Retain after every row boundary, tail the rest, and require the tailed
/// output to equal an independent full read of the whole file.
fn assert_every_split_tails_with_full_parity(label: &str, rows: &[Value]) {
    if !crate::heap_layout_bound::layout_supported() {
        return;
    }
    for split in 1..rows.len() {
        let file = TempJsonl::new(label);
        file.append(&rows[..split]);
        let (retained, mode, _) = acquire(&file.path, None, 100);
        assert_eq!(mode, ReadMode::Full(FullReason::StateMissing));
        assert!(
            retained.is_some(),
            "{label}: the prefix through row {split} was not retained"
        );
        file.append(&rows[split..]);
        let (_, mode, tailed) = acquire(&file.path, retained, 101);
        assert_eq!(mode, ReadMode::Tail, "{label}: split {split}");
        assert_eq!(tailed, oracle(&file.path), "{label}: split {split}");
    }
}

fn full_item(rows: &[Value]) -> SnapshotItem {
    let file = TempJsonl::new("full-item");
    file.append(rows);
    parse_claude_code_jsonl_file(&file.path, NOW, "fp".into())
        .unwrap()
        .into_iter()
        .next()
        .expect("snapshot")
}

/// [behaviour] Claude compactions use the precomputed flag and the latest
/// counted reply's timestamp to label breaks.
#[test]
fn claude_compaction_boundary_triggers() {
    use ClaudeCompactionTrigger::{Auto, Idle, Manual};

    // The boundary is at minute 70. Requests are listed in transcript order.
    let cases = [
        ("auto", true, &[0][..], Idle, "idle"),
        ("manual", true, &[0], Idle, "idle"),
        ("auto", false, &[0], Auto, "auto"),
        ("manual", false, &[0], Manual, "manual_after_break"),
        ("manual", false, &[10], Manual, "manual_after_break"),
        ("manual", false, &[11], Manual, "manual"),
        ("manual", false, &[], Manual, "manual"),
        ("manual", false, &[60, 0], Manual, "manual"),
    ];
    for (raw_trigger, precomputed, minutes, observed, expected) in cases {
        let mut rows = minutes
            .iter()
            .copied()
            .chain([71])
            .enumerate()
            .map(|(index, minute)| {
                json!({
                    "type": "assistant", "sessionId": SESSION,
                    "timestamp": at(minute * 60, 0), "requestId": format!("req_{index}"),
                    "message": {"id": format!("msg_{index}"), "model": MODEL, "role": "assistant",
                        "usage": {"input_tokens": 12 + index, "output_tokens": 7}},
                })
            })
            .collect::<Vec<_>>();
        let mut boundary = json!({
            "type": "system", "subtype": "compact_boundary", "sessionId": SESSION,
            "timestamp": at(70 * 60, 0), "compactMetadata": {"trigger": raw_trigger},
        });
        if precomputed {
            boundary["compactMetadata"]["precomputed"] = json!(true);
        }
        rows.insert(minutes.len(), boundary);
        let item = full_item(&rows);
        let boundaries = &item.claude_context_curve_boundaries;
        assert_eq!(boundaries.len(), 1);
        assert_eq!(boundaries[0].trigger, Some(observed));
        let (events, _, _) = compaction_events::claude_compaction_events(
            boundaries,
            &Default::default(),
            item.claude_usage_occurrences.values(),
        );
        assert_eq!(events[0].trigger.as_deref(), Some(expected), "{minutes:?}");
        assert_eq!(
            events[0].before,
            minutes.len().checked_sub(1).map(|i| 12 + i as u64)
        );
    }
}

fn speed_record(timestamp: Option<&str>, top_level: bool) -> Value {
    let mut usage = json!({"input_tokens": 12, "output_tokens": 7, "cache_read_input_tokens": 40});
    let mut row = json!({
        "type": "assistant",
        "sessionId": SESSION,
        "requestId": "req_sources",
        "message": {"id": "msg_sources", "model": MODEL, "role": "assistant"},
    });
    if top_level {
        row["speed"] = json!("standard");
    } else {
        usage["speed"] = json!("standard");
    }
    row["message"]["usage"] = usage;
    if let Some(timestamp) = timestamp {
        row["timestamp"] = json!(timestamp);
    }
    row
}

/// Records with equal selector context but different sources,
/// where a record equal to its physical predecessor sorts last by provider
/// time. A "same as previous" dedupe would change the uploaded source.
#[test]
fn claude_equal_context_differing_sources_keep_parity_at_every_split() {
    let user = json!({"type": "user", "sessionId": SESSION, "timestamp": "2026-10-06T10:00:00Z", "message": {"role": "user", "content": "work"}});
    // Provider order r2, r1, r3: the terminal source is r3's top-level `speed`.
    let stamped = vec![
        user.clone(),
        speed_record(Some("2026-10-06T10:00:02Z"), false),
        speed_record(Some("2026-10-06T10:00:01Z"), true),
        speed_record(Some("2026-10-06T10:00:03Z"), true),
    ];
    // One unstamped record keeps physical order: the terminal source is r3's.
    let unstamped = vec![
        user,
        speed_record(Some("2026-10-06T10:00:02Z"), true),
        speed_record(Some("2026-10-06T10:00:01Z"), false),
        speed_record(None, false),
    ];
    for (label, rows, source) in [
        ("sources-stamped", &stamped, "speed"),
        ("sources-unstamped", &unstamped, "message.usage.speed"),
    ] {
        let item = full_item(rows);
        assert_eq!(item.request_count, 1, "{label}");
        let usage = &item.model_usage[0];
        assert_eq!(
            usage.selector_context.get("speed_mode").map(String::as_str),
            Some("standard"),
            "{label}"
        );
        assert_eq!(
            usage.selector_sources.get("speed_mode").map(String::as_str),
            Some(source),
            "{label}"
        );
        assert_every_split_tails_with_full_parity(label, rows);
    }
}

/// The Fable out-of-order writer and a late selector on a progressive
/// response (fixtures of the existing native parse tests) stay exact when the
/// response spans the retained boundary.
#[test]
fn claude_out_of_order_and_late_selector_responses_keep_parity_at_every_split() {
    let out_of_order: Vec<Value> = [
        r#"{"timestamp":"2026-09-11T08:31:20Z","sessionId":"claude-progressive-order","type":"user","message":{"role":"user","content":"work"}}"#,
        r#"{"timestamp":"2026-09-11T08:31:22.985Z","sessionId":"claude-progressive-order","type":"assistant","requestId":"req_progressive_order","speed":"standard","message":{"id":"msg_progressive_order","model":"claude-fable-5-1","usage":{"input_tokens":32,"output_tokens":1026,"cache_read_input_tokens":960010,"cache_creation":{"ephemeral_1h_input_tokens":6006}}}}"#,
        r#"{"timestamp":"2026-09-11T08:31:29.473Z","sessionId":"claude-progressive-order","type":"assistant","requestId":"req_progressive_order","speed":"standard","message":{"id":"msg_progressive_order","model":"claude-fable-5-1","usage":{"input_tokens":32,"output_tokens":1026,"cache_read_input_tokens":960010,"cache_creation":{"ephemeral_1h_input_tokens":6006}}}}"#,
        r#"{"timestamp":"2026-09-11T08:31:22.985Z","sessionId":"claude-progressive-order","type":"assistant","requestId":"req_progressive_order","message":{"id":"msg_progressive_order","model":"claude-fable-5-1","usage":{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_1h_input_tokens":6006}}}}"#,
        r#"{"timestamp":"2026-09-11T08:31:29.473Z","sessionId":"claude-progressive-order","type":"assistant","requestId":"req_progressive_order","message":{"id":"msg_progressive_order","model":"claude-fable-5-1","usage":{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_1h_input_tokens":6006}}}}"#,
    ]
    .iter()
    .map(|row| serde_json::from_str(row).unwrap())
    .collect();
    let late_selector: Vec<Value> = [
        r#"{"timestamp":"2026-08-02T09:00:00Z","type":"user","sessionId":"11111111-2222-3333-4444-555555555555","isSidechain":true,"message":{"role":"user","content":"work"}}"#,
        r#"{"timestamp":"2026-08-02T09:00:01Z","type":"assistant","sessionId":"11111111-2222-3333-4444-555555555555","isSidechain":true,"requestId":"req_progress","message":{"id":"msg_progress","model":"claude-opus-4-8","usage":{"input_tokens":10,"output_tokens":2,"cache_read_input_tokens":30}}}"#,
        r#"{"timestamp":"2026-08-02T09:00:02Z","type":"assistant","sessionId":"11111111-2222-3333-4444-555555555555","isSidechain":true,"requestId":"req_progress","speed":"standard","message":{"id":"msg_progress","model":"claude-opus-4-8","usage":{"input_tokens":10,"output_tokens":19,"cache_read_input_tokens":30}}}"#,
    ]
    .iter()
    .map(|row| serde_json::from_str(row).unwrap())
    .collect();
    let item = full_item(&out_of_order);
    assert_eq!((item.output_tokens, item.request_count), (1_026, 1));
    assert_eq!(
        item.model_usage[0]
            .selector_context
            .get("context_bucket")
            .map(String::as_str),
        Some("long")
    );
    let item = full_item(&late_selector);
    assert_eq!((item.output_tokens, item.request_count), (19, 1));
    assert_eq!(
        item.model_usage[0]
            .selector_sources
            .get("speed_mode")
            .map(String::as_str),
        Some("speed")
    );
    assert_every_split_tails_with_full_parity("out-of-order", &out_of_order);
    assert_every_split_tails_with_full_parity("late-selector", &late_selector);
}

/// Titles, the first prompt, tool uses, Fable replays and a late selector in a
/// short realistic session: every retained boundary tails to the full output.
#[test]
fn claude_realistic_session_keeps_parity_at_every_split() {
    let rows = realistic_rows(0..9, &[SHELL, CHROME[1]]);
    let item = full_item(&rows);
    assert_eq!(item.request_count, 9);
    assert!(item.session_display_name.is_some());
    assert!(item.session_start.is_some());
    assert!(item
        .tool_usage
        .as_ref()
        .is_some_and(|tools| tools.len() >= 2));
    let sources = &item.model_usage[0].selector_sources;
    assert!(sources.contains_key("service_tier") && sources.contains_key("speed_mode"));
    assert_every_split_tails_with_full_parity("realistic", &rows);
}

fn selector(fields: &[(&str, &str, &str)]) -> SelectorCapture {
    let mut selector = SelectorCapture::default();
    for (field, value, source) in fields {
        selector.insert(field, (*value).to_string(), source);
    }
    selector
}

/// Every retained record decodes to exactly the record the unchanged merge
/// consumed before compaction, across each redundancy the encoding drops:
/// request-slot strings (consistent or not), text shared with the first
/// record, `\u{1f}` inside ids, empty strings, observed and default costs,
/// interned and overflowed selectors with equal context but different
/// sources, malformed or equal timestamps and tool-use maps.
#[test]
fn claude_compact_records_decode_exactly() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let text = |options: &[Option<&str>], pick: usize| options[pick].map(str::to_string);
    let models = [None, Some(MODEL), Some("claude-opus-4-8"), Some("")];
    let efforts = [None, Some("high"), Some("low")];
    let request_ids = [None, Some("req_a"), Some("req\u{1f}b"), Some("")];
    let timestamps = [
        None,
        Some("2026-10-06T10:00:01Z"),
        Some("2026-10-06T10:00:01.000Z"),
        Some("not a time"),
        Some("2026-10-06T10:00:00Z"),
    ];
    let pool = [
        SelectorCapture::default(),
        selector(&[("speed_mode", "standard", "speed")]),
        selector(&[("speed_mode", "standard", "message.usage.speed")]),
        selector(&[
            ("service_tier", "standard", "message.usage.service_tier"),
            ("speed_mode", "fast", "speed"),
        ]),
    ];
    let mut table = ClaudeSelectorTable::default();
    // Leave two free slots so later distinct selectors overflow inline.
    for filler in 0..62 {
        let filler = selector(&[("region_mode", format!("r{filler}").as_str(), "region")]);
        assert!(matches!(
            table.intern(filler),
            CompactClaudeSelector::Interned(_)
        ));
    }
    let mut inline = 0;
    for response in 0..400 {
        let mut expected = Vec::new();
        let mut observation: Option<ClaudeResponseObservation> = None;
        for physical_sequence in 0..1 + next(6) {
            let model = text(&models, next(models.len()));
            let reasoning_effort = text(&efforts, next(efforts.len()));
            let request_id = text(&request_ids, next(request_ids.len()));
            let timestamp = text(&timestamps, next(timestamps.len()));
            let mut usage = UsageTotals {
                input_tokens: next(50) as u64,
                output_tokens: next(500) as u64,
                cache_read_tokens: next(90_000) as u64,
                cache_creation_1h_tokens: next(3) as u64,
                request_count: 1,
                ..UsageTotals::default()
            };
            if next(5) == 0 {
                usage.costs = UsageCosts {
                    observed: true,
                    reported: next(2) == 0,
                    total: Some(next(1_000) as u128),
                    ..UsageCosts::default()
                };
            }
            let token = |value: usize| (value % 3 != 0).then_some(value as u64);
            let mut cache_slot = RequestSlot {
                request_ref: request_id.clone().unwrap_or_default(),
                occurred_at: timestamp.clone().unwrap_or_default(),
                model: model.clone(),
                effort: reasoning_effort.clone(),
                prompt_tokens: token(next(900)),
                cache_read_tokens: token(next(900)),
                cache_creation_tokens: token(next(900)),
                uncached_tokens: token(next(900)),
                output_tokens: token(next(900)),
            };
            match next(8) {
                0 => cache_slot.request_ref = "req_elsewhere".into(),
                1 => cache_slot.model = None,
                _ => {}
            }
            let selector = if next(9) == 0 {
                selector(&[("region_mode", format!("late{response}").as_str(), "region")])
            } else {
                pool[next(pool.len())].clone()
            };
            let tool_uses = (0..next(3))
                .map(|tool| {
                    (
                        format!("toolu_{response}_{tool}"),
                        format!("Tool{}", next(2)),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let computed_effective_input_context = (next(2) == 0).then_some(next(99_999) as u64);
            expected.push(ClaudeResponseRecord {
                cache_slot: cache_slot.clone(),
                physical_sequence: physical_sequence as u64,
                usage: usage.clone(),
                model: model.clone(),
                selector: selector.clone(),
                reasoning_effort: reasoning_effort.clone(),
                request_id: request_id.clone(),
                timestamp: timestamp.clone(),
                computed_effective_input_context,
                tool_uses: tool_uses.clone(),
            });
            let interned = table.intern(selector);
            inline += usize::from(matches!(interned, CompactClaudeSelector::Inline(_)));
            match observation.as_mut() {
                None => {
                    observation = Some(ClaudeResponseObservation::new(
                        response as u64,
                        usage,
                        model,
                        interned,
                        reasoning_effort,
                        request_id,
                        timestamp,
                        None,
                        computed_effective_input_context,
                        tool_uses,
                        cache_slot,
                    ));
                }
                Some(observation) => observation.push(
                    usage,
                    model,
                    interned,
                    reasoning_effort,
                    request_id,
                    timestamp,
                    computed_effective_input_context,
                    tool_uses,
                    cache_slot,
                ),
            }
        }
        let observation = observation.expect("at least one record");
        let decoded = sources::claude::response_records::decode_records(
            observation.records.into_vec(),
            &table,
        );
        assert_eq!(decoded, Some(expected), "response {response}");
    }
    assert!(inline > 0, "no selector overflowed the interned table");
}
