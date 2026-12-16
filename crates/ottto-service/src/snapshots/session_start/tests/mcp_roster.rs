use super::*;
use crate::durable_tail_codec::{Dec, Durable, Enc};
use serde_json::json;

fn new_state() -> SessionStartState {
    let mut state = SessionStartState::default();
    state.enable_mcp_roster();
    state
}

fn attach(state: &mut SessionStartState, responses: u64, attachment: Value) {
    state.observe_claude_line(
        &json!({"type":"attachment", "attachment":attachment}),
        responses,
        None,
    );
}

fn deferred(state: &mut SessionStartState, responses: u64, names: &[&str]) {
    attach(
        state,
        responses,
        json!({"type":"deferred_tools_delta", "addedNames": names,
            "removedNames": ["mcp__docs__lookup"]}),
    );
}

fn round_trip(state: &SessionStartState) -> SessionStartState {
    let head = Enc::count_write(usize::MAX, |e| state.put(e)).unwrap();
    let mut restored = SessionStartState::take(&mut Dec::new(&head)).unwrap();
    assert!(!restored.has_mcp_roster());
    if state.has_opening_fact() {
        let settings = Enc::count_write(usize::MAX, |e| state.put_opening_fact(e)).unwrap();
        restored
            .take_opening_fact(&mut Dec::new(&settings), state.has_mcp_schemas())
            .unwrap();
    }
    if state.has_codex_prelude() {
        let bytes = Enc::count_write(usize::MAX, |e| state.put_codex_prelude_fact(e)).unwrap();
        restored
            .take_codex_prelude_fact(&mut Dec::new(&bytes))
            .unwrap();
    }
    if state.has_mcp_roster() {
        let fact = state.mcp_roster_fact();
        let version = fact.version();
        let bytes = Enc::count_write(usize::MAX, |e| state.put_mcp_roster(e, fact)).unwrap();
        let mut decoder = Dec::new(&bytes);
        restored.take_mcp_roster(&mut decoder, version).unwrap();
        decoder.finish().unwrap();
        restored.validate_restored_mcp_full_tokens();
    }
    restored
}

fn closing_request() -> Value {
    json!({"type":"api-request", "shapeHash":"opening", "tail":["system"]})
}

fn opening_shape(tools: Vec<Value>) -> Value {
    json!({"type":"api-request-shape", "shapeHash":"opening", "shape":{"tools":tools}})
}

fn observe_system(state: &mut SessionStartState, system: &str) {
    state.observe_claude_line(
        &json!({"type":"api-request-blob","hash":"system","message":{
            "role":"system","content":[{"type":"text","text":system}]
        }}),
        0,
        None,
    );
}

fn finish(state: SessionStartState, fresh: bool, codex: bool, names: bool) -> Value {
    let method = if codex {
        CODEX_PARTS_METHOD
    } else {
        "claude_wire_v1"
    };
    let mut start = state
        .finish(fresh, None, method, None, None, None)
        .unwrap_or_default();
    start.apply_mcp_upload_policy(names);
    serde_json::to_value(start).unwrap()
}

fn named<'a>(wire: &'a Value, name: &str) -> &'a Value {
    wire["start_mcp_servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["server"] == name)
        .unwrap()
}

/// [regress] The in-full subset and the advertised roster survive a restart
/// independently. Definition bytes are counted once and the instruction
/// attachment is the rendered section minus its preamble and separators.
#[test]
fn mixed_claude_request_keeps_full_deferred_instructions_and_late_after_restart() {
    let mut state = new_state();
    let full = json!({"name":"mcp__claude_ai_Slack__lookup","description":"Kōrero 🔎"});
    let second = json!({"name":"mcp__docs__lookup"});
    let slack = "## claude.ai Slack\nUse the search tool.";
    let unmatched = "## Calendar\nUse the list tool.";
    deferred(
        &mut state,
        0,
        &["mcp__claude_ai_Slack__lookup", "mcp__docs__fetch"],
    );
    attach(
        &mut state,
        0,
        json!({"type":"mcp_instructions_delta",
        "addedNames":["claude.ai Slack","Calendar"], "addedBlocks":[slack,unmatched]}),
    );
    attach(
        &mut state,
        0,
        json!({"type":"mcp_instructions_delta",
        "addedNames":["claude.ai Slack"], "addedBlocks":[slack]}),
    );
    state.observe_claude_line(
        &opening_shape(vec![
            full.clone(),
            second.clone(),
            json!({"name":"mcp__docs__fetch","defer_loading":true}),
        ]),
        0,
        None,
    );
    state = round_trip(&state);
    let rendered = format!("# MCP Server Instructions\nPreamble.\n\n{slack}\n\n{unmatched}");
    observe_system(&mut state, &rendered);
    state.observe_claude_line(&closing_request(), 0, None);
    deferred(&mut state, 5, &["mcp__late__list", "mcp__docs__lookup"]);
    state = round_trip(&state);
    deferred(&mut state, 5, &["mcp__late__list", "mcp__late__new"]);
    let wire = finish(state, true, false, true);
    assert_eq!(wire["start_mcp_servers_method"], "mcp_servers_v1");
    assert_eq!(
        wire["start_chars_mcp_schemas"],
        json_units(&full) + json_units(&second)
    );
    assert_eq!(wire["start_chars_mcp_instructions"], units(&rendered));
    assert_eq!(
        named(&wire, "claude_ai_Slack"),
        &json!({"server":"claude_ai_Slack",
        "full_count":1,"full_chars":json_units(&full),"deferred_count":0,"deferred_chars":0,
        "instructions_chars":units(slack)})
    );
    assert_eq!(
        named(&wire, "Calendar")["instructions_chars"],
        units(unmatched)
    );
    assert_eq!(named(&wire, "docs")["full_chars"], json_units(&second));
    assert_eq!(named(&wire, "docs")["deferred_count"], 1);
    assert_eq!(
        named(&wire, "docs")["deferred_chars"],
        units("mcp__docs__fetch")
    );
    assert_eq!(named(&wire, "late")["late_count"], 2);
}

fn observe_blob(state: &mut SessionStartState, hash: &str, role: &str, item: Value) {
    state.observe_claude_line(
        &json!({"type":"api-request-blob", "hash":hash,
            "message":{"role":role, "content":[item]}}),
        0,
        None,
    );
}

fn image_request() -> Value {
    json!({"type":"api-request", "shapeHash":"opening", "tail":["opaque"]})
}

fn image_opening() -> SessionStartState {
    let mut state = new_state();
    state.observe_claude_line(
        &opening_shape(vec![json!({"name":"mcp__docs__search"})]),
        0,
        None,
    );
    observe_blob(&mut state, "opaque", "user", json!({"type":"image"}));
    state
}

fn assert_full_fields_absent(wire: &Value) {
    for row in wire["start_mcp_servers"].as_array().unwrap() {
        assert!(row.get("full_count").is_none(), "{wire}");
        assert!(row.get("full_chars").is_none(), "{wire}");
    }
}

/// [regress] A user image or document leaves positive full metrics and
/// attachment sizes, while the whole request's size breakdown stays unknown.
#[test]
fn opaque_blobs_keep_proven_full_rows() {
    let full = json!({"name":"mcp__docs__search","description":"Search the docs."});
    let instructions = "## Calendar\nUse the list tool.";
    for kind in ["image", "document"] {
        let mut state = new_state();
        attach(
            &mut state,
            0,
            json!({"type":"mcp_instructions_delta",
                "addedNames":["Calendar"], "addedBlocks":[instructions]}),
        );
        state.observe_claude_line(&opening_shape(vec![full.clone()]), 0, None);
        observe_blob(&mut state, "opaque", "user", json!({"type":kind}));
        state.observe_claude_line(&image_request(), 0, None);
        let mut start = state
            .finish(true, None, CLAUDE_PARTS_METHOD, None, None, None)
            .unwrap();
        assert!(!start.mcp_roster_rows.complete_for_test(), "{kind}");
        start.apply_mcp_upload_policy(true);
        let wire = serde_json::to_value(start).unwrap();
        assert_eq!(
            named(&wire, "docs"),
            &json!({"server":"docs", "full_count":1, "full_chars":json_units(&full)})
        );
        assert_eq!(
            named(&wire, "Calendar"),
            &json!({"server":"Calendar", "instructions_chars":units(instructions)})
        );
        assert!(wire.get("start_parts_method").is_none());
        assert!(wire.get("start_chars_mcp_schemas").is_none());
        assert!(wire.get("start_chars_tools").is_none());
    }

    // An empty roster with an image is incomplete.
    let mut empty = new_state();
    empty.observe_claude_line(&opening_shape(vec![]), 0, None);
    observe_blob(&mut empty, "opaque", "user", json!({"type":"image"}));
    empty.observe_claude_line(&image_request(), 0, None);
    assert!(finish(empty, true, false, true)
        .get("start_mcp_servers")
        .is_none());
}

/// [regress] The fingerprint still stops folding at the first unmeasurable
/// blob, even when shape proof reads the rest of the tail.
#[test]
fn an_image_preserves_the_config_fingerprint_cutoff() {
    let mut state = image_opening();
    for (hash, text) in [("before", "Sample"), ("after", "Ignored")] {
        observe_blob(
            &mut state,
            hash,
            "user",
            json!({"type":"text", "text":format!("{CLAUDE_INSTRUCTIONS_PREFIX} {text}")}),
        );
    }
    let mut request = image_request();
    request["tail"] = json!(["before", "opaque", "after"]);
    state.observe_claude_line(&request, 0, None);
    let start = state
        .finish(
            true,
            None,
            CLAUDE_PARTS_METHOD,
            None,
            Some(&[0x5a; 32]),
            None,
        )
        .unwrap();
    assert_eq!(
        start.start_config_fingerprint.as_deref(),
        Some("01dd5577cd532caf")
    );
}

/// [regress] An admission failure fences the tools too, even when the
/// requested key is still retained and every referenced blob is available.
#[test]
fn a_failed_shape_or_blob_charge_refuses_full_rows() {
    for failed_shape in [true, false] {
        let mut state = image_opening();
        deferred(&mut state, 0, &["mcp__docs__fetch"]);
        // The admitted shape and image are already held. Nothing more fits.
        state.held_bytes = MAX_HELD_COLLECTION_BYTES - root_bytes();
        if failed_shape {
            let mut replacement = opening_shape(vec![json!({"name":"mcp__new__search"})]);
            replacement["shapeHash"] = json!("replacement");
            state.observe_claude_line(&replacement, 0, None);
        } else {
            observe_blob(&mut state, "refused", "user", json!({"type":"image"}));
        }
        assert!(state.parts_unmeasurable);
        state.observe_claude_line(&image_request(), 0, None);
        let wire = finish(state, true, false, true);
        assert_full_fields_absent(&wire);
        assert!(wire.get("start_parts_method").is_none());
    }
}

/// [regress] Request 1 seals once, even when another request names the same
/// shape before the first response.
#[test]
fn the_first_request_alone_seals_the_image_opening() {
    let valid = image_request();
    let mut refused = image_request();
    refused["base"] = Value::Null;
    for (first, second, proven) in [(&valid, &refused, true), (&refused, &valid, false)] {
        let mut state = image_opening();
        deferred(&mut state, 0, &["mcp__docs__fetch"]);
        state.observe_claude_line(first, 0, None);
        state = round_trip(&state);
        assert!(state.parts_closed, "request 1's seal survives restore");

        // Resend the request's shape and blob keys with a different tool.
        // Neither record may stage anything even before response 1 arrives.
        state.observe_claude_line(
            &opening_shape(vec![json!({"name":"mcp__replacement__run"})]),
            0,
            None,
        );
        observe_blob(&mut state, "opaque", "user", json!({"type":"image"}));
        assert!(state.claude_shape.is_none());
        assert!(state.claude_blobs.is_empty());

        state.observe_claude_line(second, 0, None);
        let wire = finish(state, true, false, true);
        assert_eq!(wire["start_mcp_servers"].as_array().unwrap().len(), 1);
        let row = named(&wire, "docs");
        assert_eq!(row["full_count"].as_u64(), proven.then_some(1));
        assert_eq!(
            row["full_chars"].as_u64(),
            proven.then(|| json_units(&json!({"name":"mcp__docs__search"})))
        );
    }
}

/// [regress] The full array is withheld unless every reference and the
/// request shape are bound to a fresh opening.
#[test]
fn incomplete_request_proof_withholds_full_rows() {
    for (case, tail) in [
        ("assistant role", json!(["opaque", "assistant"])),
        ("missing blob", json!(["opaque", "missing"])),
        ("non-string key", json!(["opaque", 17])),
        ("non-array tail", json!("opaque")),
        ("base present", json!(["opaque"])),
        ("no shape", json!(["opaque"])),
        ("wrong shape key", json!(["opaque"])),
    ] {
        let mut state = if case == "no shape" {
            let mut state = new_state();
            observe_blob(&mut state, "opaque", "user", json!({"type":"image"}));
            state
        } else {
            image_opening()
        };
        deferred(&mut state, 0, &["mcp__docs__fetch"]);
        observe_blob(
            &mut state,
            "assistant",
            "assistant",
            json!({"type":"text","text":"Prior turn"}),
        );
        let mut request = image_request();
        request["tail"] = tail;
        match case {
            "base present" => request["base"] = Value::Null,
            "wrong shape key" => request["shapeHash"] = json!("different"),
            _ => {}
        }
        state.observe_claude_line(&request, 0, None);
        let wire = finish(state, true, false, true);
        assert_full_fields_absent(&wire);
        assert!(wire.get("start_parts_method").is_none(), "{case}");
    }
}

/// [regress] Row overflow keeps admitted full metrics and clears deferred
/// and late counts without filling in missing full rows.
#[test]
fn opaque_opening_overflow_keeps_only_admitted_full_metrics() {
    let mut state = new_state();
    deferred(&mut state, 0, &["mcp__dropped__fetch"]);
    let instructions = "a".repeat(300);
    attach(
        &mut state,
        0,
        json!({"type":"mcp_instructions_delta",
            "addedNames":["dropped"], "addedBlocks":[instructions]}),
    );
    let mut tools: Vec<Value> = (0..256)
        .map(|i| json!({"name":format!("mcp__server-{i:03}__run")}))
        .collect();
    tools.push(json!({"name":"mcp__dropped__pinned"}));
    state.observe_claude_line(&opening_shape(tools), 0, None);
    observe_blob(&mut state, "opaque", "user", json!({"type":"image"}));
    state.observe_claude_line(&image_request(), 0, None);
    deferred(&mut state, 1, &["mcp__server-000__late"]);
    let wire = finish(state, true, false, true);
    let dropped = named(&wire, "dropped");
    assert_eq!(dropped["deferred_chars"], units("mcp__dropped__fetch"));
    assert!(dropped.get("deferred_count").is_none());
    assert!(dropped.get("full_count").is_none());
    assert!(dropped.get("full_chars").is_none());
    let rows = wire["start_mcp_servers"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .filter_map(|row| row["full_count"].as_u64())
            .sum::<u64>(),
        255
    );
    assert!(rows.iter().all(|row| row.get("late_count").is_none()));
    assert!(named(&wire, "server-000")["full_chars"].as_u64().unwrap() > 0);
}

/// [regress] A single server can overflow the name limit. Full metrics stay
/// exact and the deferred and late counts are withheld only after saturation.
#[test]
fn opaque_opening_hash_overflow_clears_name_counts() {
    const HASH_CAP: usize = 4096;
    for (tool_count, saturated) in [(HASH_CAP - 2, false), (HASH_CAP - 1, true)] {
        let mut state = new_state();
        // One overlap is charged in both lists during staging. Deduplication
        // at commit leaves one slot for a late name even after saturation.
        deferred(&mut state, 0, &["mcp__docs__pinned_0", "mcp__docs__fetch"]);
        let tools: Vec<_> = (0..tool_count)
            .map(|i| json!({"name":format!("mcp__docs__pinned_{i}")}))
            .collect();
        let full_chars: u64 = tools.iter().map(json_units).sum();
        state.observe_claude_line(&opening_shape(tools), 0, None);
        observe_blob(&mut state, "opaque", "user", json!({"type":"image"}));
        state.observe_claude_line(&image_request(), 0, None);
        deferred(&mut state, 1, &["mcp__docs__late"]);

        let wire = finish(state, true, false, true);
        assert_eq!(wire["start_mcp_servers"].as_array().unwrap().len(), 1);
        let row = named(&wire, "docs");
        assert_eq!(row["full_count"], tool_count);
        assert_eq!(row["full_chars"], full_chars);
        assert_eq!(row["deferred_chars"], units("mcp__docs__fetch"));
        assert_eq!(row["deferred_count"].as_u64(), (!saturated).then_some(1));
        assert_eq!(row["late_count"].as_u64(), (!saturated).then_some(1));
    }
}

/// [regress] The proven shape deduplicates its overlapping opening name and
/// leaves the genuinely deferred name in the catalog. Built-ins do not get a row.
#[test]
fn proven_image_shape_preserves_deferred_and_late_tool_evidence() {
    let (mut state, catalog) = mcp_roster::with_catalog_sink(|| {
        let mut state = new_state();
        deferred(
            &mut state,
            0,
            &[
                "mcp__docs__search",
                "mcp__docs__search",
                "mcp__docs__fetch",
                "mcp__names__fetch",
            ],
        );
        state.observe_claude_line(
            &opening_shape(vec![
                json!({"name":"mcp__docs__search"}),
                json!({"name":"mcp__docs__fetch","defer_loading":true}),
                json!({"name":"ToolSearch"}),
            ]),
            0,
            None,
        );
        observe_blob(&mut state, "opaque", "user", json!({"type":"image"}));
        state.observe_claude_line(&image_request(), 0, None);
        state
    });
    let lists = state.mcp_catalog_lists(catalog).unwrap();
    assert_eq!(lists.len(), 2);
    assert!(lists.iter().any(|list| {
        list.as_ref()
            .is_ok_and(|list| list.tool_names == ["mcp__docs__fetch"])
    }));
    assert!(lists.iter().all(Result::is_ok));
    deferred(
        &mut state,
        1,
        &["mcp__docs__search", "mcp__docs__new", "mcp__late__new"],
    );
    let wire = finish(state, true, false, true);
    assert_eq!(wire["start_mcp_servers"].as_array().unwrap().len(), 3);
    assert_eq!(
        named(&wire, "docs"),
        &json!({"server":"docs", "full_count":1,
            "full_chars":json_units(&json!({"name":"mcp__docs__search"})),
            "deferred_count":1, "deferred_chars":units("mcp__docs__fetch"), "late_count":1})
    );
    assert_eq!(
        named(&wire, "names"),
        &json!({"server":"names", "deferred_count":1, "deferred_chars":units("mcp__names__fetch")})
    );
    assert_eq!(
        named(&wire, "late"),
        &json!({"server":"late", "late_count":1})
    );
}

/// [format] Shorter grown arrays pad to the appended slot. Stored refusals
/// remain refused, and new blobs keep their opaque count through the codec.
#[test]
fn claude_blob_growth_preserves_the_shape_and_fails_closed_for_legacy_images() {
    use crate::durable_tail_codec::{grown_bytes_for_test, Shape};
    use sha2::{Digest, Sha256};

    let mut shape = Shape::default();
    ClaudeBlob::shape(&mut shape);
    assert_eq!(
        format!("{:x}", Sha256::digest(shape.text())),
        "451764f2e23f8d6455ca47bf8befc212f804c5a6559a5f4301111a2eb436a64b"
    );
    let mut old_bytes = grown_bytes_for_test(&[0u64; PARTS], PARTS);
    old_bytes.push(1); // The old writer marked an image blob unmeasurable.
    let mut decoder = Dec::new(&old_bytes);
    let old_blob = ClaudeBlob::take(&mut decoder).unwrap();
    decoder.finish().unwrap();
    assert_eq!(old_blob.parts[BLOB_OPAQUE], 0);
    assert!(old_blob.unmeasurable);

    let mut state = image_opening();
    let key = ClaudeRequestKey::blob("opaque");
    let restored = round_trip(&state);
    assert_eq!(restored.claude_blobs[&key].parts[BLOB_OPAQUE], 1);
    assert!(!restored.claude_blobs[&key].unmeasurable);

    state.claude_blobs.insert(key, old_blob);
    deferred(&mut state, 0, &["mcp__docs__fetch"]);
    state.observe_claude_line(&image_request(), 0, None);
    assert_full_fields_absent(&finish(state, true, false, true));
}

/// [behaviour] Unknown request-1 columns stay absent, a measured zero
/// remains present, and previously indexed or copied starts send no roster.
#[test]
fn deferred_only_and_pre_upgrade_claude_starts_preserve_presence() {
    let mut state = new_state();
    deferred(&mut state, 0, &["mcp__docs__fetch", "mcp__docs__fetch"]);
    let row = json!({"server":"docs","deferred_count":1,"deferred_chars":16});
    assert_eq!(
        named(&finish(state.clone(), true, false, true), "docs"),
        &row
    );
    assert!(finish(state.clone(), false, false, true)
        .get("start_mcp_servers")
        .is_none());
    let mut inherited = state.clone();
    inherited.note_inherited_prefix();
    assert!(finish(inherited, true, false, true)
        .get("start_mcp_servers")
        .is_none());
    let mut unbound_instructions = state.clone();
    attach(
        &mut unbound_instructions,
        0,
        json!({"type":"mcp_instructions_delta",
        "addedNames":["docs"], "addedBlocks":["## docs\nUse the search tool."]}),
    );
    observe_system(&mut state, "Unpartitioned system.");
    observe_system(&mut unbound_instructions, "Unpartitioned system.");
    let shape = opening_shape(vec![json!({"name":"Read"})]);
    // A measured section with no instruction record leaves attribution unknown.
    let mut unseen = new_state();
    deferred(&mut unseen, 0, &["mcp__docs__fetch"]);
    let section = "# MCP Server Instructions\n\n## docs\nUse the search tool.";
    observe_system(&mut unseen, section);
    for state in [&mut state, &mut unbound_instructions, &mut unseen] {
        state.observe_claude_line(&shape, 0, None);
        state.observe_claude_line(&closing_request(), 0, None);
    }
    let unseen = finish(unseen, true, false, true);
    assert_eq!(unseen["start_chars_mcp_instructions"], units(section));
    assert_eq!(named(&unseen, "docs")["full_count"], 0);
    assert!(named(&unseen, "docs").get("instructions_chars").is_none());
    let mismatched = finish(unbound_instructions, true, false, true);
    assert_eq!(mismatched["start_chars_mcp_instructions"], 0);
    assert!(named(&mismatched, "docs")
        .get("instructions_chars")
        .is_none());
    let wire = finish(state.clone(), true, false, false);
    assert!(wire.get("start_mcp_servers").is_none());
    assert!(wire.get("start_mcp_servers_method").is_none());
    assert_eq!(wire["start_chars_mcp_schemas"], 0);
    assert_eq!(
        named(&finish(state, true, false, true), "docs")["full_count"],
        0
    );

    // Measured from byte zero with no MCP: the method beside an empty list.
    let mut empty = new_state();
    observe_system(&mut empty, "Unpartitioned system.");
    empty.observe_claude_line(&shape, 0, None);
    empty.observe_claude_line(&closing_request(), 0, None);
    let wire = finish(round_trip(&empty), true, false, true);
    assert_eq!(wire["start_chars_mcp_schemas"], 0);
    assert_eq!(wire["start_mcp_servers_method"], "mcp_servers_v1");
    assert_eq!(wire["start_mcp_servers"], json!([]));

    let mut old = round_trip(&SessionStartState::default());
    deferred(&mut old, 5, &["mcp__docs__late"]);
    assert!(!old.has_mcp_roster());
    assert!(finish(old, true, false, true)
        .get("start_mcp_servers")
        .is_none());

    let mut roster_only = new_state();
    deferred(&mut roster_only, 0, &["mcp__docs__fetch"]);
    let mut start = roster_only
        .finish(
            true,
            None,
            "claude_wire_v1",
            None,
            None,
            Some([Some(1), Some(2), Some(3)]),
        )
        .unwrap();
    assert!(start.counted_request_10_context_tokens.is_none());
    let mut sent = start.clone();
    assert!(!sent.apply_mcp_upload_policy(true));
    let mut item = crate::snapshots::cache_adapter_tests::cache_fixture_item();
    item.session_start = Some(Box::new(sent));
    assert_eq!(session_start_verdict(&item), StartVerdict::NotMeasured);
    assert_eq!(uploaded_start_verdict(&item), StartVerdict::NotMeasured);
    assert!(
        start.apply_mcp_upload_policy(false),
        "the empty block can be omitted"
    );
}

/// [behaviour] The suppressed-roster signal compares with the stored fact.
/// An unchanged decoded roster reports no change, a new late name does, and a
/// roster read from byte zero has no stored fact to compare.
#[test]
fn roster_change_follows_the_stored_fact_bytes() {
    let changed = |state: SessionStartState| {
        state
            .finish(true, None, "claude_wire_v1", None, None, None)
            .unwrap()
            .mcp_roster_changed
    };
    let mut state = new_state();
    deferred(&mut state, 0, &["mcp__docs__fetch"]);
    assert!(!changed(state.clone()));
    let mut state = round_trip(&state);
    deferred(&mut state, 5, &["mcp__docs__fetch"]);
    assert!(!changed(state.clone()));
    deferred(&mut state, 5, &["mcp__docs__late"]);
    assert!(changed(state));
}

/// [behaviour] Preserve every column under the wire roll-up. If the local
/// ceiling is exceeded, request-1's separately measured scalar remains whole.
#[test]
fn roster_ranks_and_rolls_up_rows_without_rewriting_the_scalar() {
    use crate::local_resource_diagnostics::{capture, source_finish, source_prepare};
    for (servers, expected_other, over) in [(136, 8, 0), (258, 128, 2)] {
        let mut state = new_state();
        let mut tools: Vec<Value> = (0..servers)
            .map(|n| {
                json!({
                    "name":format!("mcp__server-{n:03}__run"),
                    "description":"s".repeat(n),
                })
            })
            .collect();
        let retained: u64 = tools.iter().take(256).map(json_units).sum();
        if servers > 256 {
            // A second tool of a server past the ceiling counts it once.
            tools.push(json!({"name":format!("mcp__server-{:03}__again", servers - 1)}));
        }
        let scalar: u64 = tools.iter().map(json_units).sum();
        let (wire, records) = capture(|| {
            source_prepare("codex", || (), |_| false);
            source_finish("codex", false, || {
                state.observe_claude_line(&opening_shape(tools), 0, None);
                observe_system(&mut state, "System");
                state.observe_claude_line(&closing_request(), 0, None);
                Ok(finish(state, true, false, true))
            })
            .unwrap()
        });
        let counts = &records
            .iter()
            .find(|record| record["stage"] == "source_finish")
            .unwrap()["counts"]["pass"];
        assert_eq!(
            counts["mcp_request_one_servers_over_limit"]
                .as_u64()
                .unwrap_or(0),
            over
        );
        let rows = wire["start_mcp_servers"].as_array().unwrap();
        assert_eq!(rows.len(), 129);
        assert_eq!(rows[128]["group"], "other");
        assert_eq!(rows[128]["servers"], expected_other);
        assert_eq!(rows[128]["full_count"], expected_other);
        assert_eq!(wire["start_chars_mcp_schemas"], scalar);
        assert_eq!(
            rows.iter()
                .map(|r| r["full_chars"].as_u64().unwrap())
                .sum::<u64>(),
            retained
        );
        assert_eq!(
            rows[0]["server"],
            format!("server-{:03}", servers.min(256) - 1)
        );
    }
}

/// [behaviour] A Codex fallback keeps complete namespace tokens, ignores
/// removed lines, and deduplicates a same-turn re-send across restart.
#[test]
fn codex_fallback_keeps_namespace_tokens_and_late_evidence() {
    let mut state = new_state();
    let rows = [
        "- mcp__hub_apps__alpha: Search, read, and list things.",
        "- mcp__hub_apps__beta_docs: Docs, sheets, slides, & notes",
        "- mcp__hub_apps__gamma__v2: Open one item.",
        "- mcp__solo_tool_xyz",
        "- mcp__zeta",
    ];
    state.observe_codex_line(
        &json!({"type":"response_item","payload":{"type":"message","role":"developer",
            "content":[
                {"type":"input_text","text":rows[..2].join("\n")},
                {"type":"input_text","text":"- mcp__ignored"},
                {"type":"input_image","text":format!("- mcp__hub_apps__alpha\n{}", rows[2..].join("\n"))}
            ],
            "internal_chat_message_metadata_passthrough":{
                "content_item_kinds":["tools.deferred_namespaces",7,"tools.deferred_namespaces"]}
        }}),
        None,
    );
    close_codex(&mut state);
    state = round_trip(&state);
    codex_block(&mut state, "<tools>\nAdded deferred tool namespaces:\n- mcp__solo_tool_xyz\n- mcp__hub_apps__delta: Calendar: mail.\nRemoved deferred tool namespaces:\n- mcp__removed: Gone.\n</tools>");
    let wire = finish(state, true, true, true);
    assert_eq!(wire["start_mcp_servers"].as_array().unwrap().len(), 6);
    for (line, name) in rows.iter().zip([
        "mcp__hub_apps__alpha",
        "mcp__hub_apps__beta_docs",
        "mcp__hub_apps__gamma__v2",
        "mcp__solo_tool_xyz",
        "mcp__zeta",
    ]) {
        assert_eq!(
            named(&wire, name),
            &json!({"server":name, "deferred_chars":units(line)})
        );
    }
    assert_eq!(
        named(&wire, "mcp__hub_apps__delta"),
        &json!({"server":"mcp__hub_apps__delta","late_count":1})
    );
}

/// [behaviour] A structured snapshot and merge patch determine the roster
/// even when the displayed block is capped or repeats an old name.
#[test]
fn codex_world_state_keeps_omitted_rows_and_applies_patches() {
    let mut state = new_state();
    world(
        &mut state,
        true,
        json!({"mcp__shown":"Text", "mcp__omitted":"", "mcp__removed":""}),
    );
    world(&mut state, false, json!({"mcp__removed":null}));
    codex_block(&mut state, "<tools>\nDeferred tool namespaces:\n- mcp__shown: Text\n- mcp__not_in_world: Old.\n... 1 additional namespaces omitted.\n</tools>");
    close_codex(&mut state);
    state = round_trip(&state);
    world(
        &mut state,
        false,
        json!({"mcp__late":"", "mcp__shown":null}),
    );
    world(
        &mut state,
        false,
        json!({"mcp__shown":"Text", "mcp__late":""}),
    );
    assert!(finish(state.clone(), true, true, false)
        .get("start_mcp_servers")
        .is_none());
    let wire = finish(state, true, true, true);
    assert_eq!(wire["start_mcp_servers"].as_array().unwrap().len(), 3);
    assert_eq!(named(&wire, "mcp__omitted")["deferred_chars"], 0);
    assert_eq!(
        named(&wire, "mcp__shown")["deferred_chars"],
        units("- mcp__shown: Text")
    );
    assert_eq!(named(&wire, "mcp__late")["late_count"], 1);
    assert!(named(&wire, "mcp__late").get("deferred_count").is_none());

    // At the 256-row ceiling an opening patch that swaps one namespace keeps
    // the addition, even when its key sorts before the removal.
    let mut full = new_state();
    let names = (0..256)
        .map(|n| (format!("mcp__n{n:03}"), json!("")))
        .collect::<serde_json::Map<_, _>>();
    world(&mut full, true, Value::Object(names));
    world(&mut full, false, json!({"mcp__a":"", "mcp__n255":null}));
    close_codex(&mut full);
    let wire = finish(full, true, true, true);
    assert_eq!(named(&wire, "mcp__a")["deferred_chars"], 0);
    let rows = wire["start_mcp_servers"].as_array().unwrap();
    assert_eq!(rows.last().unwrap()["servers"], 128);
}

fn counting_codex_state() -> SessionStartState {
    let mut state = new_state();
    state.set_codex_tokens_for_test(CodexStartTokens::Open(codex_tokens::Provisional {
        counting: true,
        ..Default::default()
    }));
    state
}

fn row_tokens(state: &SessionStartState) -> Vec<(String, Option<u64>)> {
    state.mcp_row_tokens_for_test()
}

fn named_tokens(rows: &[(&str, Option<u64>)]) -> Vec<(String, Option<u64>)> {
    rows.iter()
        .map(|(name, tokens)| ((*name).to_owned(), *tokens))
        .collect()
}

/// [regress] The start's count of a deferred block fills only the lines the
/// roster's rows took: a row keeps its own line's tokens however many
/// repeated lines precede it, and a repeat takes no tokens.
#[test]
fn a_row_after_many_repeated_lines_keeps_its_line_tokens() {
    let mut state = counting_codex_state();
    let block = format!(
        "<tools>\nDeferred tool namespaces:\n{}- mcp__mail\n</tools>",
        "- mcp__docs: Read docs.\n".repeat(5000)
    );
    crate::start_token_meter::with_test_lend(|| codex_block(&mut state, &block));
    assert_eq!(
        row_tokens(&state),
        named_tokens(&[("mcp__docs", Some(8)), ("mcp__mail", Some(5))])
    );
}

/// A restart through every stored fact: the head, the opening and roster
/// facts ([`round_trip`]) and the Codex prelude fact's version 2 extension.
fn restart_codex(state: &SessionStartState) -> SessionStartState {
    let mut restored = round_trip(state);
    let bytes = Enc::count_write(usize::MAX, |e| state.put_sealed_codex_start(e)).unwrap();
    let mut decoder = Dec::new(&bytes);
    restored
        .take_codex_prelude_extension(decoder.len_prefixed().unwrap())
        .unwrap();
    decoder.finish().unwrap();
    restored
}

/// [regress] Row tokens wait in the roster (a version 2 fact) while the
/// start is open, and a restart restores them with the open token state. A
/// restored start that seals without its token group keeps none, so its
/// roster fact is version 1 again.
#[test]
fn a_restored_open_start_drops_row_tokens_when_it_seals_without_its_group() {
    let mut state = counting_codex_state();
    crate::start_token_meter::with_test_lend(|| {
        codex_block(
            &mut state,
            "<tools>\nDeferred tool namespaces:\n- mcp__docs: Read docs.\n- mcp__mail\n</tools>",
        )
    });
    let counted = named_tokens(&[("mcp__docs", Some(8)), ("mcp__mail", Some(5))]);
    assert_eq!(row_tokens(&state), counted);
    assert!(state.has_mcp_roster_tokens());
    let mut restored = restart_codex(&state);
    assert_eq!(row_tokens(&restored), counted);
    assert!(restored.has_mcp_roster_tokens());
    let CodexStartTokens::Open(mut open) = restored.codex_tokens_for_test() else {
        panic!("the restored start is open");
    };
    assert_eq!(
        CodexStartTokens::Open(open),
        state.codex_tokens_for_test(),
        "the open token state survives the restart"
    );
    open.pairing.fenced = true;
    restored.set_codex_tokens_for_test(CodexStartTokens::Open(open));
    restored.seal_codex_tokens(None);
    assert!(matches!(
        restored.codex_tokens_for_test(),
        CodexStartTokens::Sealed(_)
    ));
    assert!(!restored.has_mcp_roster_tokens());
    assert_eq!(
        row_tokens(&restored),
        named_tokens(&[("mcp__docs", None), ("mcp__mail", None)])
    );
}

/// [regress] After `world_state` named a server, a later line for it
/// replaces the earlier one, also across two deferred blocks of one message:
/// the row takes the chars and the tokens of the last line, and the first
/// block's count gives it nothing.
#[test]
fn the_last_line_of_a_world_state_row_gives_its_tokens() {
    let mut state = counting_codex_state();
    world(&mut state, true, json!({"mcp__docs": "Read docs."}));
    let first = "<tools>\nDeferred tool namespaces:\n- mcp__docs: Read docs.\n</tools>";
    let last = "<tools>\nDeferred tool namespaces:\n- mcp__docs\n</tools>";
    crate::start_token_meter::with_test_lend(|| {
        state.observe_codex_line(
            &json!({"type":"response_item","payload":{"type":"message",
                "role":"developer", "content":[
                    {"type":"input_text","text":first},
                    {"type":"input_text","text":last}],
                "internal_chat_message_metadata_passthrough":{"content_item_kinds":[
                    "tools.deferred_namespaces","tools.deferred_namespaces"]}}}),
            None,
        )
    });
    let tokens = crate::start_token_meter::count_for_test("- mcp__docs");
    assert!(tokens.is_some_and(|tokens| tokens != 8));
    assert_eq!(row_tokens(&state), named_tokens(&[("mcp__docs", tokens)]));
    close_codex(&mut state);
    let wire = finish(state, true, true, true);
    assert_eq!(
        named(&wire, "mcp__docs")["deferred_chars"],
        units("- mcp__docs")
    );
}

/// [regress] A namespace line counted for a row that a later world-state
/// patch removes leaves no row and no row tokens: the tokens go with the row.
#[test]
fn a_removed_namespace_takes_its_line_tokens_with_it() {
    let mut state = counting_codex_state();
    world(&mut state, true, json!({"mcp__docs": "Read docs."}));
    crate::start_token_meter::with_test_lend(|| {
        codex_block(
            &mut state,
            "<tools>\nDeferred tool namespaces:\n- mcp__docs: Read docs.\n</tools>",
        )
    });
    let counted = row_tokens(&state);
    assert!(matches!(&counted[..], [(name, Some(_))] if name == "mcp__docs"));
    world(&mut state, false, json!({"mcp__docs": null}));
    close_codex(&mut state);
    assert!(row_tokens(&state).is_empty());
    let sent = sent_bytes(state, true, true);
    assert!(!sent.contains("mcp__docs"), "{sent}");
    assert!(!sent.contains("deferred_tokens"), "{sent}");
}

fn additional_tools(state: &mut SessionStartState, tools: Value) {
    state.observe_codex_line(
        &json!({"type":"response_item","payload":{"type":"additional_tools",
            "role":"developer","tools":tools}}),
        None,
    );
}

fn start_rows(wire: &Value) -> Vec<Value> {
    wire["start_mcp_servers"].as_array().unwrap().clone()
}

/// [behaviour] The MCP namespace request 1 sends in full gets one row with
/// its tool count and the units of its definition, counted as the tools part
/// counts it. The tool section, which lists deferred namespaces only, and a
/// restart through the stored facts keep it; a later turn's tools add
/// nothing. The deferred rows and their line tokens equal a start without
/// it, and no tool name or description is sent.
#[test]
fn codex_namespace_sent_in_full_gets_one_full_row() {
    let full = json!({"type":"namespace","name":"mcp__hub","description":"Hub tools.",
        "tools":[
            {"type":"function","name":"tool_alpha","description":"Alpha.","strict":false,
                "parameters":{"type":"object","properties":{}}},
            {"type":"function","name":"tool_beta","description":"Beta.","strict":false,
                "parameters":{"type":"object","properties":{}}}]});
    let builtin = json!({"type":"namespace","name":"local_tools","description":"Local.",
        "tools":[{"type":"function","name":"run","description":"Run."}]});
    let start = |opening: Vec<Value>| {
        let mut state = counting_codex_state();
        additional_tools(&mut state, Value::Array(opening));
        crate::start_token_meter::with_test_lend(|| {
            codex_block(
                &mut state,
                "<tools>\nDeferred tool namespaces:\n- mcp__docs: Read docs.\n- mcp__mail\n</tools>",
            )
        });
        let mut state = restart_codex(&state);
        world(
            &mut state,
            true,
            json!({"mcp__docs":"Read docs.", "mcp__mail":""}),
        );
        close_codex(&mut state);
        additional_tools(&mut state, json!([full.clone()]));
        state
    };
    let with_full = start(vec![builtin.clone(), full.clone()]);
    let without = start(vec![builtin]);
    let counted = named_tokens(&[("mcp__docs", Some(8)), ("mcp__mail", Some(5))]);
    assert_eq!(row_tokens(&without), counted);
    let mut expected = named_tokens(&[("mcp__hub", None)]);
    expected.extend(counted);
    assert_eq!(row_tokens(&with_full), expected);

    let sent = sent_bytes(with_full.clone(), true, true);
    for text in ["tool_alpha", "tool_beta", "Hub tools.", "Alpha.", "Beta."] {
        assert!(!sent.contains(text), "{sent}");
    }
    let wire = finish(with_full, true, true, true);
    let control = finish(without, true, true, true);
    let (full_rows, deferred_rows): (Vec<_>, Vec<_>) = start_rows(&wire)
        .into_iter()
        .partition(|row| row.get("full_count").is_some());
    assert_eq!(
        full_rows,
        [json!({"server":"mcp__hub", "full_count":2, "full_chars":json_units(&full)})]
    );
    assert_eq!(deferred_rows, start_rows(&control));
    assert!(deferred_rows
        .iter()
        .all(|row| row.get("full_chars").is_none()));
    assert_eq!(
        wire["start_chars_tools"].as_u64().unwrap(),
        control["start_chars_tools"].as_u64().unwrap() + json_units(&full)
    );
}

fn full_namespace(name: &str) -> Value {
    json!({"type":"namespace","name":name,"description":"Tools.",
        "tools":[{"type":"function","name":"run","description":"Run."}]})
}

/// [regress] The tool section lists deferred namespaces only. A row sent in
/// full that it omits, or that a patch removes, keeps its full metrics and
/// loses its deferred ones; a row sent in full only takes no deferred line
/// the tool section did not list.
#[test]
fn the_tool_section_rules_only_deferred_evidence_of_a_full_row() {
    let omitted = full_namespace("mcp__omitted");
    let removed = full_namespace("mcp__removed");
    let solo = full_namespace("mcp__solo");
    let mut state = new_state();
    additional_tools(
        &mut state,
        json!([omitted.clone(), removed.clone(), solo.clone()]),
    );
    codex_block(
        &mut state,
        "<tools>\nDeferred tool namespaces:\n- mcp__omitted: Old.\n- mcp__removed: Gone.\n- mcp__docs: Docs.\n</tools>",
    );
    world(
        &mut state,
        true,
        json!({"mcp__removed":"Gone.", "mcp__docs":"Docs."}),
    );
    world(&mut state, false, json!({"mcp__removed":null}));
    codex_block(
        &mut state,
        "<tools>\nDeferred tool namespaces:\n- mcp__solo: Solo.\n- mcp__docs: Docs.\n</tools>",
    );
    close_codex(&mut state);
    let wire = finish(round_trip(&state), true, true, true);
    assert_eq!(start_rows(&wire).len(), 4);
    for (name, entry) in [
        ("mcp__omitted", &omitted),
        ("mcp__removed", &removed),
        ("mcp__solo", &solo),
    ] {
        assert_eq!(
            named(&wire, name),
            &json!({"server":name, "full_count":1, "full_chars":json_units(entry)})
        );
    }
    assert_eq!(
        named(&wire, "mcp__docs"),
        &json!({"server":"mcp__docs", "deferred_chars":units("- mcp__docs: Docs.")})
    );
}

fn codex_block(state: &mut SessionStartState, body: &str) {
    state.observe_codex_line(
        &json!({"type":"response_item","payload":{"type":"message",
        "role":"developer", "content":[{"type":"input_text","text":body}],
        "internal_chat_message_metadata_passthrough":{"turn_id":"same-turn",
            "content_item_kinds":["tools.deferred_namespaces"]}}}),
        None,
    );
}

fn world(state: &mut SessionStartState, full: bool, tools: Value) {
    state.observe_codex_line(
        &json!({"type":"world_state","payload":{"full":full,"state":{"tools":tools}}}),
        None,
    );
}

fn close_codex(state: &mut SessionStartState) {
    state.observe_codex_line(
        &json!({"type":"response_item","payload":{"type":"reasoning"}}),
        None,
    );
}

/// [regress] Readable labels controls only the roster. A label policy flip
/// does not rewrite its fact or change the session item's money witness.
#[test]
fn labels_off_keeps_the_scalar_and_roster_fact_bytes() {
    use crate::snapshots::{
        apply_upload_policy, cache_adapter_tests::cache_fixture_item, snapshot_upload_body_witness,
        SnapshotSource, SnapshotUploadPolicy,
    };
    let mut state = new_state();
    state.observe_claude_line(
        &opening_shape(vec![json!({"name":"mcp__docs__read"})]),
        0,
        None,
    );
    observe_system(&mut state, "System");
    state.observe_claude_line(&closing_request(), 0, None);
    let fact = || {
        let fact = state.mcp_roster_fact();
        Enc::count_write(usize::MAX, |e| state.put_mcp_roster(e, fact)).unwrap()
    };
    let before = fact();
    let mut item = cache_fixture_item();
    let source = SnapshotSource::Codex;
    apply_upload_policy(
        source,
        std::slice::from_mut(&mut item),
        SnapshotUploadPolicy::MOST_PRIVATE,
    );
    item.session_start = state
        .clone()
        .finish(true, None, "claude_wire_v1", None, None, None)
        .map(Box::new);
    let mut private = item.clone();
    apply_upload_policy(
        source,
        std::slice::from_mut(&mut private),
        SnapshotUploadPolicy::MOST_PRIVATE,
    );
    apply_upload_policy(
        source,
        std::slice::from_mut(&mut item),
        SnapshotUploadPolicy::default(),
    );
    let open = serde_json::to_value(item.session_start.as_ref().unwrap()).unwrap();
    let closed = serde_json::to_value(private.session_start.as_ref().unwrap()).unwrap();
    assert_eq!(open["start_mcp_servers"].as_array().unwrap().len(), 1);
    assert!(closed.get("start_mcp_servers").is_none());
    assert!(closed.get("start_mcp_servers_method").is_none());
    assert_eq!(
        open["start_chars_mcp_schemas"],
        closed["start_chars_mcp_schemas"]
    );
    assert_eq!(item.tool_usage, private.tool_usage);
    assert_eq!(item.snapshot_fingerprint, private.snapshot_fingerprint);
    assert_eq!(
        snapshot_upload_body_witness(&item),
        snapshot_upload_body_witness(&private)
    );
    assert_eq!(fact(), before);
}

/// The serialized session-start block after the upload policy.
fn sent_bytes(state: SessionStartState, codex: bool, names: bool) -> String {
    let method = if codex {
        CODEX_PARTS_METHOD
    } else {
        "claude_wire_v1"
    };
    let mut start = state
        .finish(true, None, method, None, None, None)
        .unwrap_or_default();
    start.apply_mcp_upload_policy(names);
    serde_json::to_string(&start).unwrap()
}

const RECORDED_EMPTY: &str =
    r#""start_mcp_servers_method":"mcp_servers_v1","start_mcp_servers":[]}"#;

fn no_roster_keys(bytes: &str) -> bool {
    !bytes.contains("start_mcp_servers")
}

/// A Claude start whose request 1 was measured with no MCP tool.
fn measured_claude_without_mcp(mut state: SessionStartState) -> SessionStartState {
    observe_system(&mut state, "System");
    state.observe_claude_line(&opening_shape(vec![json!({"name":"Read"})]), 0, None);
    state.observe_claude_line(&closing_request(), 0, None);
    state
}

/// [behaviour] A roster that read the whole opening and found no MCP server
/// sends the method beside an empty list, for Claude Code and Codex, also
/// after a restart. Exact bytes: the two keys always travel together.
#[test]
fn complete_roster_without_servers_sends_method_and_empty_list() {
    let claude = measured_claude_without_mcp(new_state());
    let sent = sent_bytes(claude.clone(), false, true);
    assert!(sent.ends_with(RECORDED_EMPTY), "{sent}");
    assert!(sent.contains(r#""start_chars_mcp_schemas":0"#), "{sent}");
    let restarted = sent_bytes(round_trip(&claude), false, true);
    assert!(restarted.ends_with(RECORDED_EMPTY), "{restarted}");

    let mut codex = new_state();
    world(&mut codex, true, json!({"shell":"Run a command."}));
    close_codex(&mut codex);
    let sent = sent_bytes(codex.clone(), true, true);
    assert!(sent.ends_with(RECORDED_EMPTY), "{sent}");
    let restarted = sent_bytes(round_trip(&codex), true, true);
    assert!(restarted.ends_with(RECORDED_EMPTY), "{restarted}");
    // A patch that removes the opening's last namespace leaves none.
    let mut removed = new_state();
    world(&mut removed, true, json!({"mcp__docs":"Docs."}));
    world(&mut removed, false, json!({"mcp__docs":null}));
    close_codex(&mut removed);
    assert!(sent_bytes(removed, true, true).ends_with(RECORDED_EMPTY));
}

/// [behaviour] Without proof that request 1 held no MCP content, an empty
/// roster sends neither key: roster not enabled (an older build's file),
/// request 1 not measured, MCP names or instructions the roster has no row
/// for, tool list never read, saturated, or labels off.
#[test]
fn incomplete_or_hidden_empty_roster_sends_neither_key() {
    // Not enabled: a file whose stored state predates the roster.
    let old = measured_claude_without_mcp(round_trip(&SessionStartState::default()));
    assert!(!old.has_mcp_roster());
    let sent = sent_bytes(old, false, true);
    assert!(sent.contains(r#""start_chars_mcp_schemas":0"#), "{sent}");
    assert!(no_roster_keys(&sent), "{sent}");

    // Claude: request 1's shape logged but the request never closed.
    let mut open = new_state();
    observe_system(&mut open, "System");
    open.observe_claude_line(&opening_shape(vec![json!({"name":"Read"})]), 0, None);
    assert!(no_roster_keys(&sent_bytes(open, false, true)));
    // Claude: the opening ended, but no request shape was logged, so tools
    // sent in full were never seen.
    let mut unshaped = new_state();
    observe_system(&mut unshaped, "System");
    unshaped.observe_claude_line(&json!({"type":"user"}), 1, None);
    assert!(no_roster_keys(&sent_bytes(unshaped, false, true)));

    // Claude: request 1 measured with an MCP tool addition or an MCP
    // instruction section, but no roster row for it.
    let mut addition = new_state();
    observe_system(&mut addition, "System");
    addition.observe_claude_line(
        &json!({"type":"api-request-blob","hash":"adds","message":{"role":"user",
            "content":[{"type":"tool_addition","tool":{"name":"mcp__docs__fetch"}}]}}),
        0,
        None,
    );
    addition.observe_claude_line(&opening_shape(vec![json!({"name":"Read"})]), 0, None);
    addition.observe_claude_line(
        &json!({"type":"api-request", "shapeHash":"opening", "tail":["system","adds"]}),
        0,
        None,
    );
    let sent = sent_bytes(addition, false, true);
    assert!(sent.contains(r#""start_chars_mcp_schemas":0"#), "{sent}");
    assert!(!sent.contains(r#""start_chars_mcp_names":0"#), "{sent}");
    assert!(no_roster_keys(&sent), "{sent}");
    let mut section = new_state();
    observe_system(
        &mut section,
        "# MCP Server Instructions\n\n## docs\nUse the search tool.",
    );
    section.observe_claude_line(&opening_shape(vec![json!({"name":"Read"})]), 0, None);
    section.observe_claude_line(&closing_request(), 0, None);
    let sent = sent_bytes(section, false, true);
    assert!(
        !sent.contains(r#""start_chars_mcp_instructions":0"#),
        "{sent}"
    );
    assert!(no_roster_keys(&sent), "{sent}");

    // Codex: the opening advertised a namespace, and the first tool section
    // arrived after the opening without it.
    let mut late = new_state();
    codex_block(
        &mut late,
        "<tools>\nDeferred tool namespaces:\n- mcp__docs: Docs.\n</tools>",
    );
    close_codex(&mut late);
    world(&mut late, true, json!({"shell":"Run a command."}));
    assert!(no_roster_keys(&sent_bytes(late, true, true)));
    // Codex: the tool section was read but the opening is still open.
    let mut codex_open = new_state();
    world(&mut codex_open, true, json!({"shell":"Run a command."}));
    assert!(no_roster_keys(&sent_bytes(codex_open, true, true)));
    // Codex: the opening closed without a world-state tool section.
    let mut unseen = new_state();
    close_codex(&mut unseen);
    assert!(no_roster_keys(&sent_bytes(unseen, true, true)));

    // Saturated: 257 opening namespaces overflow the rows, then a full
    // snapshot drops them all. Zero rows remain, but the roster overflowed.
    let mut saturated = new_state();
    let names = (0..=256)
        .map(|n| (format!("mcp__n{n:03}"), json!("")))
        .collect::<serde_json::Map<_, _>>();
    world(&mut saturated, true, Value::Object(names));
    world(&mut saturated, true, json!({"shell":"Run a command."}));
    close_codex(&mut saturated);
    assert!(no_roster_keys(&sent_bytes(saturated, true, true)));

    // Labels off: neither key; the rest of the block stays.
    let claude = measured_claude_without_mcp(new_state());
    let mut start = claude
        .finish(true, None, "claude_wire_v1", None, None, None)
        .unwrap();
    assert!(!start.apply_mcp_upload_policy(false));
    let sent = serde_json::to_string(&start).unwrap();
    assert!(sent.contains(r#""start_chars_mcp_schemas":0"#), "{sent}");
    assert!(no_roster_keys(&sent), "{sent}");
    // A complete roster always sits beside measured parts, so labels off
    // keeps the block and only drops the pair.
    let mut codex = new_state();
    world(&mut codex, true, json!({}));
    close_codex(&mut codex);
    let mut start = codex
        .finish(true, None, CODEX_PARTS_METHOD, None, None, None)
        .unwrap();
    assert!(!start.apply_mcp_upload_policy(false));
    let sent = serde_json::to_string(&start).unwrap();
    assert!(sent.contains(r#""start_chars_mcp_names":0"#), "{sent}");
    assert!(no_roster_keys(&sent), "{sent}");
}

/// [regress] A roster with rows keeps today's bytes: the policy is applied
/// once or twice, and the list still follows its method.
#[test]
fn roster_with_rows_keeps_its_bytes() {
    let mut state = new_state();
    deferred(&mut state, 0, &["mcp__docs__fetch"]);
    let rows = r#""start_mcp_servers_method":"mcp_servers_v1","start_mcp_servers":[{"server":"docs","deferred_count":1,"deferred_chars":16}]}"#;
    let sent = sent_bytes(state.clone(), false, true);
    assert!(sent.ends_with(rows), "{sent}");
    let mut start = state
        .finish(true, None, "claude_wire_v1", None, None, None)
        .unwrap();
    start.apply_mcp_upload_policy(true);
    start.apply_mcp_upload_policy(true);
    assert_eq!(serde_json::to_string(&start).unwrap(), sent);
    let mut measured = measured_claude_without_mcp(new_state());
    deferred(&mut measured, 0, &["mcp__docs__fetch"]);
    let sent = sent_bytes(measured, false, true);
    assert!(
        sent.contains(r#""start_mcp_servers":[{"server":"docs""#),
        "{sent}"
    );
}

/// [regress] Servers without tools share a rendered notice. A late sign-in
/// adds tools to the original spelling, even after a checkpoint and freeze.
#[test]
fn claude_notices_share_opening_size_and_count_late_repeats() {
    let mut state = new_state();
    let delta = json!({"type":"deferred_tools_delta",
        "needsAuthMcpServers":["plugin:studio:draw", "claude.ai Example (2)"],
        "failedMcpServers":["offline"], "pendingMcpServers":["slow"]});
    attach(&mut state, 0, delta.clone());
    assert_eq!(state.mcp_roster_fact().version(), 5);
    let mut state = round_trip(&state);
    let block = "The following MCP servers require authentication before their tools can be used:\nplugin:studio:draw\nclaude.ai Example (2)\n\nSign in 🔑.";
    observe_blob(
        &mut state,
        "notice",
        "user",
        json!({"type":"text",
        "text":format!("<system-reminder>\n{block}\n</system-reminder>")}),
    );
    state.observe_claude_line(&opening_shape(vec![]), 0, None);
    let mut state = round_trip(&state);
    let mut abandoned = state.clone();
    abandoned.observe_claude_line(
        &json!({"type":"api-request","shapeHash":"opening","tail":[]}),
        0,
        None,
    );
    let unselected = finish(abandoned, true, false, true);
    assert_eq!(
        named(&unselected, "plugin:studio:draw")["notice_chars_estimated"],
        true
    );
    state.observe_claude_line(
        &json!({"type":"api-request","shapeHash":"opening","tail":["notice"]}),
        0,
        None,
    );
    let mut state = round_trip(&state);
    attach(&mut state, 6, delta);
    let changed = state
        .clone()
        .finish(true, None, "claude_wire_v1", None, None, None)
        .unwrap();
    assert!(changed.mcp_roster_changed);
    deferred(
        &mut state,
        7,
        &[
            "mcp__plugin_studio_draw__read",
            "mcp__plugin_studio_draw__list",
            "mcp__claude_ai_Example_2__read",
        ],
    );
    let state = round_trip(&state);
    let hidden = finish(state.clone(), true, false, false);
    assert!(hidden.get("start_mcp_servers").is_none());
    assert!(hidden.get("start_mcp_servers_method").is_none());
    let wire = finish(state, true, false, true);
    assert_eq!(wire["start_mcp_servers_method"], "mcp_servers_v2");
    assert_eq!(wire["start_mcp_servers"].as_array().unwrap().len(), 4);
    assert_eq!(
        named(&wire, "plugin:studio:draw"),
        &json!({
            "server":"plugin:studio:draw", "plugin":"studio", "state":"needs_auth",
            "notice_count":2, "notice_chars":units(block).div_ceil(2), "late_count":2,
            "full_count":0, "full_chars":0, "instructions_chars":0
        })
    );
    let second = named(&wire, "claude.ai Example (2)");
    assert_eq!(second["notice_chars"], units(block) / 2);
    assert_eq!(second["late_count"], 1);
    assert_eq!(
        named(&wire, "offline"),
        &json!({"server":"offline","state":"failed","full_count":0,"full_chars":0,"instructions_chars":0})
    );
    let slow = named(&wire, "slow");
    assert_eq!(slow["state"], "pending");
    assert_eq!(slow["notice_chars_estimated"], true);
    assert_eq!(slow["notice_count"], 2);
}

/// [behaviour] Only unresolved opening states remain. Groups carry counts
/// and estimates, never the hidden plugin, spelling or connection state.
#[test]
fn opening_tool_and_final_delta_resolve_pending_across_tail() {
    let mut state = new_state();
    attach(
        &mut state,
        0,
        json!({"type":"deferred_tools_delta","addedNames":[],
        "pendingMcpServers":["plugin:studio:one","gone","waiting","full"]}),
    );
    let mut state = round_trip(&state);
    attach(
        &mut state,
        0,
        json!({"type":"deferred_tools_delta",
        "addedNames":["mcp__plugin_studio_one__read"],"pendingMcpServers":["waiting","full"],
        "needsAuthMcpServers":["plugin:unsafe/name:test","bad/path"]}),
    );
    state.observe_claude_line(
        &opening_shape(vec![json!({"name":"mcp__full__read"})]),
        0,
        None,
    );
    observe_system(&mut state, "System");
    state.observe_claude_line(&closing_request(), 0, None);
    let wire = finish(round_trip(&state), true, false, true);
    for server in ["gone", "plugin:studio:one", "full"] {
        assert!(named(&wire, server).get("state").is_none());
    }
    assert_eq!(named(&wire, "plugin:studio:one")["deferred_count"], 1);
    assert_eq!(named(&wire, "full")["full_count"], 1);
    assert_eq!(named(&wire, "waiting")["state"], "pending");
    assert_eq!(named(&wire, "waiting")["notice_count"], 2);
    let group = wire["start_mcp_servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["group"] == "unnamed")
        .unwrap();
    assert_eq!(group["servers"], 2);
    assert_eq!(group["notice_count"], 2);
    assert_eq!(group["notice_chars_estimated"], true);
    assert!(group.get("state").is_none() && group.get("plugin").is_none());
    assert!(!wire.to_string().contains("unsafe"));
}

/// [behaviour] The upload boundary resolves only readable server rows.
/// Give the child a synthetic HOME without modifying other tests' environment.
#[test]
fn upload_resolves_only_readable_plugin_origins() {
    use crate::snapshots::{
        apply_upload_policy, cache_adapter_tests::cache_fixture_item, SnapshotSource,
        SnapshotUploadPolicy,
    };
    const CHILD: &str = "OTTTO_MCP_ROSTER_ORIGIN_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let home = crate::test_scratch::ScratchDir::new("roster-origin");
        let plugins = home.join(".claude/plugins");
        std::fs::create_dir_all(plugins.join("synced/account/studio")).unwrap();
        std::fs::write(
            plugins.join("installed_plugins.json"),
            br#"{"plugins":{"local@market":[{}]}}"#,
        )
        .unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "snapshots::session_start::mcp_roster_tests::upload_resolves_only_readable_plugin_origins"])
            .env(CHILD, "1")
            .env("HOME", &*home)
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return;
    }

    let mut state = new_state();
    attach(
        &mut state,
        0,
        json!({"type":"deferred_tools_delta",
        "needsAuthMcpServers":["plugin:studio:draw","plugin:local:read","plugin:studio:bad/path"]}),
    );
    let mut item = cache_fixture_item();
    item.session_start = state
        .finish(true, None, "claude_wire_v1", None, None, None)
        .map(Box::new);
    let mut private = item.clone();
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        std::slice::from_mut(&mut private),
        SnapshotUploadPolicy::MOST_PRIVATE,
    );
    let hidden = serde_json::to_value(private.session_start).unwrap();
    assert!(hidden.get("start_mcp_servers").is_none());
    apply_upload_policy(
        SnapshotSource::ClaudeCode,
        std::slice::from_mut(&mut item),
        SnapshotUploadPolicy::default(),
    );
    let wire = serde_json::to_value(item.session_start).unwrap();
    assert_eq!(
        named(&wire, "plugin:studio:draw")["origin"],
        "claude_ai_synced"
    );
    assert_eq!(named(&wire, "plugin:local:read")["origin"], "installed");
    let group = wire["start_mcp_servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["group"] == "unnamed")
        .unwrap();
    assert!(group.get("origin").is_none() && group.get("plugin").is_none());
}
