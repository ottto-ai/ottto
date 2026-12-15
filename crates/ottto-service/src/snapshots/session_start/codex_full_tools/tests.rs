use super::*;
use crate::snapshots::session_start::codex_tokens::TOKEN_PARTS;

const FUNCTION: &str = r#"{
    "type":"namespace","name":"mcp__hub","description":"Hub tools.","tools":[
        {"type":"function","name":"lookup","description":"Alpha.\nSecond line.","strict":false,
         "parameters":{"type":"object","properties":{
             "z":{"type":"string","description":"Query text."},"a":{"type":"integer"}
         },"required":["z"],"additionalProperties":false}}
    ]
}"#;

const FUNCTION_SECTION: &str = "## mcp__hub

// Hub tools.
namespace mcp__hub {

// Alpha.
Second line.
type lookup = (_: {
// Query text.
z: string,
a?: number,
}) => any;

} // namespace mcp__hub";

const CUSTOM: &str = r#"{
    "type":"namespace","name":"local","tools":[
        {"type":"custom","name":"tool","description":"Run.\nSecond line.",
         "format":{"type":"grammar","syntax":"lark","definition":"start: WORD"}}
    ]
}"#;

const CUSTOM_SECTION: &str = "## local

namespace local {

// Run.
Second line.
type tool = (FREEFORM) => any;

} // namespace local";

const PARAMETERLESS: &str = r#"{
    "type":"namespace","name":"local","description":"Tools.",
    "tools":[{"type":"function","name":"run","description":"Run."}]
}"#;

const PARAMETERLESS_SECTION: &str = "\
## local

// Tools.
namespace local {

// Run.
type run = () => any;

} // namespace local";

/// The calibrated rendering, with independent o200k_base counts on synthetic
/// definitions, pins whitespace, one comment prefix and property order.
#[test]
fn rendered_namespaces_match_pinned_sections_and_counts() {
    for (raw, section, tokens, policy) in [
        (FUNCTION, FUNCTION_SECTION, 49, RenderPolicy::SingleMcp),
        (CUSTOM, CUSTOM_SECTION, 25, RenderPolicy::Builtin),
        (
            PARAMETERLESS,
            PARAMETERLESS_SECTION,
            22,
            RenderPolicy::Builtin,
        ),
    ] {
        let mut rendered = String::new();
        serde_json::from_str::<Namespace<'_>>(raw)
            .unwrap()
            .render(&mut rendered, policy)
            .unwrap();
        assert_eq!(rendered, section);
        assert_eq!(
            crate::start_token_meter::count_for_test(&rendered),
            Some(tokens)
        );
    }
    let mut opening = OpeningTools::default();
    let raw = format!(r#"{{"payload":{{"tools":[{CUSTOM},{FUNCTION}]}}}}"#);
    crate::start_token_meter::with_test_lend(|| {
        assert_eq!(opening.count(&raw, 2, 1), Some(vec![30, 54]));
    });
}

#[test]
fn an_unvalidated_construct_prevents_proof_even_in_a_builtin_namespace() {
    for unsupported in [
        r#""type":"integer","oneOf":[{"type":"integer"}]"#,
        r#""type":"integer","description":null"#,
        r#""type":"integer","description":"Unknown\nproperty rendering.""#,
        r#""type":"integer","additionalProperties":false"#,
    ] {
        let unknown = FUNCTION
            .replace("mcp__hub", "local")
            .replace(r#""type":"integer""#, unsupported);
        let raw = format!(r#"{{"payload":{{"tools":[{FUNCTION},{unknown}]}}}}"#);
        let mut opening = OpeningTools::default();
        crate::start_token_meter::with_test_lend(|| assert!(opening.count(&raw, 2, 1).is_none()));
        assert_eq!(
            opening.reconciles([0; TOKEN_PARTS], true, 89),
            Reconcile::Missed
        );
    }
}

#[test]
fn render_neutral_transport_keywords_leave_the_type_declaration_unchanged() {
    // Codex already removed these keywords in the captured vectors.
    let raw: &RawValue = serde_json::from_str(
        r#"{"type":"object","properties":{
        "i":{"type":"integer","minimum":1,"maximum":9,"default":2},
        "s":{"type":"string","nullable":true,"pattern":"x+","format":"uri",
            "minLength":1,"maxLength":4,"title":"Text","examples":["a"]},
        "a":{"type":"array","items":{"type":"string"},"maxItems":8}}}"#,
    )
    .unwrap();
    let mut rendered = String::new();
    schema::render(&mut rendered, raw, RenderPolicy::Strict).unwrap();
    assert_eq!(rendered, "{\ni?: number,\ns?: string,\na?: string[],\n}");
}

#[test]
fn inlined_reference_carries_the_targets_description_and_min_items() {
    let raw: &RawValue = serde_json::from_str(r##"{"type":"object",
        "$defs":{"Values":{"type":"array","items":{"type":"string"},"minItems":2,"description":"Two values."}},
        "properties":{"vals":{"$ref":"#/$defs/Values"}},"required":["vals"]}"##).unwrap();
    let mut rendered = String::new();
    schema::render(&mut rendered, raw, RenderPolicy::Strict).unwrap();
    assert_eq!(
        rendered,
        "{\n// Two values.\nvals: string[], // minItems: 2\n}"
    );
}

#[test]
fn unsupported_split_shapes_have_no_candidate() {
    for raw in [
        r#"{"type":"object","properties":{"vals":{"type":"array","items":{"type":"object"}}}}"#,
        r#"{"type":"object","properties":{"vals":{"type":["string","null"]}}}"#,
        r#"{"type":"object","properties":{"vals":{"anyOf":[{"type":"string"}]}}}"#,
        r##"{"type":"object","$defs":{"S":{"type":"string"}},
            "properties":{"a":{"$ref":"#/$defs/S"},"b":{"$ref":"#/$defs/S"}}}"##,
        r##"{"type":"object","$defs":{"S":{"type":"string"}},
            "properties":{"a":{"$ref":"#/$defs/S","description":"Sibling."}}}"##,
    ] {
        let raw: &RawValue = serde_json::from_str(raw).unwrap();
        assert!(schema::render(&mut String::new(), raw, RenderPolicy::Strict).is_none());
        assert!(schema::render(&mut String::new(), raw, RenderPolicy::SingleMcp).is_some());
    }
}

#[derive(serde::Deserialize)]
struct CapturedNamespaceVector<'a> {
    name: &'a str,
    #[serde(borrow)]
    namespace: &'a RawValue,
    section: String,
    tokens: u64,
}

const CAPTURED_NAMESPACE_VECTORS: &str =
    include_str!("../tests/fixtures/codex-0.172-namespaces.json");

#[test]
fn calibrated_namespace_sections_match_their_rendered_text_and_counts() {
    let vectors: Vec<CapturedNamespaceVector<'_>> =
        serde_json::from_str(CAPTURED_NAMESPACE_VECTORS).unwrap();
    for vector in vectors {
        let mut rendered = String::new();
        serde_json::from_str::<Namespace<'_>>(vector.namespace.get())
            .unwrap()
            .render(&mut rendered, RenderPolicy::Strict)
            .unwrap_or_else(|| panic!("could not render {}", vector.name));
        assert_eq!(rendered, vector.section, "{}", vector.name);
        assert_eq!(
            crate::start_token_meter::count_for_test(&rendered),
            Some(vector.tokens),
            "{}",
            vector.name
        );
    }
}

#[test]
fn calibrated_extra_namespaces_sum_to_their_sections_with_r2_framing() {
    let vectors: Vec<CapturedNamespaceVector<'_>> =
        serde_json::from_str(CAPTURED_NAMESPACE_VECTORS).unwrap();
    let base = vectors
        .iter()
        .find(|vector| vector.name == "d_base")
        .unwrap();
    let rf7 = base.namespace.get();
    // The second extra namespace uses the same tool under the rf8 name.
    let rf8 = rf7.replace("mcp__rf7", "mcp__rf8");
    let mut rendered = String::new();
    serde_json::from_str::<Namespace<'_>>(&rf8)
        .unwrap()
        .render(&mut rendered, RenderPolicy::Strict)
        .unwrap();
    assert_eq!(rendered, base.section.replace("mcp__rf7", "mcp__rf8"));
    assert_eq!(
        crate::start_token_meter::count_for_test(&rendered),
        Some(59)
    );

    // Use a synthetic first MCP namespace so the fixture needs no real tool
    // definitions. The builtin comes first in list order and gets its own framing.
    let first = PARAMETERLESS.replace(r#""name":"local""#, r#""name":"mcp__hub""#);
    let raw = format!(r#"{{"payload":{{"tools":[{PARAMETERLESS},{first},{rf7},{rf8}]}}}}"#);
    let single = format!(r#"{{"payload":{{"tools":[{rf7}]}}}}"#);
    let mut opening = OpeningTools::default();
    let mut sole_mcp = OpeningTools::default();
    crate::start_token_meter::with_test_lend(|| {
        let counts = opening.count(&raw, 4, 3).unwrap();
        assert_eq!(counts, [27, 36, 59, 59]);
        assert_eq!(counts[2..].iter().sum::<u64>(), 118);
        assert_eq!(sole_mcp.count(&single, 1, 1), Some(vec![64]));
    });
    let parts = [0; TOKEN_PARTS];
    assert_eq!(opening.reconciles(parts, true, 217), Reconcile::Exact);
    assert_eq!(sole_mcp.reconciles(parts, true, 100), Reconcile::Exact);
    // The provider measured 57 rather than 64 for this sole namespace.
    assert_eq!(sole_mcp.reconciles(parts, true, 93), Reconcile::Missed);
}

/// Counts from Desktop openings with three built-in namespaces (five tools
/// including one custom, one tool, and six tools) and two tools in one MCP
/// namespace. Keep the provider input independent of the reconciliation.
#[test]
fn desktop_openings_reconcile_all_input_tokens() {
    for (label, messages, parts, sections, first_turn) in [
        (
            "V1",
            7,
            [5410, 507, 8666, 933, 655, 828, 2241],
            [7061, 79, 1105, 1369],
            28934,
        ),
        (
            "V2",
            8,
            [5359, 5433, 6129, 855, 846, 139, 2093],
            [7061, 79, 1190, 1369],
            30637,
        ),
        (
            "V3",
            7,
            [5410, 507, 8703, 933, 673, 95, 2255],
            [7061, 79, 1190, 1369],
            28355,
        ),
    ] {
        let [builtin_a, builtin_b, builtin_c, mcp] = sections;
        let mcp_tokens = mcp + FIRST_MCP_NAMESPACE_TOKENS;
        assert_eq!(mcp_tokens, 1374, "{label}");
        let tools = builtin_a + builtin_b + builtin_c + 3 * BUILTIN_NAMESPACE_TOKENS + mcp_tokens;
        let mut opening = OpeningTools {
            tokens: Some(tools),
            ..OpeningTools::default()
        };
        for _ in 0..messages {
            opening.note_message();
        }
        for (meter, expected) in [
            (first_turn, Reconcile::Exact),
            (first_turn + 3, Reconcile::Banded),
            (first_turn - 3, Reconcile::Banded),
            (first_turn + 4, Reconcile::Missed),
            (first_turn - 4, Reconcile::Missed),
        ] {
            assert_eq!(opening.reconciles(parts, false, meter), expected, "{label}");
        }
    }
}

const BUILTIN_SCHEMA_VECTORS: &str = include_str!("../tests/fixtures/codex-built-in-schemas.jsonl");

#[test]
fn builtin_schema_vectors_match_pinned_sections_and_counts() {
    let sections = [
        (
            "VE",
            43,
            "## collaboration

// desc a
namespace collaboration {

// desc b
type followup_task = (_: {
// desc c
message: string,
// desc d
target: string,
}) => any;

} // namespace collaboration",
        ),
        (
            "VA",
            59,
            "## functions

// desc a
namespace functions {

// desc b
type request_user_input_async = (_: {
// desc c
questions: {
    // desc d
    options?: string[],
    // desc e
    title: string,
    }[],
}) => any;

} // namespace functions",
        ),
        (
            "VN",
            100,
            "## functions

// desc a
namespace functions {

// desc b
type request_user_input = (_: {
// desc c
questions: {
    // desc d
    header: string,
    // desc e
    id: string,
    // desc f
    options: {
        // desc g
        description: string,
        // desc h
        label: string,
        }[],
    // desc i
    question: string,
    }[],
}) => any;

} // namespace functions",
        ),
    ];
    assert_eq!(BUILTIN_SCHEMA_VECTORS.lines().count(), sections.len());
    crate::start_token_meter::with_test_lend(|| {
        for (raw, (label, tokens, expected)) in BUILTIN_SCHEMA_VECTORS.lines().zip(sections) {
            let mut rendered = String::new();
            serde_json::from_str::<Namespace<'_>>(raw)
                .unwrap()
                .render(&mut rendered, RenderPolicy::Builtin)
                .unwrap_or_else(|| panic!("could not render {label}"));
            assert_eq!(rendered, expected, "{label}");
            assert_eq!(
                crate::start_token_meter::count(&rendered),
                Some(tokens),
                "{label}"
            );
            let request = format!(r#"{{"payload":{{"tools":[{raw},{FUNCTION}]}}}}"#);
            assert_eq!(
                OpeningTools::default().count(&request, 2, 1),
                Some(vec![tokens + 5, 54]),
                "{label}"
            );
        }
    });
}

#[test]
fn builtin_schema_exceptions_refuse_unproven_shapes_and_count_unavailable() {
    let mut vectors = BUILTIN_SCHEMA_VECTORS.lines();
    let encrypted = vectors.next().unwrap();
    let array = vectors.next().unwrap();
    // A plain nested object does not introduce the indented item grammar.
    let deep_encrypted = encrypted
        .replace(
            r#""properties":{"message":"#,
            r#""properties":{"outer":{"type":"object","properties":{"message":"#,
        )
        .replace(
            r#"},"required":["target","message"]"#,
            r#"}}},"required":["outer"]"#,
        );
    // Close only the outer properties at the root's required field.
    let deep_array = array
        .replace(
            r#""properties":{"questions":"#,
            r#""properties":{"outer":{"type":"object","properties":{"questions":"#,
        )
        .replace(
            r#"},"required":["questions"]"#,
            r#"}}},"required":["outer"]"#,
        );
    let plain_mcp = PARAMETERLESS.replace(r#""name":"local""#, r#""name":"mcp__second""#);
    let scenarios = [
        (deep_encrypted, 1),
        (deep_array, 1),
        (
            encrypted.replace(r#""encrypted":true"#, r#""encrypted":false"#),
            1,
        ),
        (
            encrypted.replace(r#""encrypted":true"#, r#""encrypted":true,"title":"extra""#),
            1,
        ),
        (
            array.replace(
                r#""description":"desc c""#,
                r#""description":"desc c","title":"extra""#,
            ),
            1,
        ),
        (
            array.replace(
                r#""description":"desc d""#,
                r#""description":"desc d","maxItems":2"#,
            ),
            1,
        ),
        (
            encrypted.replace(r#""name":"collaboration""#, r#""name":"mcp__encrypted""#),
            2,
        ),
        (
            array.replace(r#""name":"functions""#, r#""name":"mcp__array""#),
            2,
        ),
    ];
    use crate::local_resource_diagnostics::{pass_ended, pass_outcomes, source_prepare};
    crate::start_token_meter::with_test_lend(|| {
        source_prepare(
            "codex",
            || {
                for (index, (raw, mcp_count)) in scenarios.into_iter().enumerate() {
                    let mcp = if mcp_count == 1 { FUNCTION } else { &plain_mcp };
                    let request = format!(
                        r#"{{"type":"response_item","payload":{{"type":"additional_tools","role":"developer","tools":[{raw},{mcp}]}}}}"#
                    );
                    let value: Value = serde_json::from_str(&request).unwrap();
                    assert_eq!(
                        OpeningTools::default().count(&request, 2, mcp_count),
                        None,
                        "case {index}"
                    );
                    let mut start = SessionStartState::default();
                    start.enable_mcp_roster();
                    start.mcp_roster.as_mut().unwrap().begin_codex_tools();
                    start.observe_codex_line_with_raw(&value, None, Some(&request));
                    let mut unavailable = 0;
                    pass_outcomes(|outcomes| {
                        unavailable = outcomes.codex_mcp_full_tokens_unavailable
                    });
                    assert_eq!(unavailable, index as u64 + 1, "case {index}");
                }
            },
            |_| false,
        );
        pass_ended("codex");
    });
}
