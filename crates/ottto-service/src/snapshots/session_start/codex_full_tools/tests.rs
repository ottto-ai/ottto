use super::*;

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
    for (raw, section, tokens) in [
        (FUNCTION, FUNCTION_SECTION, 49),
        (CUSTOM, CUSTOM_SECTION, 25),
        (PARAMETERLESS, PARAMETERLESS_SECTION, 22),
    ] {
        let mut rendered = String::new();
        serde_json::from_str::<Namespace<'_>>(raw)
            .unwrap()
            .render(&mut rendered, RenderPolicy::SingleMcp)
            .unwrap();
        assert_eq!(rendered, section);
        assert_eq!(
            crate::start_token_meter::count_for_test(&rendered),
            Some(tokens)
        );
    }
    let mut opening = OpeningTools::default();
    let raw = format!(r#"{{"payload":{{"tools":[{FUNCTION},{PARAMETERLESS}]}}}}"#);
    crate::start_token_meter::with_test_lend(|| {
        assert_eq!(opening.count(&raw, 2, 1), Some(vec![54, 27]));
    });
}

#[test]
fn an_unvalidated_construct_prevents_proof_even_in_a_builtin_namespace() {
    for unsupported in [
        r#""type":"integer","oneOf":[{"type":"integer"}]"#,
        r#""type":"integer","description":null"#,
        r#""type":"integer","additionalProperties":false"#,
    ] {
        let unknown = FUNCTION
            .replace("mcp__hub", "local")
            .replace(r#"Alpha.\nSecond line."#, "Alpha.")
            .replace(r#""type":"integer""#, unsupported);
        let raw = format!(r#"{{"payload":{{"tools":[{FUNCTION},{unknown}]}}}}"#);
        let mut opening = OpeningTools::default();
        crate::start_token_meter::with_test_lend(|| assert!(opening.count(&raw, 2, 1).is_none()));
        assert!(!opening.reconciles([0; super::super::codex_tokens::TOKEN_PARTS], true, 89));
    }
}

// Synthetic known-answer sections exercise the calibrated forms without
// putting locally recorded tool descriptions in the repository.
#[test]
fn codex_logged_schema_forms_render_their_pinned_sections() {
    let cases = [
        (
            r#"{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}"#,
            "{\nquery: string,\n}",
            6,
        ),
        (
            r#"{"type":"object","properties":{"b":{"type":"boolean"},"n":{"type":"number"},
                "i":{"type":"integer","minimum":1,"maximum":9,"default":2},
                "s":{"type":"string","nullable":true,"pattern":"x+","format":"uri",
                    "minLength":1,"maxLength":4,"title":"Text","examples":["a"]},
                "a":{"type":"array","items":{"type":"string"},"maxItems":8}}}"#,
            "{\nb?: boolean,\nn?: number,\ni?: number,\ns?: string,\na?: string[],\n}",
            22,
        ),
        (
            r#"{"type":"object","properties":{"n":{"type":"integer","enum":[1,2,3]},
                "s":{"type":"string","enum":["a","b"]}},"required":["n","s"]}"#,
            "{\nn: 1 | 2 | 3,\ns: \"a\" | \"b\",\n}",
            22,
        ),
        (
            r#"{"type":"object","properties":{"group":{"type":"object","description":"Group.",
                "properties":{"x":{"type":"string","description":"Text."}},"required":["x"]}}}"#,
            "{\n// Group.\ngroup?: {\n// Text.\nx: string,\n},\n}",
            14,
        ),
        (
            r#"{"type":"object","properties":{"vals":{"type":"array","items":{"type":"string"},
                "minItems":2}},"required":["vals"]}"#,
            "{\nvals: string[], // minItems: 2\n}",
            13,
        ),
        (
            r##"{"type":"object","$defs":{"Entry":{"type":"object",
                "properties":{"key":{"type":"string"}},"required":["key"]}},
                "properties":{"entry":{"$ref":"#/$defs/Entry"}},"required":["entry"]}"##,
            "{\nentry: {\nkey: string,\n},\n}",
            10,
        ),
    ];
    for (raw, expected, tokens) in cases {
        let mut rendered = String::new();
        let raw: &RawValue = serde_json::from_str(raw).unwrap();
        schema::render(&mut rendered, raw, RenderPolicy::Strict).unwrap();
        assert_eq!(rendered, expected);
        assert_eq!(
            crate::start_token_meter::count_for_test(&rendered),
            Some(tokens)
        );
    }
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

#[test]
fn only_the_first_mcp_namespace_takes_the_mcp_framing() {
    let namespace =
        |name: &str| PARAMETERLESS.replace(r#""name":"local""#, &format!(r#""name":"{name}""#));
    let raw = format!(
        r#"{{"payload":{{"tools":[{PARAMETERLESS},{},{},{}]}}}}"#,
        namespace("mcp__hub"),
        namespace("mcp__docs"),
        namespace("mcp__hub"),
    );
    let mut opening = OpeningTools::default();
    crate::start_token_meter::with_test_lend(|| {
        assert_eq!(opening.count(&raw, 4, 3), Some(vec![27, 36, 31, 31]));
    });
    assert!(opening.reconciles([0; super::super::codex_tokens::TOKEN_PARTS], true, 160));
    assert!(!opening.reconciles([0; super::super::codex_tokens::TOKEN_PARTS], true, 159));
}
