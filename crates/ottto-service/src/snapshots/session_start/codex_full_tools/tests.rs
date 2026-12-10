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
            .render(&mut rendered)
            .unwrap();
        assert_eq!(rendered, section);
        assert_eq!(
            crate::start_token_meter::count_for_test(&rendered),
            Some(tokens)
        );
    }
    let mut opening = OpeningTools::default();
    let raw = format!(r#"{{"payload":{{"tools":[{FUNCTION},{CUSTOM}]}}}}"#);
    crate::start_token_meter::with_test_lend(|| {
        assert_eq!(opening.count(&raw, 2), Some(vec![54, 30]));
    });
}

#[test]
fn an_unvalidated_construct_prevents_proof_even_in_a_builtin_namespace() {
    for unsupported in [
        r#""type":"integer","default":2"#,
        r#""type":"integer","description":null"#,
        r#""type":"integer","additionalProperties":false"#,
    ] {
        let unknown = FUNCTION
            .replace("mcp__hub", "local")
            .replace(r#""type":"integer""#, unsupported);
        let raw = format!(r#"{{"payload":{{"tools":[{FUNCTION},{unknown}]}}}}"#);
        let mut opening = OpeningTools::default();
        crate::start_token_meter::with_test_lend(|| assert!(opening.count(&raw, 2).is_none()));
        assert!(!opening.reconciles([0; super::super::codex_tokens::TOKEN_PARTS], true, 89));
    }
}
