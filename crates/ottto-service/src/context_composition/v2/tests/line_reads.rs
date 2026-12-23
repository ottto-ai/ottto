//! The typed line reads equal the `Value` reads they replace.

use super::super::claude::{permission_rejected, usage};
use super::super::decode::{reads_like_value, Raw};
use serde_json::value::RawValue;
use serde_json::Value;
use std::borrow::Cow;

fn raw(text: &str) -> Raw<'_> {
    Raw(Some(
        serde_json::from_str::<&RawValue>(text).expect("valid JSON"),
    ))
}

/// The replaced reader: the whole `usage` object as a `Value`.
fn usage_tree(text: &str) -> Option<(Option<u64>, Option<u64>, Option<u64>)> {
    let value = raw(text).value().filter(Value::is_object)?;
    let number = |key: &str| value[key].as_u64();
    let cached = u64::saturating_add(
        number("cache_read_input_tokens").unwrap_or(0),
        number("cache_creation_input_tokens").unwrap_or(0),
    );
    Some((
        number("input_tokens").map(|tokens| tokens.saturating_add(cached)),
        number("output_tokens"),
        value["output_tokens_details"]["thinking_tokens"].as_u64(),
    ))
}

fn usage_view(text: &str) -> Option<(Option<u64>, Option<u64>, Option<u64>)> {
    usage(raw(text)).map(|u| (u.input, u.output, u.thinking))
}

#[test]
fn cache_writes_follow_the_cost_reader_and_a_split_alone_is_no_prompt_size() {
    let types = |text: &str| {
        crate::snapshots::claude_charged_line(None, None, raw(text).value()?).map(|line| line.types)
    };
    // Cache read, write (1 hour), write (5 minutes), input. A flat total
    // alone is the 5 minute kind; a stated split wins.
    assert_eq!(
        types(r#"{"input_tokens":3,"cache_read_input_tokens":10,"cache_creation_input_tokens":7}"#),
        Some([10, 0, 7, 3])
    );
    assert_eq!(
        types(
            r#"{"input_tokens":3,"cache_creation_input_tokens":7,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":5}}"#
        ),
        Some([0, 5, 2, 3])
    );
    assert_eq!(
        types(r#"{"input_tokens":3,"cache_creation":{"ephemeral_1h_input_tokens":5}}"#),
        Some([0, 5, 0, 3])
    );
    // Only a split and zero everywhere else, as where a session resumes.
    let only = r#"{"input_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"output_tokens":0,"cache_creation":{"ephemeral_1h_input_tokens":4055}}"#;
    assert_eq!(usage_view(only), Some((None, Some(0), None)));
    assert_eq!(
        usage_view(r#"{"input_tokens":0}"#),
        Some((Some(0), None, None))
    );
}

/// Texts a `Value` parse refuses but a skipping read accepts.
fn strict_only_failures(field: &str) -> Vec<String> {
    let deep = format!("{}1{}", "[".repeat(130), "]".repeat(130));
    let long = "9".repeat(400);
    vec![
        format!(r#"{{{field},"extra":1e400}}"#),
        format!(r#"{{{field},"extra":-1E999}}"#),
        format!(r#"{{{field},"extra":{long}}}"#),
        format!(r#"{{{field},"extra":{long}.5}}"#),
        format!(r#"{{{field},"extra":"\ud800"}}"#),
        format!(r#"{{{field},"extra":"\udc00x"}}"#),
        format!(r#"{{{field},"extra":{deep}}}"#),
        format!(r#"{{{field},"\ud800":1}}"#),
    ]
}

#[test]
fn usage_view_reads_what_the_value_tree_read() {
    let mut cases: Vec<String> = [
        r#"{"input_tokens":3,"cache_creation_input_tokens":200,"cache_read_input_tokens":5000,"output_tokens":40,"server_tool_use":{"web_search_requests":0},"service_tier":"standard","cache_creation":{"ephemeral_5m_input_tokens":200}}"#,
        r#"{"input_tokens":3,"output_tokens":7,"output_tokens_details":{"thinking_tokens":5}}"#,
        r#"{"output_tokens_details":{"thinking_tokens":5,"thinking_tokens":9}}"#,
        r#"{"input_tokens":1,"input_tokens":4,"output_tokens":2}"#,
        r#"{"other":1,"other":2,"input_tokens":6}"#,
        r#"{"input_tokens":1.0,"output_tokens":-1,"cache_read_input_tokens":-0}"#,
        r#"{"input_tokens":"3","output_tokens":null,"cache_creation_input_tokens":true}"#,
        r#"{"input_tokens":18446744073709551615,"cache_read_input_tokens":10}"#,
        r#"{"input_tokens":18446744073709551616}"#,
        r#"{"input_tokens":1e3,"output_tokens":2E0}"#,
        r#"{"input_tokens":3,"output_tokens":1e400}"#,
        r#"{"input_tokens":3,"output_tokens_details":{"thinking_tokens":2,"x":1e999}}"#,
        r#"{"input_tokens":0,"output_tokens_details":[{"thinking_tokens":1}]}"#,
        r#"{"output_tokens_details":null}"#,
        r#"{"output_tokens_details":"x"}"#,
        r#"{"input_tokens":8}"#,
        r#"{"input_\u0074okens":8,"output_tokens_details":{"thinking_\u0074okens":4}}"#,
        r#"{"input_tokens":2,"service_tier":"caf\u00e9 \ud83d\ude00 \n"}"#,
        r#"{ "input_tokens" : 2 , "output_tokens_details" : { "thinking_tokens" : 3 } }"#,
        r#"{}"#,
        r#"[]"#,
        r#"null"#,
        r#"12"#,
        r#""usage""#,
    ]
    .map(String::from)
    .to_vec();
    cases.extend(strict_only_failures(
        r#""input_tokens":3,"output_tokens":4"#,
    ));
    cases.extend(reserved_key_cases());
    // Balanced nesting just under the scan's limit still takes the typed read.
    let nested = format!(
        r#"{{"input_tokens":3,"x":{}1{}}}"#,
        "[".repeat(97),
        "]".repeat(97)
    );
    assert!(reads_like_value(&nested));
    assert_eq!(usage_view(&nested), Some((Some(3), None, None)));
    cases.push(nested);
    for text in &cases {
        assert_eq!(usage_view(text), usage_tree(text), "{text}");
    }
    for text in strict_only_failures(r#""input_tokens":3"#) {
        assert_eq!(usage_view(&text), None, "{text}");
    }
    assert_eq!(usage(Raw(None)).map(|u| u.input), None);
}

#[test]
fn permission_view_reads_what_the_value_tree_read() {
    let tree = |text: &str| {
        raw(text)
            .value()
            .is_some_and(|permission| permission["decision"] == "reject")
    };
    let mut cases: Vec<String> = [
        r#"{"decision":"reject"}"#,
        r#"{"decision":"reject","reason":"user"}"#,
        r#"{"decision":"accept"}"#,
        r#"{"decis\u0069on":"reject"}"#,
        r#"{"decision":"rej\u0065ct"}"#,
        r#"{"decision":"accept","decision":"reject"}"#,
        r#"{"decision":"reject","decision":"accept"}"#,
        r#"{"decision":["reject"]}"#,
        r#"{"decision":null}"#,
        r#"{}"#,
        r#"["reject"]"#,
        r#""reject""#,
        r#"null"#,
    ]
    .map(String::from)
    .to_vec();
    cases.extend(strict_only_failures(r#""decision":"reject""#));
    cases.extend(reserved_key_cases());
    cases.push(r#"{"decision":"reject","x":{"b":1,"$serde_json::private::RawValue":"7"}}"#.into());
    for text in &cases {
        assert_eq!(permission_rejected(raw(text)), tree(text), "{text}");
    }
    for text in strict_only_failures(r#""decision":"reject""#) {
        assert!(!permission_rejected(raw(&text)), "{text}");
    }
    assert!(!permission_rejected(Raw(None)));
}

#[test]
fn only_text_a_value_parse_reads_the_same_takes_the_typed_read() {
    for text in [
        r#"{"input_tokens":3,"cache_creation":{"ephemeral_5m_input_tokens":200,"ephemeral_1h_input_tokens":0},"service_tier":"standard","iterations":[{"input_tokens":3}]}"#,
        r#"{"decision":"reject","reason":"user"}"#,
        r#"{"a":1.25,"b":-0,"c":[[]]}"#,
    ] {
        assert!(reads_like_value(text), "{text}");
    }
    let mut refused = strict_only_failures(r#""input_tokens":3"#);
    refused.extend([r#"{"a":1e3}"#, r#"{"a":2.5E-1}"#, r#"{"a":"\n"}"#].map(String::from));
    refused.extend(reserved_key_cases());
    refused.push(format!(r#"{{"a":{}1{}}}"#, "[".repeat(99), "]".repeat(99)));
    for text in refused {
        assert!(!reads_like_value(&text), "{text}");
    }
    assert!(reads_like_value(&format!("[{}]", "9".repeat(299))));
}

/// serde_json's reserved key, where a typed read and a `Value` read part ways
/// (a repeated field makes the old retry sort it first).
fn reserved_key_cases() -> Vec<String> {
    [
        r#"{"input_tokens":1,"input_tokens":4,"output_tokens_details":{"thinking_tokens":2,"$serde_json::private::RawValue":0}}"#,
        r#"{"input_tokens":3,"x":{"a":1,"$serde_json::private::RawValue":"7"}}"#,
        r#"{"decision":"reject","decision":"reject","x":{"b":1,"$serde_json::private::RawValue":0}}"#,
    ]
    .map(String::from)
    .to_vec()
}

#[test]
fn strings_with_escapes_decode_once_and_the_same() {
    // The replaced reader: borrow, then decode owned when borrowing fails.
    let old = |text: &str| -> Option<String> {
        let text = raw(text).text()?;
        if !text.starts_with('"') {
            return None;
        }
        match serde_json::from_str::<&str>(text) {
            Ok(text) => Some(text.to_string()),
            Err(_) => serde_json::from_str::<String>(text).ok(),
        }
    };
    for text in [
        r#""plain""#,
        r#""""#,
        r#""line\nbreak""#,
        r#""quote \" inside""#,
        r#""back\\slash""#,
        r#""caf\u00e9""#,
        r#""\u00C9t\u00e9""#,
        r#""smile \ud83d\ude00""#,
        r#""lone \ud800""#,
        r#""lone \udc00 low""#,
        r#""été""#,
        r#""😀""#,
        r#""ünïcödé""#,
        r#"12"#,
        r#"null"#,
        r#"{"a":"\n"}"#,
    ] {
        let found = raw(text).str();
        assert_eq!(found.as_deref(), old(text).as_deref(), "{text}");
        if let Some(found) = found {
            // Text without an escape still borrows.
            assert_eq!(
                matches!(found, Cow::Borrowed(_)),
                !text.contains('\\'),
                "{text}"
            );
        }
    }
    assert_eq!(
        raw(r#""caf\u00e9 \ud83d\ude00""#).str().as_deref(),
        Some("caf\u{e9} \u{1f600}")
    );
}
