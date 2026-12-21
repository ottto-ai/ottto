//! The typed line reads equal the `Value` reads they replace.

use super::super::claude::{permission_rejected, usage};
use super::super::decode::Raw;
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
fn usage_view_reads_what_the_value_tree_read() {
    let cases = [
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
        r#"{"input_tokens":0,"output_tokens_details":[{"thinking_tokens":1}]}"#,
        r#"{"output_tokens_details":null}"#,
        r#"{"output_tokens_details":"x"}"#,
        r#"{"input_tokens":8}"#,
        r#"{ "input_tokens" : 2 , "output_tokens_details" : { "thinking_tokens" : 3 } }"#,
        r#"{}"#,
        r#"[]"#,
        r#"null"#,
        r#"12"#,
        r#""usage""#,
    ];
    for text in cases {
        assert_eq!(usage_view(text), usage_tree(text), "{text}");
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
    for text in [
        r#"{"decision":"reject"}"#,
        r#"{"decision":"reject","reason":"user"}"#,
        r#"{"decision":"accept"}"#,
        r#"{"decision":"reject"}"#,
        r#"{"decision":"accept","decision":"reject"}"#,
        r#"{"decision":"reject","decision":"accept"}"#,
        r#"{"decision":["reject"]}"#,
        r#"{"decision":null}"#,
        r#"{}"#,
        r#"["reject"]"#,
        r#""reject""#,
        r#"null"#,
    ] {
        assert_eq!(permission_rejected(raw(text)), tree(text), "{text}");
    }
    assert!(!permission_rejected(Raw(None)));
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
        r#""été""#,
        r#""😀""#,
        r#""back\\slash""#,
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
}
