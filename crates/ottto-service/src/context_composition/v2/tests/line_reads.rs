//! Claude usage counts and typed reads of raw line fields.

use super::super::claude::{permission_rejected, usage};
use super::super::decode::{reads_like_value, Raw};
use serde_json::value::RawValue;
use std::borrow::Cow;

fn raw(text: &str) -> Raw<'_> {
    Raw(Some(
        serde_json::from_str::<&RawValue>(text).expect("valid JSON"),
    ))
}

fn usage_counts(text: &str) -> Option<(Option<u64>, Option<u64>, Option<u64>)> {
    usage(&raw(text).value()?).map(|u| (u.input, u.output, u.thinking))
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
    assert_eq!(usage_counts(only), Some((None, Some(0), None)));
    assert_eq!(
        usage_counts(r#"{"input_tokens":0}"#),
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
fn usage_reads_prompt_output_and_thinking_counts() {
    for (text, expected) in [
        // A prompt is input plus cache read plus cache write; a repeated
        // field takes its last value.
        (
            r#"{"input_tokens":1,"input_tokens":3,"cache_read_input_tokens":10,"cache_creation_input_tokens":7,"output_tokens":40,"output_tokens_details":{"thinking_tokens":5}}"#,
            Some((Some(20), Some(40), Some(5))),
        ),
        // A stated split by lifetime wins over the flat total.
        (
            r#"{"input_tokens":3,"cache_creation_input_tokens":9,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":5}}"#,
            Some((Some(10), None, None)),
        ),
        (
            r#"{"input_tokens":3,"cache_creation":{"ephemeral_1h_input_tokens":5}}"#,
            Some((Some(8), None, None)),
        ),
        (
            r#"{"input_tokens":18446744073709551615,"cache_read_input_tokens":10}"#,
            Some((Some(u64::MAX), None, None)),
        ),
        // Only a whole number that fits is a count.
        (
            r#"{"input_tokens":1.0,"output_tokens":-1,"cache_read_input_tokens":-0}"#,
            Some((None, None, None)),
        ),
        (
            r#"{"input_tokens":0,"output_tokens_details":[{"thinking_tokens":1}]}"#,
            Some((Some(0), None, None)),
        ),
        (r#"{}"#, Some((None, None, None))),
        (r#"[]"#, None),
    ] {
        assert_eq!(usage_counts(text), expected, "{text}");
    }
    // Usage a whole parse refuses, or no usage at all, gives no counts.
    for text in strict_only_failures(r#""input_tokens":3"#) {
        assert_eq!(usage_counts(&text), None, "{text}");
    }
    assert!(Raw(None).value().is_none());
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
    // Balanced nesting just under the scan's limit still takes the typed read.
    assert!(reads_like_value(&format!(
        r#"{{"input_tokens":3,"x":{}1{}}}"#,
        "[".repeat(97),
        "]".repeat(97)
    )));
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
