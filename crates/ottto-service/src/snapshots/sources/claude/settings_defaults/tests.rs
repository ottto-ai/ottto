//! How `env.CLAUDE_CODE_AUTO_COMPACT_WINDOW` resolves across the Claude Code
//! settings chain.

use super::{
    claude_settings_defaults_from_documents, ClaudeConfigDefaults, ClaudeConfigDefaultsOutcome,
    ClaudeDefaultsView,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The defaults for the user, local and managed files, lowest first.
fn resolve(user: &Value, local: Option<&Value>, managed: Option<&Value>) -> ClaudeConfigDefaults {
    let documents = [
        ("claude_code.settings", Some(user)),
        ("claude_code.settings_local", local),
        ("claude_code.managed_settings", managed),
    ];
    match claude_settings_defaults_from_documents(&documents, ClaudeDefaultsView::Runtime) {
        ClaudeConfigDefaultsOutcome::Configured(defaults) => *defaults,
        ClaudeConfigDefaultsOutcome::Unreadable => panic!("the user file was given"),
    }
}

fn env(value: Value) -> Value {
    json!({"env": {"CLAUDE_CODE_AUTO_COMPACT_WINDOW": value}})
}

/// The window and its source, then the per-model map and its source.
type Resolved = (
    Option<u64>,
    Option<String>,
    BTreeMap<String, u64>,
    Option<String>,
);

fn auto_compact(defaults: &ClaudeConfigDefaults) -> Resolved {
    let source = |field: &str| defaults.selector_sources.get(field).cloned();
    (
        defaults.auto_compact_tokens,
        source("auto_compact_tokens"),
        defaults.auto_compact_tokens_by_model.clone(),
        source("auto_compact_tokens_by_model"),
    )
}

/// [money] The env window beats the top-level and per-model windows, which
/// are then not reported. The highest file holding the key decides it: a
/// value Claude Code ignores there leaves the settings windows in force, not
/// a lower file's env. Only a string of digits with an optional `k` or `M`
/// counts; below 100k it is raised to 100k, above 10M it is not usable.
#[test]
fn the_env_window_resolves_as_claude_code_applies_it() {
    let user = json!({
        "autoCompactWindow": 400000,
        "modelSettings": {"claude-opus-5-5": {"autoCompactWindow": 500000}},
        "env": {"CLAUDE_CODE_AUTO_COMPACT_WINDOW": "300000"},
    });
    let env_wins = |tokens: u64, scope: &str| -> Resolved {
        (
            Some(tokens),
            Some(format!(
                "claude_code.{scope}.env.CLAUDE_CODE_AUTO_COMPACT_WINDOW"
            )),
            BTreeMap::new(),
            None,
        )
    };
    let settings_win: Resolved = (
        Some(400_000),
        Some("claude_code.settings.autoCompactWindow".to_string()),
        BTreeMap::from([("claude-opus-5-5".to_string(), 500_000)]),
        Some("claude_code.settings.modelSettings".to_string()),
    );
    let mut cases: Vec<(Option<Value>, Option<Value>, Resolved)> = vec![
        (None, None, env_wins(300_000, "settings")),
        (
            Some(json!({"env": {"OTHER_SETTING": "1"}})),
            None,
            env_wins(300_000, "settings"),
        ),
        (
            Some(env(json!("250000"))),
            None,
            env_wins(250_000, "settings_local"),
        ),
        (
            Some(env(json!("250000"))),
            Some(env(json!("200k"))),
            env_wins(200_000, "managed_settings"),
        ),
    ];
    for (value, tokens) in [
        ("200", 100_000),
        ("300k", 300_000),
        ("1M", 1_000_000),
        ("10M", 10_000_000),
    ] {
        cases.push((
            Some(env(json!(value))),
            None,
            env_wins(tokens, "settings_local"),
        ));
    }
    for unusable in [
        json!("abc"),
        json!("0"),
        json!(""),
        json!("300K"),
        json!("1.5M"),
        json!("20000000"),
        json!(300000),
        json!(null),
    ] {
        cases.push((Some(env(unusable)), None, settings_win.clone()));
    }
    for (local, managed, expected) in cases {
        let defaults = resolve(&user, local.as_ref(), managed.as_ref());
        assert_eq!(
            auto_compact(&defaults),
            expected,
            "local {local:?}, managed {managed:?}"
        );
        assert_eq!(
            defaults.selector_context.get("auto_compact_tokens"),
            expected.0.map(|tokens| tokens.to_string()).as_ref()
        );
    }
}

/// [behaviour] Only the one env key is read: another entry, including one
/// Claude Code acts on, is neither reported nor printable.
#[test]
fn other_env_entries_are_never_read() {
    let user = json!({
        "autoCompactWindow": 400000,
        "env": {"DISABLE_AUTO_COMPACT": "1", "SYNTHETIC_TOKEN": "sentinel-env-value"},
    });
    let defaults = resolve(&user, None, None);
    assert_eq!(defaults.auto_compact_tokens, Some(400_000));
    assert_eq!(defaults.auto_compact_enabled, None);
    let printed = format!("{defaults:?}");
    for text in ["sentinel", "SYNTHETIC_TOKEN", "DISABLE_AUTO_COMPACT"] {
        assert!(!printed.contains(text), "{text}");
    }
}

/// [behaviour] Printing resolved defaults shows no model key or text value.
#[test]
fn printed_defaults_show_no_model_key() {
    let user = json!({
        "model": "sk-synthetic-sentinel",
        "effortLevel": "high",
        "modelSettings": {"sk-synthetic-sentinel": {"autoCompactWindow": 450000, "effortLevel": "low"}},
    });
    let defaults = resolve(&user, None, None);
    assert_eq!(defaults.auto_compact_tokens_by_model.len(), 1);
    let printed = format!(
        "{defaults:?} {:?}",
        ClaudeConfigDefaultsOutcome::Configured(Box::new(defaults.clone()))
    );
    assert!(!printed.contains("sk-synthetic"), "{printed}");
    assert!(
        printed.contains("auto_compact_tokens_by_model: 1"),
        "{printed}"
    );
}
