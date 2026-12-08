//! Codex runtime defaults read from `~/.codex/config.toml`.

use serde_json::Value;
use std::collections::BTreeMap;
use toml_edit::{DocumentMut, Item};

use crate::snapshots::{insert_selector_raw, SelectorCapture};

/// Display-safe Codex runtime defaults parsed from `~/.codex/config.toml`.
///
/// These are configured defaults, not evidence a session actually ran with
/// them. `selector_context`/`selector_sources` carry the raw config-derived
/// values with their `codex.config.*` provenance so downstream layers can keep
/// defaults separate from observed selector evidence.
///
/// `auto_compact_tokens` is the top-level `model_auto_compact_token_limit` as
/// configured; Codex may still clamp it to the model's window. `model_context_window`,
/// which moves the limit Codex derives when none is set, rides in
/// `selector_context` under its own key. Only the top level of this file is
/// read; profiles are outside this collector's scope. Absent means Codex's own
/// default for the model.
#[derive(Debug, Clone, Default)]
pub(crate) struct CodexConfigDefaults {
    pub model: Option<String>,
    pub service_tier: Option<String>,
    pub reasoning_effort: Option<String>,
    pub approval_policy: Option<String>,
    pub fast_mode: Option<bool>,
    pub fast_default_opt_out: bool,
    pub auto_compact_tokens: Option<u64>,
    pub selector_context: BTreeMap<String, String>,
    pub selector_sources: BTreeMap<String, String>,
}

impl CodexConfigDefaults {
    /// Effective Fast default for display. `service_tier` is authoritative when
    /// set; otherwise fall back to the legacy `[features].fast_mode` flag minus
    /// any fast-default opt-out. Returns `None` when nothing in config implies a
    /// tier, so the UI can stay quiet rather than guess.
    pub(crate) fn display_fast_mode(&self) -> Option<bool> {
        if let Some(tier) = self.service_tier.as_deref() {
            match tier.trim().to_ascii_lowercase().as_str() {
                "priority" | "fast" | "premium" => return Some(true),
                "default" | "standard" | "flex" | "batch" => return Some(false),
                _ => {}
            }
        }
        match self.fast_mode {
            Some(true) => Some(!self.fast_default_opt_out),
            Some(false) => Some(false),
            None => {
                if self.fast_default_opt_out {
                    Some(false)
                } else {
                    None
                }
            }
        }
    }
}

pub(crate) fn parse_codex_config_defaults(raw: &str) -> Option<CodexConfigDefaults> {
    let document = raw.parse::<DocumentMut>().ok()?;
    let read_top_str = |key: &str| {
        document
            .get(key)
            .and_then(Item::as_value)
            .and_then(|value| value.as_str())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let model = read_top_str("model").or_else(|| read_top_str("default_model"));
    let service_tier = read_top_str("service_tier");
    let reasoning_effort =
        read_top_str("model_reasoning_effort").or_else(|| read_top_str("reasoning_effort"));
    let approval_policy = read_top_str("approval_policy");
    let fast_mode = document
        .get("features")
        .and_then(Item::as_table_like)
        .and_then(|table| table.get("fast_mode"))
        .and_then(Item::as_value)
        .and_then(|value| value.as_bool());
    let top_level_opt_out = document
        .get("fast_default_opt_out")
        .and_then(Item::as_value)
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let notice_opt_out = document
        .get("notice")
        .and_then(Item::as_table_like)
        .and_then(|table| table.get("fast_default_opt_out"))
        .and_then(Item::as_value)
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let fast_default_opt_out = top_level_opt_out || notice_opt_out;
    let read_top_tokens = |key: &str| {
        document
            .get(key)
            .and_then(Item::as_value)
            .and_then(|value| value.as_integer())
            .and_then(|tokens| u64::try_from(tokens).ok())
            .filter(|tokens| *tokens > 0)
    };
    let auto_compact_tokens = read_top_tokens("model_auto_compact_token_limit");
    let mut selector = codex_config_selector(&document);
    if let Some(tokens) = auto_compact_tokens {
        insert_selector_raw(
            &mut selector,
            "auto_compact_tokens",
            "codex.config.model_auto_compact_token_limit",
            &Value::from(tokens),
        );
    }
    if let Some(tokens) = read_top_tokens("model_context_window") {
        insert_selector_raw(
            &mut selector,
            "model_context_window",
            "codex.config.model_context_window",
            &Value::from(tokens),
        );
    }
    let has_any = model.is_some()
        || service_tier.is_some()
        || reasoning_effort.is_some()
        || approval_policy.is_some()
        || fast_mode.is_some()
        || fast_default_opt_out
        || auto_compact_tokens.is_some()
        || !selector.context.is_empty();
    if !has_any {
        return None;
    }
    Some(CodexConfigDefaults {
        model,
        service_tier,
        reasoning_effort,
        approval_policy,
        fast_mode,
        fast_default_opt_out,
        auto_compact_tokens,
        selector_context: selector.context,
        selector_sources: selector.sources,
    })
}

fn codex_config_selector(document: &DocumentMut) -> SelectorCapture {
    let mut selector = SelectorCapture::default();
    if let Some(service_tier) = document
        .get("service_tier")
        .and_then(Item::as_value)
        .and_then(|value| value.as_str())
    {
        let value = Value::String(service_tier.to_string());
        insert_selector_raw(
            &mut selector,
            "service_tier",
            "codex.config.service_tier",
            &value,
        );
    }
    if let Some(fast_mode) = document
        .get("features")
        .and_then(Item::as_table_like)
        .and_then(|table| table.get("fast_mode"))
        .and_then(Item::as_value)
        .and_then(|value| value.as_bool())
    {
        let value = Value::Bool(fast_mode);
        insert_selector_raw(
            &mut selector,
            "mode",
            "codex.config.features.fast_mode",
            &value,
        );
    }
    let top_level_fast_default_opt_out = document
        .get("fast_default_opt_out")
        .and_then(Item::as_value)
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let notice_fast_default_opt_out = document
        .get("notice")
        .and_then(Item::as_table_like)
        .and_then(|table| table.get("fast_default_opt_out"))
        .and_then(Item::as_value)
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let fast_default_opt_out_source = if top_level_fast_default_opt_out {
        Some("codex.config.fast_default_opt_out")
    } else if notice_fast_default_opt_out {
        Some("codex.config.notice.fast_default_opt_out")
    } else {
        None
    };
    if selector.is_empty() {
        let Some(source) = fast_default_opt_out_source else {
            return selector;
        };
        let standard = Value::String("standard".to_string());
        insert_selector_raw(&mut selector, "service_tier", source, &standard);
        insert_selector_raw(&mut selector, "mode", source, &standard);
    }
    selector
}
