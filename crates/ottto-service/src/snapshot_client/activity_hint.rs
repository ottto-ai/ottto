//! Live activity capabilities and tolerant decoding of optional hint fields.
use super::*;

/// Decodes a hint and tracks whether the server sent `workspace_labels_enabled`.
pub(crate) fn decode_activity_hint(value: Value) -> Result<ActivityHintResponse> {
    let mut hint = ActivityHintResponse::deserialize(&value)
        .map_err(|error| anyhow!("parse activity hint response failed: {error}"))?;
    hint.max_snapshot_item_bytes = value.get("max_snapshot_item_bytes").and_then(Value::as_u64);
    let text = |key| value.get(key).and_then(Value::as_str).map(str::to_owned);
    let flag = |key| value.get(key).and_then(Value::as_bool);
    hint.claude_otel_only_sessions_contract = text("claude_otel_only_sessions_contract");
    hint.claude_otel_only_pairing_floor = text("claude_otel_only_pairing_floor");
    hint.claude_otel_only_pairing_ceiling = text("claude_otel_only_pairing_ceiling");
    // A present non-string ceiling cannot be mistaken for an open window.
    if value
        .get("claude_otel_only_pairing_ceiling")
        .is_some_and(|v| !v.is_null() && !v.is_string())
    {
        hint.claude_otel_only_sessions_contract = None;
    }
    hint.workspace_labels_explicit = flag("workspace_labels_enabled");
    hint.codex_cloud_tasks_enabled = flag("codex_cloud_tasks_enabled").unwrap_or(false);
    hint.codex_cloud_tasks_contract = text("codex_cloud_tasks_contract");
    hint.host_dispatch_supported = flag("host_dispatch_supported") == Some(true);
    hint.scheduled_task_inventory_contract = text("scheduled_task_inventory_contract");
    hint.agent_memory_inventory_auto_compact =
        flag("agent_memory_inventory_auto_compact").unwrap_or(false);
    hint.agent_memory_inventory_folders = flag("agent_memory_inventory_folders").unwrap_or(false);
    hint.codex_footprint_login_enabled = value
        .get("codex_footprint_login_contract")
        .and_then(Value::as_str)
        == Some("codex_footprint_login.v1");
    // A malformed v2 hint cannot authorize a projection or withdraw an
    // already confirmed counting decision. Absence is an explicit stop.
    hint.session_days = match value.get("context_composition_session_days_contract") {
        Some(Value::String(contract)) if contract == "context_composition_session_days:v2" => {
            matches!(
                value.get("window_counts_changed_at"),
                Some(Value::String(_) | Value::Null)
            )
            .then_some(true)
        }
        None | Some(Value::Null | Value::String(_)) => Some(false),
        _ => None,
    };
    hint.window_counts_changed_at = text("window_counts_changed_at");
    hint.config_root_enabled = value
        .get("config_root_sources")
        .and_then(Value::as_array)
        .is_some_and(|names| {
            names.iter().all(Value::is_string)
                && names
                    .iter()
                    .any(|name| name.as_str() == Some(hint.source.as_str()))
        });
    Ok(hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [behaviour] A malformed element disables the whole field. A live
    /// opt-in cannot turn into consent on the next pass through cached JSON.
    #[test]
    fn config_roots_need_a_live_string_list() {
        for (names, expected) in [
            (Value::Null, false),
            (json!("codex"), false),
            (json!(["codex", false]), false),
            (json!(["claude_code", "Codex"]), false),
            (json!(["claude_code", "codex"]), true),
        ] {
            let hint = decode_activity_hint(json!({
                "source":"codex", "server_time":"2026-01-01T00:00:00Z",
                "record_count_15m":0, "record_count_24h":0,
                "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
                "recommended_scan_after":"2026-01-01T00:05:00Z",
                "config_root_sources":names
            }))
            .unwrap();
            assert_eq!(hint.config_root_enabled, expected);
            let cached = serde_json::to_value(hint).unwrap();
            assert!(cached.get("config_root_sources").is_none());
            assert!(cached.get("config_root_enabled").is_none());
        }
    }

    #[test]
    fn window_hint_distinguishes_disabled_from_undecodable() {
        let mut value = json!({
            "source":"codex", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z"
        });
        assert_eq!(
            decode_activity_hint(value.clone()).unwrap().session_days,
            Some(false)
        );
        value["context_composition_session_days_contract"] =
            json!("context_composition_session_days:v2");
        value["window_counts_changed_at"] = json!(42);
        assert_eq!(
            decode_activity_hint(value.clone()).unwrap().session_days,
            None
        );
        value["window_counts_changed_at"] = Value::Null;
        assert_eq!(
            decode_activity_hint(value).unwrap().session_days,
            Some(true)
        );
    }
}
