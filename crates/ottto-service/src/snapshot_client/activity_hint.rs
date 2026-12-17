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
    hint.config_root_sources = value
        .get("config_root_sources")
        .and_then(Value::as_array)
        .and_then(|names| {
            names
                .iter()
                .map(|name| name.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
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
            (Value::Null, vec![]),
            (json!("codex"), vec![]),
            (json!(["codex", false]), vec![]),
            (
                json!(["claude_code", "codex"]),
                vec!["claude_code", "codex"],
            ),
        ] {
            let hint = decode_activity_hint(json!({
                "source":"codex", "server_time":"2026-01-01T00:00:00Z",
                "record_count_15m":0, "record_count_24h":0,
                "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
                "recommended_scan_after":"2026-01-01T00:05:00Z",
                "config_root_sources":names
            }))
            .unwrap();
            assert_eq!(hint.config_root_sources, expected);
            assert!(serde_json::to_value(hint)
                .unwrap()
                .get("config_root_sources")
                .is_none());
        }
    }
}
