//! Live activity capabilities and tolerant decoding of optional hint fields.
use super::*;

/// Since when readable labels are on, from `labels_switched_on_at` of the live
/// response. Only an explicit null means nobody ever switched them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LabelsSwitch {
    /// Not sent, not readable here, or not readable for the server (which then
    /// sends the last day of year 9999).
    #[default]
    Unknown,
    Never,
    /// Unix seconds.
    At(i64),
}

crate::heap_layout_bound::no_heap!(true; LabelsSwitch);

impl LabelsSwitch {
    fn read(value: Option<&Value>) -> Self {
        match value {
            Some(Value::Null) => Self::Never,
            Some(Value::String(at)) => {
                time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)
                    .ok()
                    .filter(|at| at.year() < 9999)
                    .map_or(Self::Unknown, |at| Self::At(at.unix_timestamp()))
            }
            _ => Self::Unknown,
        }
    }
}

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
    hint.entrypoint_inherited_supported = flag("entrypoint_inherited_supported") == Some(true);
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
            Some(true)
        }
        None | Some(Value::Null | Value::String(_)) => Some(false),
        _ => None,
    };
    hint.session_days_skills_cache_ok = flag("session_days_skills_cache_ok") == Some(true);
    hint.session_days_token_types_ok = value
        .get("session_days_token_types_ok")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    hint.window_labels_on_since = text("window_labels_on_since");
    hint.labels_switched_on_at = LabelsSwitch::read(value.get("labels_switched_on_at"));
    // An answer whose own time cannot be read cannot be told from an older one.
    let timed = time::OffsetDateTime::parse(
        &hint.server_time,
        &time::format_description::well_known::Rfc3339,
    );
    if timed.is_err() {
        hint.labels_switched_on_at = LabelsSwitch::Unknown;
    }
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
        value["context_composition_session_days_contract"] = json!(42);
        assert_eq!(
            decode_activity_hint(value.clone()).unwrap().session_days,
            None
        );
        value["context_composition_session_days_contract"] =
            json!("context_composition_session_days:v2");
        let older = decode_activity_hint(value.clone()).unwrap();
        assert_eq!(older.session_days, Some(true));
        assert!(!older.session_days_skills_cache_ok);
        assert_eq!(older.session_days_token_types_ok, 0);
        for flag in [json!(true), json!(false), json!("true"), Value::Null] {
            value["session_days_skills_cache_ok"] = flag.clone();
            let hint = decode_activity_hint(value.clone()).unwrap();
            assert_eq!(hint.session_days, Some(true));
            assert_eq!(hint.session_days_skills_cache_ok, flag == true);
        }
        value["session_days_skills_cache_ok"] = json!(false);
        // A number: the lowest counting rules the server accepts. Anything
        // else, a plain yes included, accepts none.
        let answers = [
            (json!(2), 2),
            (json!(1), 1),
            (json!(0), 0),
            (json!(true), 0),
            (json!("1"), 0),
            (json!(-1), 0),
            (json!(1.5), 0),
            (Value::Null, 0),
        ];
        for (flag, least) in answers {
            value["session_days_token_types_ok"] = flag;
            let hint = decode_activity_hint(value.clone()).unwrap();
            assert_eq!(hint.session_days, Some(true));
            assert!(!hint.session_days_skills_cache_ok);
            assert_eq!(hint.session_days_token_types_ok, least);
            assert!(serde_json::to_value(hint)
                .unwrap()
                .get("session_days_token_types_ok")
                .is_none());
        }
        assert_eq!(older.window_labels_on_since, None);
        for stamp in [Value::Null, json!(42)] {
            value["window_labels_on_since"] = stamp;
            let hint = decode_activity_hint(value.clone()).unwrap();
            assert_eq!(hint.session_days, Some(true));
            assert_eq!(hint.window_labels_on_since, None);
        }
        let since = "2025-12-31T23:59:59.123456Z";
        value["window_labels_on_since"] = json!(since);
        for changed in ["2025-12-31T23:59:59Z", "2026-01-01T00:00:00Z"] {
            value["window_counts_changed_at"] = json!(changed);
            let hint = decode_activity_hint(value.clone()).unwrap();
            assert_eq!(hint.session_days, Some(true));
            assert_eq!(hint.window_labels_on_since.as_deref(), Some(since));
            assert!(serde_json::to_value(hint)
                .unwrap()
                .get("window_labels_on_since")
                .is_none());
        }
    }

    /// [behaviour] Only an explicit null says "never switched".
    #[test]
    fn a_labels_switch_is_never_guessed() {
        let mut value = json!({
            "source":"codex", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z",
        });
        let read = |value: &Value| {
            decode_activity_hint(value.clone())
                .unwrap()
                .labels_switched_on_at
        };
        assert_eq!(read(&value), LabelsSwitch::Unknown);
        for (sent, expected) in [
            (Value::Null, LabelsSwitch::Never),
            (json!("1970-01-02T00:00:00.5Z"), LabelsSwitch::At(86_400)),
            (json!("1970-01-02T02:00:00+02:00"), LabelsSwitch::At(86_400)),
            (json!("9999-12-31T00:00:00Z"), LabelsSwitch::Unknown),
            (json!("soon"), LabelsSwitch::Unknown),
            (json!(42), LabelsSwitch::Unknown),
        ] {
            value["labels_switched_on_at"] = sent;
            assert_eq!(read(&value), expected, "{value}");
        }
        // Without a readable time of its own the answer says nothing.
        value["labels_switched_on_at"] = Value::Null;
        value["server_time"] = json!("soon");
        assert_eq!(read(&value), LabelsSwitch::Unknown);
        // A stored hint keeps no switch time: every pass reads its own.
        let stored = serde_json::to_value(decode_activity_hint(value).unwrap()).unwrap();
        assert!(stored.get("labels_switched_on_at").is_none());
    }
}
