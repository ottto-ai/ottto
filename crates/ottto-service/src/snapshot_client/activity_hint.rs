//! Live activity capabilities and tolerant decoding of optional hint fields.
use super::*;

/// The first day whose names go, from both of the server's fields. `i32::MIN`
/// when it sets no limit, and None for anything else.
fn names_first_day(state: Option<&Value>, day: Option<&Value>) -> Option<i32> {
    match (state?.as_str()?, day?) {
        ("every_day", Value::Null) => Some(i32::MIN),
        ("from_day", Value::String(day)) => {
            let form = &time::format_description::well_known::Iso8601::DATE;
            Some(time::Date::parse(day, form).ok()?.to_julian_day())
        }
        _ => None,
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
    hint.account_reads_enabled = value
        .get("account_reads_enabled")
        .map(|enabled| enabled.as_bool().unwrap_or(false));
    hint.account_reads_report_accepted = value
        .get("local_account_reads_contract")
        .and_then(Value::as_str)
        == Some("local_account_reads.v1");
    hint.host_dispatch_supported = flag("host_dispatch_supported") == Some(true);
    hint.entrypoint_inherited_supported = flag("entrypoint_inherited_supported") == Some(true);
    hint.scheduled_task_inventory_contract = text("scheduled_task_inventory_contract");
    hint.task_epoch = value["task_epoch"].as_i64().filter(|&e| e >= 0);
    hint.launchd_schedule = value["launchd_schedule_contract"] == "launchd_schedule.v1";
    if hint.task_epoch.is_none() && (!value["task_epoch"].is_null() || hint.launchd_schedule) {
        hint.scheduled_task_inventory_contract = None;
    }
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
    hint.session_days_file_reads_ok = flag("session_days_file_reads_ok") == Some(true);
    hint.session_days_file_costs_ok = flag("session_days_file_costs_ok") == Some(true);
    hint.session_days_home_files_ok = flag("session_days_home_files_ok") == Some(true);
    hint.session_days_large_outputs_ok = flag("session_days_large_outputs_ok") == Some(true);
    hint.session_days_extra_calls_ok = flag("session_days_extra_calls_ok") == Some(true);
    hint.session_days_skill_list_cut_ok = flag("session_days_skill_list_cut_ok") == Some(true);
    hint.session_days_token_types_ok = value
        .get("session_days_token_types_ok")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    hint.window_labels_on_since = text("window_labels_on_since");
    hint.names_first_day = names_first_day(
        value.get("names_first_day_state"),
        value.get("names_first_day"),
    );
    hint.history_start_at = text("history_start_at")
        .as_deref()
        .and_then(crate::backfill::parse_rfc3339);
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

impl SnapshotApiClient {
    /// Hands a hint of this client's server to the account reads setting.
    pub(crate) fn note_account_reads(
        &self,
        device_id: &str,
        requested_at: std::time::Instant,
        hint: &ActivityHintResponse,
    ) {
        crate::agent_status::note_account_reads_answer(
            device_id,
            requested_at,
            hint.account_reads_enabled,
            hint.account_reads_report_accepted
                .then_some(self.api_base_url.as_str()),
        );
    }

    /// The account reads state for a health report sent now by this client.
    pub(crate) fn account_reads_report(&self, device_id: &str) -> Option<bool> {
        crate::agent_status::account_reads_report(&self.api_base_url, device_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [behaviour] Only an absent field means "not stated"; a value that is no
    /// boolean never lets account reads run.
    #[test]
    fn account_reads_field_is_on_off_or_absent() {
        let mut value = json!({
            "source":"codex", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z"
        });
        let decoded = |value: &Value| {
            decode_activity_hint(value.clone())
                .unwrap()
                .account_reads_enabled
        };
        assert_eq!(decoded(&value), None);
        for (sent, expected) in [
            (json!(true), true),
            (json!(false), false),
            (json!("true"), false),
            (Value::Null, false),
        ] {
            value["account_reads_enabled"] = sent;
            assert_eq!(decoded(&value), Some(expected));
        }
    }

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
            value["session_days_file_reads_ok"] = flag.clone();
            value["session_days_file_costs_ok"] = flag.clone();
            value["session_days_home_files_ok"] = flag.clone();
            value["session_days_large_outputs_ok"] = flag.clone();
            value["session_days_extra_calls_ok"] = flag.clone();
            value["session_days_skill_list_cut_ok"] = flag.clone();
            let hint = decode_activity_hint(value.clone()).unwrap();
            assert_eq!(hint.session_days, Some(true));
            assert_eq!(hint.session_days_skills_cache_ok, flag == true);
            assert_eq!(hint.session_days_file_reads_ok, flag == true);
            assert_eq!(hint.session_days_file_costs_ok, flag == true);
            assert_eq!(hint.session_days_home_files_ok, flag == true);
            assert_eq!(hint.session_days_large_outputs_ok, flag == true);
            assert_eq!(hint.session_days_extra_calls_ok, flag == true);
            assert_eq!(hint.session_days_skill_list_cut_ok, flag == true);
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

    /// Names go from the server's day, and never on a guess.
    #[test]
    fn the_first_day_with_names_is_read_from_both_fields() {
        let day = time::Date::from_calendar_date(2025, time::Month::March, 10).unwrap();
        for (state, sent, first) in [
            (
                json!("from_day"),
                json!("2025-03-10"),
                Some(day.to_julian_day()),
            ),
            (json!("every_day"), Value::Null, Some(i32::MIN)),
            (json!("every_day"), json!("2025-03-09"), None),
            (json!("from_day"), Value::Null, None),
            (json!("from_day"), json!("2025-02-30"), None),
            (json!("labels_off"), Value::Null, None),
            (json!("unknown"), Value::Null, None),
            (json!("a_later_state"), json!("2025-03-10"), None),
        ] {
            assert_eq!(
                names_first_day(Some(&state), Some(&sent)),
                first,
                "{state} {sent}"
            );
        }
        // An older server, and half an answer.
        assert_eq!(names_first_day(None, None), None);
        assert_eq!(names_first_day(Some(&json!("every_day")), None), None);
    }

    /// [behaviour] Only a time with its zone is a start. Anything else, also a
    /// server that does not send the field, names none.
    #[test]
    fn a_history_start_is_a_time_or_none() {
        let mut value = json!({
            "source":"codex", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z"
        });
        let start = |value: &Value| {
            let hint = decode_activity_hint(value.clone()).unwrap();
            hint.history_start_at.map(|at| at.unix_timestamp())
        };
        assert_eq!(start(&value), None);
        for (sent, expected) in [
            (json!("1970-01-02T00:00:00.500000Z"), Some(86_400)),
            (json!("1970-01-02T02:00:00+02:00"), Some(86_400)),
            (json!("1970-01-02T00:00:00"), None),
            (json!("1970-01-02"), None),
            (json!(86_400), None),
            (Value::Null, None),
        ] {
            value["history_start_at"] = sent;
            assert_eq!(start(&value), expected);
        }
    }
}
