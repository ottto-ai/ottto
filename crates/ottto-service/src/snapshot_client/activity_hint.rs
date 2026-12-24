//! Live activity capabilities and tolerant decoding of optional hint fields.
use super::*;

/// The live response's two fields for the first UTC day whose names may go:
/// what applies, and the day when one does.
const NAMES_STATE: &str = "names_first_day_state";
const NAMES_FIRST_DAY: &str = "names_first_day";

/// The first UTC day whose names may go for this account on this Mac, as the
/// server decides it: the day after readable labels were last switched on,
/// and after this account last connected this Mac following another account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum NamesFrom {
    /// Not sent (an older server), not readable here, a state this build
    /// does not know, or the server has no date to give. Labels switched off
    /// read as this too: the label settings themselves say so.
    #[default]
    Unknown,
    /// Labels were never switched and no other account used this Mac before.
    EveryDay,
    /// Julian day.
    Day(i32),
}

crate::heap_layout_bound::no_heap!(true; NamesFrom);

impl NamesFrom {
    /// A day counts only with the state that carries one. The state that
    /// carries none counts only with the day's field there and empty, as the
    /// server always sends it: a missing field is not an answer.
    fn read(state: Option<&Value>, day: Option<&Value>) -> Self {
        match (state.and_then(Value::as_str), day) {
            (Some("every_day"), Some(Value::Null)) => Self::EveryDay,
            (Some("from_day"), Some(Value::String(day))) => {
                plain_date(day).map_or(Self::Unknown, |day| Self::Day(day.to_julian_day()))
            }
            _ => Self::Unknown,
        }
    }
}

/// `YYYY-MM-DD` and nothing else.
fn plain_date(text: &str) -> Option<time::Date> {
    let bytes = text.as_bytes();
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let (year, month, day) = (&text[..4], &text[5..7], &text[8..]);
    if !(digits(year) && digits(month) && digits(day)) {
        return None;
    }
    let month = time::Month::try_from(month.parse::<u8>().ok()?).ok()?;
    time::Date::from_calendar_date(year.parse().ok()?, month, day.parse().ok()?).ok()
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
    let number = |key| value.get(key).and_then(Value::as_u64).unwrap_or(0);
    hint.session_days_token_types_ok = number("session_days_token_types_ok");
    hint.session_days_recount_days = number("session_days_recount_days");
    hint.window_labels_on_since = text("window_labels_on_since");
    // The day after a change is never later than the day after the answer's
    // own. An answer whose time cannot be read, or a later day, says nothing.
    let answered = time::OffsetDateTime::parse(
        &hint.server_time,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .and_then(|at| at.checked_to_offset(time::UtcOffset::UTC))
    .map(|at| at.to_julian_day());
    let names = NamesFrom::read(value.get(NAMES_STATE), value.get(NAMES_FIRST_DAY));
    hint.names_first_day = match (names, answered) {
        (NamesFrom::Day(day), Some(today)) if day <= today.saturating_add(1) => names,
        (NamesFrom::EveryDay, Some(_)) => names,
        _ => NamesFrom::Unknown,
    };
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
        assert_eq!(older.session_days_recount_days, 0);
        for (field, days) in [
            (json!(0), 0),
            (json!(1), 1),
            (json!(14), 14),
            (json!(92), 92),
            (json!(93), 93),
            (json!(-1), 0),
            (json!(1.5), 0),
            (json!("14"), 0),
            (json!(true), 0),
            (Value::Null, 0),
        ] {
            value["session_days_recount_days"] = field;
            let hint = decode_activity_hint(value.clone()).unwrap();
            assert_eq!(hint.session_days_recount_days, days);
            assert!(serde_json::to_value(hint)
                .unwrap()
                .get("session_days_recount_days")
                .is_none());
        }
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

    /// [behaviour] The first day with names is read only from a plain date.
    #[test]
    fn the_first_day_with_names_is_never_guessed() {
        let mut value = json!({
            "source":"codex", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z",
        });
        let read = |value: &Value| decode_activity_hint(value.clone()).unwrap().names_first_day;
        // An older server sends neither field.
        assert_eq!(read(&value), NamesFrom::Unknown);
        let day = |y, m, d| {
            let month = time::Month::try_from(m).unwrap();
            NamesFrom::Day(
                time::Date::from_calendar_date(y, month, d)
                    .unwrap()
                    .to_julian_day(),
            )
        };
        for (state, sent, expected) in [
            (json!("from_day"), json!("2025-03-09"), day(2025, 3, 9)),
            (json!("from_day"), json!("1970-01-01"), day(1970, 1, 1)),
            // The day after the answer's own day is the latest there can be.
            (json!("from_day"), json!("2026-01-02"), day(2026, 1, 2)),
            (json!("from_day"), json!("2026-01-03"), NamesFrom::Unknown),
            (json!("from_day"), json!("9999-12-31"), NamesFrom::Unknown),
            (
                json!("from_day"),
                json!("2025-03-09T00:00:00Z"),
                NamesFrom::Unknown,
            ),
            (json!("from_day"), json!("2025-02-30"), NamesFrom::Unknown),
            (json!("from_day"), json!("soon"), NamesFrom::Unknown),
            (json!("from_day"), json!(""), NamesFrom::Unknown),
            (json!("from_day"), json!(42), NamesFrom::Unknown),
            (json!("from_day"), json!(true), NamesFrom::Unknown),
            (json!("from_day"), Value::Null, NamesFrom::Unknown),
            (json!("every_day"), Value::Null, NamesFrom::EveryDay),
            // A day belongs to one state only.
            (json!("every_day"), json!("2025-03-09"), NamesFrom::Unknown),
            (json!("labels_off"), Value::Null, NamesFrom::Unknown),
            (json!("labels_off"), json!("2025-03-09"), NamesFrom::Unknown),
            (json!("unknown"), Value::Null, NamesFrom::Unknown),
            (json!("unknown"), json!("2025-03-09"), NamesFrom::Unknown),
            // A state this build does not know, or one of another type.
            (json!("from_week"), json!("2025-03-09"), NamesFrom::Unknown),
            (json!("EVERY_DAY"), Value::Null, NamesFrom::Unknown),
            (json!(true), json!("2025-03-09"), NamesFrom::Unknown),
            (json!(1), Value::Null, NamesFrom::Unknown),
            (Value::Null, json!("2025-03-09"), NamesFrom::Unknown),
        ] {
            value[NAMES_STATE] = state;
            value[NAMES_FIRST_DAY] = sent;
            assert_eq!(read(&value), expected, "{value}");
        }
        // A day without its state says nothing, and neither does a state
        // without the day's field: the server always sends both.
        let mut bare = value.clone();
        bare.as_object_mut().unwrap().remove(NAMES_STATE);
        bare[NAMES_FIRST_DAY] = json!("2025-03-09");
        assert_eq!(read(&bare), NamesFrom::Unknown);
        bare.as_object_mut().unwrap().remove(NAMES_FIRST_DAY);
        for state in ["from_day", "every_day"] {
            bare[NAMES_STATE] = json!(state);
            assert_eq!(read(&bare), NamesFrom::Unknown, "{state}");
        }
        bare[NAMES_FIRST_DAY] = Value::Null;
        assert_eq!(read(&bare), NamesFrom::EveryDay);
        // Without a readable time of its own the answer says nothing.
        value[NAMES_STATE] = json!("from_day");
        value[NAMES_FIRST_DAY] = json!("2025-03-09");
        for time in ["soon", "9999-12-31T23:59:59-01:00"] {
            value["server_time"] = json!(time);
            assert_eq!(read(&value), NamesFrom::Unknown, "{time}");
            bare["server_time"] = json!(time);
            assert_eq!(read(&bare), NamesFrom::Unknown, "{time}");
        }
        // The answer's day is its UTC day, however its time is written.
        value[NAMES_FIRST_DAY] = json!("2026-01-03");
        value["server_time"] = json!("2026-01-02T01:00:00+02:00");
        assert_eq!(read(&value), NamesFrom::Unknown);
        value["server_time"] = json!("2026-01-01T23:00:00-02:00");
        assert_eq!(read(&value), day(2026, 1, 3));
        // A stored hint keeps no day: every pass reads its own.
        value["server_time"] = json!("2026-01-01T00:00:00Z");
        let stored = serde_json::to_value(decode_activity_hint(value).unwrap()).unwrap();
        assert!(stored.get(NAMES_FIRST_DAY).is_none());
        assert!(stored.get(NAMES_STATE).is_none());
    }
}
