//! Off-pass `thread_cpu_us`: the window's own thread CPU next to the process delta.
use super::super::*;

/// [behaviour] The thread clock reads on macOS and Linux, never runs backwards
/// and advances under a busy loop.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn thread_cpu_clock_is_monotonic_and_advances() {
    let start = thread_cpu_micros().expect("thread clock");
    let burned = burn_thread_cpu(2_000);
    assert!(burned >= 2_000);
    assert!(thread_cpu_micros().expect("thread clock") >= start + burned);
}

/// [regress] An off-pass row counts its own thread's CPU and not other threads':
/// the opening thread burns, then waits while a second thread burns more.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn offpass_thread_cpu_counts_the_opening_thread_only() {
    let ((own, other), rows) = capture(|| {
        let window = StageWindow::begin("codex", "offpass_codex_quota");
        let own = burn_thread_cpu(5_000);
        let other = std::thread::spawn(|| burn_thread_cpu(40_000))
            .join()
            .unwrap();
        drop(window);
        flush_offpass();
        (own, other)
    });
    let counts = &rows[0]["counts"];
    let thread = counts["thread_cpu_us"].as_u64().expect("thread cpu");
    assert!(thread >= own, "{thread} < own burn {own}");
    assert!(
        thread < own + other / 2,
        "{thread} took the other thread's {other}"
    );
    let process = counts["cpu_user_us"].as_u64().unwrap() + counts["cpu_sys_us"].as_u64().unwrap();
    assert!(
        process * 5 >= (own + other) * 4,
        "process delta {process} misses the burns"
    );
}

/// [regress] Thread CPU folds exactly and is always serialized; an unavailable
/// worker or an overflow nulls only it, and the legacy fields keep their bytes.
#[test]
fn offpass_thread_cpu_folds_and_always_serializes() {
    let counts = |thread_cpu_us| OffpassCounts {
        count: 1,
        cpu_user_us: Some(2),
        cpu_sys_us: Some(5),
        thread_cpu_us,
        wall_max_us: 7,
        control: BTreeMap::new(),
        pass_overlap: false,
    };
    let legacy = serde_json::to_string(&counts(Some(9))).unwrap();
    assert_eq!(
        legacy.replace(r#""thread_cpu_us":9,"#, ""),
        r#"{"count":1,"cpu_user_us":2,"cpu_sys_us":5,"wall_max_us":7}"#
    );
    let cases = [
        ("offpass_cloud_sessions", [Some(0), Some(0)], Some(0_u64)),
        ("offpass_codex_quota", [Some(3), Some(4)], Some(7)),
        ("offpass_agent_status", [Some(3), None], None),
        ("offpass_mcp_inventory", [Some(u64::MAX), Some(1)], None),
    ];
    let (_, rows) = capture(|| {
        for (stage, parts, _) in cases {
            for part in parts {
                aggregate_offpass(Record {
                    schema_version: SCHEMA_VERSION,
                    process_id: std::process::id(),
                    stage,
                    source: Source::CODEX,
                    observation: Observation::between(7, None, None),
                    counts: counts(part),
                });
            }
        }
        let mut unavailable = StageWindow::begin("pi", "offpass_hint");
        unavailable.add_worker_cpu(None);
        drop(unavailable);
        flush_offpass();
    });
    for (stage, _, folded) in cases {
        let row = rows.iter().find(|row| row["stage"] == stage).unwrap();
        let thread = row["counts"].get("thread_cpu_us").expect("key present");
        assert_eq!(*thread, serde_json::json!(folded), "{stage}");
        assert_eq!(
            (
                row["counts"]["cpu_user_us"].as_u64(),
                row["counts"]["cpu_sys_us"].as_u64()
            ),
            (Some(4), Some(10))
        );
    }
    let hint = rows
        .iter()
        .find(|row| row["stage"] == "offpass_hint")
        .unwrap();
    assert!(hint["counts"]
        .get("thread_cpu_us")
        .expect("key present")
        .is_null());
}
