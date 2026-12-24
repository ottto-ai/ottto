//! Names in the daily upload: only those of the days since the first one the
//! server allows.
use super::*;
use crate::context_composition::v2::upload::{names_first, ALL_DAYS};

const FOLDER: &str = "quiet-folder";
/// What each day's session uses: server, tool and file all carry the word.
const BEFORE: &str = "amber";
const AFTER: &str = "cedar";

/// `FolderResolver` for a folder that has a label.
struct Labelled;

impl ScopeResolver for Labelled {
    fn resolve(&mut self, cwd: &Path) -> Option<(String, ScopeInfo)> {
        let (scope, mut info) = FolderResolver::default().resolve(cwd)?;
        info.identity.workspace_label = Some(FOLDER.into());
        Some((scope, info))
    }
}

struct Folder {
    env: Env,
    sent: Capture,
    first: Day,
    start: Option<Day>,
}

fn date(n: i64) -> OffsetDateTime {
    base_now() + time::Duration::days(n - 25)
}

fn day(n: i64) -> Day {
    day_of(date(n).date())
}

impl Folder {
    /// Names may go from day `first` on.
    fn new(name: &str, first: Day) -> Self {
        let env = Env::uninstalled(name);
        env.install(date(0) - time::Duration::days(1));
        Self {
            env,
            sent: Capture::default(),
            first,
            start: None,
        }
    }

    /// Session `session` calls one add-on tool and reads one file on day `n`.
    fn work(&self, n: i64, session: &str, word: &str) {
        let (cwd, date, id) = (self.env.cwd(), date(n).date(), n as u32 * 2 + 1);
        let mut records = claude_turn(&cwd, date, id);
        records[1]["message"]["content"][0]["name"] = json!(format!("mcp__{word}__lookup"));
        // The session's largest result, so it is also the session's top tool.
        records[2]["message"]["content"][0]["content"] = json!("row ".repeat(1000));
        let file = format!("{cwd}/{word}.md");
        records.extend(claude_read_turn(&cwd, date, id + 1, &file));
        let path = self.env.root.join(format!("p/{session}.jsonl"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap()
            .write_all(body(&as_session(records, session)).as_bytes())
            .unwrap();
    }

    /// One pass on day `n`: the body it uploaded, if any.
    fn pass(&mut self, n: i64) -> Option<Value> {
        let (now, sent) = (date(n), self.sent.payloads.len());
        let mut run = Run {
            clock: &self.env.clock,
            roster: None,
            start_verdicts: crate::snapshots::start_verdict_store::load(
                &self.env.state,
                "synthetic-destination",
                now.unix_timestamp(),
            ),
            state_dir: self.env.state.clone(),
            now,
            deadline: Instant::now() + Duration::from_secs(120),
            resolver: &mut Labelled,
            repair_left: REPAIR_BYTES_PER_DAY,
            repair_budget: REPAIR_BYTES_PER_DAY,
            large_turn: None,
            large_set_aside: None,
        };
        let target = UploadTarget {
            uploader: &mut self.sent,
            machine_id: "machine-test",
            destination: "device-a",
            policy: Default::default(),
            details_enabled: true,
            names_withheld: true,
            names_first: self.first,
            start: self.start,
        };
        run_source(
            &mut run,
            Source::Claude,
            from_ref(&self.env.root),
            Some(target),
            None,
        );
        let body = self.sent.payloads[sent..].last().cloned();
        if let Some(body) = &body {
            check_server_rules(body).unwrap();
        }
        body
    }
}

fn rows<'a>(body: &'a Value, list: &str) -> &'a Vec<Value> {
    body[list].as_array().unwrap()
}

/// Tokens of add-on parts in a window: without a server name, and with one.
fn addons(body: &Value, window: &str) -> (u64, u64) {
    let tokens = |named: bool| {
        rows(body, "parts")
            .iter()
            .filter(|row| row["part"] == "addon" && row["window"] == window)
            .filter(|row| row.get("server").is_some() == named)
            .map(|row| row["tokens_entered_est"].as_u64().unwrap())
            .sum()
    };
    (tokens(false), tokens(true))
}

/// The sessions whose largest tool is named.
fn named_sessions(body: &Value, list: &str) -> Vec<String> {
    let mut ids: Vec<String> = rows(body, list)
        .iter()
        .filter(|row| row.get("top_tool").is_some())
        .map(|row| row["source_session_id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

/// Every kind of name waits for its day, and every total goes from the start.
#[test]
fn names_go_only_from_the_first_allowed_day() {
    let mut folder = Folder::new("names-from-day", day(2));
    folder.work(0, "s1", BEFORE);
    folder.pass(0).expect("the counted day uploads");
    folder.work(1, "s2", BEFORE);
    let before = folder.pass(1).expect("the counted days upload");
    assert!(!before.to_string().contains(BEFORE), "{before}");
    assert!(!before.to_string().contains(FOLDER), "{before}");
    assert!(rows(&before, "tools").is_empty());
    let (two, _) = addons(&before, "30d");
    let one = two / 2;
    assert!(one > 0);
    // The day alone sends no quiet folder again.
    assert_eq!(folder.pass(2), None);

    // A new session, and one that also ran before.
    folder.work(2, "s3", AFTER);
    folder.work(2, "s1", AFTER);
    let after = folder.pass(2).expect("new work uploads");
    folder.work(8, "s4", AFTER);
    let week = folder.pass(8).expect("new work uploads");
    folder.work(30, "s5", AFTER);
    let nearly = folder.pass(30).expect("new work uploads");
    folder.work(31, "s6", AFTER);
    let month = folder.pass(31).expect("new work uploads");
    for body in [&after, &week, &nearly, &month] {
        assert!(!body.to_string().contains(BEFORE), "{body}");
        assert_eq!(body["workspace_label"], FOLDER);
    }

    // Tools count from the first allowed day, and never as all-time.
    let label = format!("{AFTER}/lookup");
    for (body, calls) in [(&after, 2), (&week, 3)] {
        for window in ["7d", "30d"] {
            let mut tools = rows(body, "tools").iter();
            let row = tools.find(|row| row["label"] == label && row["window"] == window);
            assert_eq!(row.unwrap()["calls"], calls, "{window}");
        }
        assert!(rows(body, "tools").iter().all(|row| row["window"] != "all"));
    }
    // Add-ons of earlier days count without their server.
    for (body, named) in [(&after, 2), (&week, 3)] {
        assert_eq!(addons(body, "30d"), (two, named * one));
        assert_eq!(addons(body, "all"), (two + named * one, 0));
    }
    // A session with an earlier day names no tool.
    for list in ["sessions", "sessions_7d"] {
        assert_eq!(named_sessions(&after, list), ["s3"], "{list}");
    }
    assert_eq!(named_sessions(&week, "sessions"), ["s3", "s4"]);
    // A file list goes by name once all its days may; its totals go until then.
    for body in [&before, &after, &week, &nearly] {
        assert!(body.get("top_files").is_none());
    }
    assert_eq!(after["top_files_withheld"]["files"], 2);
    assert_eq!(after["top_files_withheld_7d"]["files"], 2);
    assert!(after.get("top_files_7d").is_none());
    assert!(week.get("top_files_withheld_7d").is_none());
    assert!(month.get("top_files_withheld").is_none());
    for (list, events) in [(&week["top_files_7d"], 3), (&month["top_files"], 5)] {
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["relative_path_or_name"], format!("{AFTER}.md"));
        assert_eq!(list[0]["events"], events);
    }
    // The all-time values of a file repeat its 30-day ones.
    let file = &month["top_files"][0];
    for field in ["events", "tokens_entered_est", "session_count"] {
        assert_eq!(file[field], file[format!("{field}_30d")], "{field}");
    }

    // A later first day takes the earlier names back with the next work.
    folder.first = day(33);
    folder.work(32, "s7", BEFORE);
    let later = folder.pass(32).expect("new work uploads").to_string();
    assert!(!later.contains(AFTER) && !later.contains(FOLDER), "{later}");
    folder.env.cleanup();
}

/// A day that went to zero in a second reading does not name the folder.
#[test]
fn a_day_without_work_left_does_not_name_the_folder() {
    let mut folder = Folder::new("names-from-day-moved", day(2));
    folder.work(2, "s1", AFTER);
    let body = folder.pass(2).expect("new work uploads");
    assert_eq!(body["workspace_label"], FOLDER);
    fs::remove_file(folder.env.root.join("p/s1.jsonl")).unwrap();
    folder.work(1, "s1", BEFORE);
    let body = folder.pass(3).expect("the changed days upload");
    assert!(body.get("workspace_label").is_none(), "{body}");
    folder.env.cleanup();
}

/// With a start date the all-time add-ons are a copy of the 30-day ones and
/// stay unnamed, and a file list holds no day before the start.
#[test]
fn a_start_date_and_a_first_day_with_names_work_together() {
    let mut folder = Folder::new("names-from-day-start", day(2));
    folder.start = Some(day(2));
    folder.work(1, "s1", BEFORE);
    assert_eq!(folder.pass(1), None);
    folder.work(2, "s2", AFTER);
    let body = folder.pass(2).expect("the first own day uploads");
    assert!(!body.to_string().contains(BEFORE), "{body}");
    let ((unnamed, named), all) = (addons(&body, "30d"), addons(&body, "all"));
    assert!(named > 0);
    assert_eq!((unnamed, all), (0, (named, 0)));
    for list in ["top_files", "top_files_7d"] {
        assert_eq!(rows(&body, list).len(), 1, "{list}");
        assert_eq!(
            body[list][0]["relative_path_or_name"],
            format!("{AFTER}.md")
        );
    }
    folder.env.cleanup();
}

/// No settings answer: the pass waits if the saved setting would send names.
/// An answer without a day: the totals go, without names.
#[test]
fn names_need_a_day_from_this_passes_answer() {
    let hint = |state: &str, first: Option<&str>| {
        let answer = json!({
            "source":"claude_code", "server_time":"2026-01-01T00:00:00Z",
            "record_count_15m":0, "record_count_24h":0,
            "local_usage_reconciliation_enabled":true, "backfill_window_days":183,
            "recommended_scan_after":"2026-01-01T00:05:00Z",
            "names_first_day_state":state, "names_first_day":first,
        });
        Some(crate::snapshot_client::decode_activity_hint(answer).unwrap())
    };
    let known = || hint("from_day", Some("2025-12-31"));
    let next = day_of(time::Date::from_calendar_date(2026, time::Month::January, 1).unwrap());
    let on = crate::snapshots::SnapshotUploadPolicy::default();
    let off = crate::snapshots::SnapshotUploadPolicy::MOST_PRIVATE;
    for (saved, hint, first, named) in [
        (on, None, None, true),
        (off, None, Some(ALL_DAYS), false),
        (on, hint("unknown", None), Some(ALL_DAYS), false),
        (on, hint("every_day", None), Some(ALL_DAYS), true),
        (on, known(), Some(next), true),
        (off, known(), Some(next), false),
    ] {
        let mut policy = saved;
        assert_eq!(names_first(&mut policy, hint.as_ref()), first);
        assert_eq!((policy.names(), policy.workspace()), (named, named));
    }
}
