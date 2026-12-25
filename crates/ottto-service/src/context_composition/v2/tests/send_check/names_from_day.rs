//! Names in the daily upload: only those of the days since the first one the
//! server allows.
use super::*;

const FOLDER: &str = "quiet-folder";

/// `FolderResolver` for a folder that has a label.
struct Labelled;

impl ScopeResolver for Labelled {
    fn resolve(&mut self, cwd: &Path) -> Option<(String, ScopeInfo)> {
        let (scope, mut info) = FolderResolver::default().resolve(cwd)?;
        info.identity.workspace_label = Some(FOLDER.into());
        Some((scope, info))
    }
}

/// A server that answers the settings read with `names`.
struct Server {
    sent: Capture,
    names: DailyNames,
}

impl Uploader for Server {
    fn daily_names(&self) -> DailyNames {
        self.names
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        self.sent.upload(request)
    }
}

/// One folder. Each day's session names its server, tool and file with one word.
struct Folder {
    env: Env,
    server: Server,
    policy: crate::snapshots::SnapshotUploadPolicy,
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
            server: Server {
                sent: Capture::default(),
                names: DailyNames::From(first),
            },
            policy: Default::default(),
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
        let file = self.env.file(&format!("{word}.md"));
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
        let (now, sent) = (date(n), self.server.sent.payloads.len());
        let mut resolver = Labelled;
        let mut run = run_at(&self.env, now, &mut resolver, REPAIR_BYTES_PER_DAY);
        let target = UploadTarget {
            uploader: &mut self.server,
            machine_id: "machine-test",
            destination: "device-a",
            policy: self.policy,
            details_enabled: true,
            names_withheld: true,
            start: self.start,
        };
        run_source(
            &mut run,
            Source::Claude,
            from_ref(&self.env.root),
            Some(target),
            None,
        );
        let body = self.server.sent.payloads[sent..].last().cloned();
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

/// Without an answer nothing goes, whatever the saved setting says. An answer
/// without a day sends the totals without names.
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
        DailyNames::answered(Some(
            &crate::snapshot_client::decode_activity_hint(answer).unwrap(),
        ))
    };
    let new_year = time::Date::from_calendar_date(2026, time::Month::January, 1).unwrap();
    assert_eq!(DailyNames::answered(None), DailyNames::Wait);
    assert_eq!(hint("unknown", None), DailyNames::Off);
    assert_eq!(hint("every_day", None), DailyNames::From(ALL_DAYS));
    assert_eq!(
        hint("from_day", Some("2026-01-01")),
        DailyNames::From(day_of(new_year))
    );

    for policy in [
        Default::default(),
        crate::snapshots::SnapshotUploadPolicy::MOST_PRIVATE,
    ] {
        let mut folder = Folder::new("names-from-day-answer", ALL_DAYS);
        folder.policy = policy;
        folder.work(1, "s1", BEFORE);
        folder.server.names = DailyNames::Wait;
        assert_eq!(folder.pass(1), None);
        folder.server.names = DailyNames::Off;
        let body = folder.pass(1).expect("the totals upload");
        assert!(!rows(&body, "daily_aggregates").is_empty());
        assert!(!body.to_string().contains(BEFORE), "{body}");
        assert!(!body.to_string().contains(FOLDER), "{body}");
        folder.env.cleanup();
    }
}

fn names(body: &Value, word: &str) -> bool {
    body.to_string().contains(word)
}

/// More than 30 days on, the all-time totals still hold the first word.
#[test]
fn a_name_from_before_the_day_is_in_no_list_a_month_later() {
    let mut folder = Folder::new("names-from-day-month", ALL_DAYS);
    folder.work(0, "s1", BEFORE);
    let body = folder.pass(0).expect("the counted day uploads");
    assert!(names(&body, BEFORE));
    folder.server.names = DailyNames::From(day(2));
    folder.work(32, "s2", AFTER);
    let body = folder.pass(32).expect("new work uploads");
    assert!(!names(&body, BEFORE) && names(&body, AFTER), "{body}");
    folder.env.cleanup();
}

/// The day is saved with the receipt of an upload that went through.
#[test]
fn a_later_day_sends_a_quiet_folder_once_more() {
    let mut folder = Folder::new("names-from-day-later", day(1));
    folder.work(1, "s1", BEFORE);
    assert!(names(&folder.pass(1).unwrap(), BEFORE));
    assert_eq!(folder.pass(2), None);
    folder.server.names = DailyNames::From(day(2));
    folder.server.sent.fail = true;
    assert_eq!(folder.pass(2), None);
    folder.server.sent.fail = false;
    let body = folder.pass(2).expect("the later day uploads");
    assert!(!names(&body, BEFORE) && !names(&body, FOLDER), "{body}");
    assert_eq!(folder.pass(3), None);
    folder.env.cleanup();
}

/// The same with only folder labels on.
#[test]
fn a_later_day_takes_back_a_folder_label_sent_alone() {
    let mut folder = Folder::new("names-from-day-label", day(1));
    folder.policy = crate::snapshots::SnapshotUploadPolicy {
        workspace_labels_enabled: true,
        ..crate::snapshots::SnapshotUploadPolicy::MOST_PRIVATE
    };
    folder.work(1, "s1", BEFORE);
    let body = folder.pass(1).expect("new work uploads");
    assert!(names(&body, FOLDER) && !names(&body, BEFORE), "{body}");
    folder.server.names = DailyNames::From(day(2));
    let body = folder.pass(2).expect("the later day uploads");
    assert!(!names(&body, FOLDER), "{body}");
    assert_eq!(folder.pass(3), None);
    folder.env.cleanup();
}

/// An older build keeps the receipt and drops the day it does not know.
#[test]
fn a_receipt_without_a_day_was_sent_with_every_name() {
    let mut folder = Folder::new("names-from-day-receipt", day(1));
    folder.work(1, "s1", BEFORE);
    folder.pass(1).expect("new work uploads");
    let scope = folder.env.scope(Source::Claude);
    let path = upload::ack_path(&folder.env.state, Source::Claude, &scope.scope_id);
    let read = || checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    let rewrite = |sent: bool| {
        let mut ack = read();
        ack.as_object_mut().unwrap().remove("names_first").unwrap();
        if sent {
            ack["state_sha"] = json!("older");
        }
        checkpoint::write_json(&path, &ack).unwrap();
    };
    // The same content went already: the day is saved without an upload.
    rewrite(false);
    assert_eq!(folder.pass(2), None);
    assert_eq!(read()["names_first"], day(1));
    // The older build sent it itself: once more, and then quiet.
    rewrite(true);
    assert!(folder.pass(2).is_some());
    assert_eq!(folder.pass(2), None);
    // Without a limit the missing day is right.
    folder.server.names = DailyNames::From(ALL_DAYS);
    rewrite(true);
    assert_eq!(folder.pass(2), None);
    folder.env.cleanup();
}

/// A folder whose totals cannot be read starts again at its files' ends.
#[test]
fn a_damaged_folder_starts_again_under_the_same_rule() {
    let mut folder = Folder::new("names-from-day-damaged", day(3));
    folder.work(1, "s1", BEFORE);
    folder.pass(1).expect("new work uploads");
    let id = folder.env.scope(Source::Claude).scope_id;
    fs::write(scope_path(&folder.env.state, Source::Claude, &id), "{").unwrap();
    folder.work(2, "s1", BEFORE);
    folder.pass(2);
    folder.work(3, "s1", BEFORE);
    folder.pass(3);
    folder.work(4, "s2", AFTER);
    let body = folder.pass(4).expect("new work uploads");
    assert!(names(&body, AFTER), "{body}");
    // Without a start, no first day is named for the lists.
    assert_eq!(body.get("history_reset_at"), None);
    for body in &folder.server.sent.payloads[..2] {
        assert!(!names(body, BEFORE), "{body}");
    }
    folder.env.cleanup();
}
