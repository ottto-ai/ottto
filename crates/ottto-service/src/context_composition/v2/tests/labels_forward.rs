//! Names in the changed-days upload: only those of the days the server allows
//! for this account on this Mac, from the first day it gives.
use super::*;
use crate::composition_kinds::Part;
use crate::context_composition::v2::upload::ALL_DAYS;
use crate::context_composition::v2::window_upload::FetchedHint;

const SOURCE: Source = Source::Claude;
const FOLDER: &str = "quiet-folder";
/// What each day's session uses: server, tool and file all carry the word.
const OFF: &str = "amber";
const SWITCH: &str = "birch";
const AFTER: &str = "cedar";

/// The server's side of the setting, and who is signed in here.
struct Setting {
    on: bool,
    /// Session titles alone are off, which the server never sends.
    titles_off: bool,
    /// The first day names may go, as this pass's answer says.
    first: Option<Day>,
    device: &'static str,
    /// The first day that may go, when the history before it stays behind.
    start: Option<Day>,
    /// The server's time in this pass's answer, when it differs from the Mac's.
    answered: Option<i64>,
    payloads: Vec<Value>,
}

impl Uploader for Setting {
    fn window_hint(&mut self) -> anyhow::Result<FetchedHint> {
        let answer = self.answered.map(FetchedHint::at).unwrap_or_default();
        Ok(answer.naming(self.first))
    }
    fn names_account(&self) -> Option<String> {
        Some(self.device.into())
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        self.payloads.push(request.clone());
        Ok(UploadReceipt::default())
    }
}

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
    setting: Setting,
    /// What the last pass counted, for a failure to say.
    last: String,
}

impl Folder {
    fn new(name: &str) -> Self {
        let env = Env::uninstalled(name);
        env.install(Self::day(0) - time::Duration::days(1));
        Self {
            env,
            setting: Setting {
                on: false,
                titles_off: false,
                first: None,
                device: "device-a",
                start: None,
                answered: None,
                payloads: Vec::new(),
            },
            last: String::new(),
        }
    }

    /// Day 31, the last one a test uses, is still behind the real clock: a
    /// pass dated ahead of it would take a file made afterwards for an old one.
    fn day(n: i64) -> OffsetDateTime {
        base_now() + time::Duration::days(n - 25)
    }

    /// Session `session` calls one add-on tool and reads one file on day `n`.
    fn work(&self, n: i64, session: &str, word: &str) {
        let (cwd, date, id) = (self.env.cwd(), Self::day(n).date(), n as u32 * 2 + 1);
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
        let (env, now, on) = (&self.env, Self::day(n), self.setting.on);
        let titles = on && !self.setting.titles_off;
        let (destination, names_first) = (self.setting.device, self.setting.first);
        let start = self.setting.start;
        let sent = self.setting.payloads.len();
        let mut run = Run {
            clock: &env.clock,
            roster: None,
            start_verdicts: crate::snapshots::start_verdict_store::load(
                &env.state,
                "synthetic-destination",
                now.unix_timestamp(),
            ),
            state_dir: env.state.clone(),
            now,
            deadline: Instant::now() + Duration::from_secs(120),
            resolver: &mut Labelled,
            repair_left: 0,
            repair_budget: REPAIR_BYTES_PER_DAY,
            large_turn: None,
            large_set_aside: None,
        };
        let target = UploadTarget {
            uploader: &mut self.setting,
            machine_id: "machine-test",
            destination,
            policy: crate::snapshots::SnapshotUploadPolicy {
                session_titles_enabled: titles,
                workspace_labels_enabled: on,
                ..Default::default()
            },
            details_enabled: true,
            names_withheld: true,
            names_first,
            start,
        };
        let stats = run_source(&mut run, SOURCE, from_ref(&env.root), Some(target), None);
        self.last = format!(
            "uploaded {} unchanged {} failed {} files read {} lines {:?} {:?}",
            stats.uploaded,
            stats.upload_unchanged,
            stats.upload_failed,
            stats.files_read,
            stats.lines,
            stats.windows
        );
        let body = self.setting.payloads[sent..].last().cloned();
        if let Some(body) = &body {
            check_server_rules(body).unwrap();
        }
        body
    }

    /// The server's answer after a change on day `n`: the next day.
    fn after(n: i64) -> Option<Day> {
        Some(day_of(Self::day(n).date()) + 1)
    }

    /// Labels are switched on on day `n`; what that day's pass uploads.
    fn turn_on(&mut self, n: i64) -> Option<Value> {
        self.setting.on = true;
        self.setting.first = Self::after(n);
        self.pass(n)
    }
}

struct Bodies {
    /// Day 0, labels off.
    off: Value,
    /// Day 1, labels just turned on; nothing used since.
    quiet: Value,
    /// Day 1 again, now also used on the day of the switch.
    switch: Value,
    /// Day 2, the first full day after it.
    after: Value,
    /// Day 8, seven full days after it.
    week: Value,
    /// Day 31, thirty full days after it.
    month: Value,
}

fn bodies(name: &str) -> Bodies {
    let mut folder = Folder::new(name);
    folder.work(0, "s1", OFF);
    let off = folder.pass(0).expect("the counted day uploads");
    let quiet = folder.turn_on(1).expect("a label change uploads once");
    folder.work(1, "s2", SWITCH);
    let switch = folder.pass(1).expect("the day of the switch uploads");
    // One new session, and one that also ran while labels were off.
    folder.work(2, "s3", AFTER);
    folder.work(2, "s1", AFTER);
    let after = folder.pass(2).expect("the day after uploads");
    folder.work(8, "s4", AFTER);
    let week = folder.pass(8).expect("a week later uploads");
    folder.work(30, "s5", AFTER);
    let nearly = folder.pass(30).expect("29 full days later uploads");
    assert!(nearly.get("top_files").is_none());
    folder.work(31, "s6", AFTER);
    let month = folder.pass(31);
    let month = month.unwrap_or_else(|| panic!("30 full days later uploads: {}", folder.last));

    // Local totals keep every name, whatever the setting.
    let agg = folder.env.scope(SOURCE).agg;
    for word in [OFF, SWITCH, AFTER] {
        assert!(agg
            .all_tools
            .contains_key(format!("{word}/lookup").as_str()));
        assert!(agg
            .all_files
            .keys()
            .any(|key| *key.path == *format!("{word}.md")));
    }
    for body in [&off, &quiet, &switch] {
        for word in [OFF, SWITCH, AFTER] {
            assert!(!body.to_string().contains(word), "{word} in {body}");
        }
    }
    for body in [&after, &week, &nearly, &month] {
        for word in [OFF, SWITCH] {
            assert!(!body.to_string().contains(word), "{word} in {body}");
        }
    }
    folder.env.cleanup();
    Bodies {
        off,
        quiet,
        switch,
        after,
        week,
        month,
    }
}

fn rows<'a>(body: &'a Value, list: &str) -> &'a Vec<Value> {
    body[list].as_array().unwrap()
}

/// Tool names of the 7-day, 30-day and all-time rows.
#[test]
fn tool_rows_name_only_days_after_labels_came_on() {
    let bodies = bodies("labels-forward-tools");
    for body in [&bodies.off, &bodies.quiet, &bodies.switch] {
        assert!(rows(body, "tools").is_empty());
    }
    let named = |body: &Value| -> BTreeSet<(String, String, u64)> {
        rows(body, "tools")
            .iter()
            .filter(|row| row["label"] != "Read")
            .map(|row| {
                let text = |key: &str| row[key].as_str().unwrap().to_owned();
                (
                    text("window"),
                    text("label"),
                    row["calls"].as_u64().unwrap(),
                )
            })
            .collect()
    };
    let label = format!("{AFTER}/lookup");
    let expected = |week, month| {
        BTreeSet::from([
            ("7d".to_owned(), label.clone(), week),
            ("30d".to_owned(), label.clone(), month),
        ])
    };
    assert_eq!(named(&bodies.after), expected(2, 2));
    assert_eq!(named(&bodies.week), expected(3, 3));
    // A built-in tool also counts from the first allowed day only.
    let read = rows(&bodies.after, "tools")
        .iter()
        .find(|row| row["label"] == "Read" && row["window"] == "30d")
        .unwrap();
    assert_eq!(
        (&read["calls"], &read["distinct_sessions"]),
        (&json!(2), &json!(2))
    );
    assert!(rows(&bodies.week, "tools")
        .iter()
        .all(|row| row["window"] != "all"));
}

/// File names of the 30-day and 7-day lists. The totals of all files go
/// instead until every day of the list may be named.
#[test]
fn file_rows_name_only_days_after_labels_came_on() {
    let bodies = bodies("labels-forward-files");
    for (body, files) in [
        (&bodies.off, 1),
        (&bodies.quiet, 1),
        (&bodies.switch, 2),
        (&bodies.after, 3),
    ] {
        assert!(body.get("top_files").is_none());
        assert!(body.get("top_files_7d").is_none());
        assert_eq!(body["top_files_withheld"]["files"], files);
        assert_eq!(body["top_files_withheld_7d"]["files"], files);
    }
    let week = rows(&bodies.week, "top_files_7d");
    assert_eq!(week.len(), 1);
    assert_eq!(week[0]["relative_path_or_name"], format!("{AFTER}.md"));
    assert_eq!(
        (&week[0]["events"], &week[0]["session_count"]),
        (&json!(3), &json!(3))
    );
    assert!(bodies.week.get("top_files_withheld_7d").is_none());
    assert!(bodies.week.get("top_files").is_none());
    assert_eq!(bodies.week["top_files_withheld"]["files"], 3);
    // All thirty days qualify: one row, and every value in it is a 30-day one.
    assert!(bodies.month.get("top_files_withheld").is_none());
    let month = rows(&bodies.month, "top_files");
    assert_eq!(month.len(), 1);
    assert_eq!(month[0]["relative_path_or_name"], format!("{AFTER}.md"));
    assert_eq!(
        (&month[0]["events"], &month[0]["session_count"]),
        (&json!(5), &json!(5))
    );
    for field in ["events", "tokens_entered_est", "session_count"] {
        assert_eq!(month[0][field], month[0][format!("{field}_30d")], "{field}");
    }
}

/// Add-on server names of the 30-day and all-time part rows. Their
/// totals stay, in the row without a name.
#[test]
fn part_rows_name_only_days_after_labels_came_on() {
    let bodies = bodies("labels-forward-parts");
    let addons = |body: &Value, window: &str| -> (u64, u64) {
        let tokens = |named: bool| {
            rows(body, "parts")
                .iter()
                .filter(|row| row["part"] == "addon" && row["window"] == window)
                .filter(|row| row.get("server").is_some() == named)
                .map(|row| {
                    assert!(!named || row["server"] == AFTER, "{row}");
                    row["tokens_entered_est"].as_u64().unwrap()
                })
                .sum()
        };
        (tokens(false), tokens(true))
    };
    let (one, _) = addons(&bodies.off, "30d");
    assert!(one > 0);
    for (body, unnamed, named) in [
        (&bodies.off, 1, 0),
        (&bodies.quiet, 1, 0),
        (&bodies.switch, 2, 0),
        (&bodies.after, 2, 2),
        (&bodies.week, 2, 3),
    ] {
        assert_eq!(addons(body, "30d"), (unnamed * one, named * one));
        assert_eq!(addons(body, "all"), ((unnamed + named) * one, 0));
    }
}

/// The largest tool of a session, in both session lists: only for a
/// session with no day before the first allowed one.
#[test]
fn session_rows_name_only_days_after_labels_came_on() {
    let bodies = bodies("labels-forward-sessions");
    let named = |body: &Value, list: &str| -> BTreeMap<String, bool> {
        rows(body, list)
            .iter()
            .map(|row| {
                let id = row["source_session_id"].as_str().unwrap().to_owned();
                (id, row.get("top_tool").is_some())
            })
            .collect()
    };
    let expected = |rows: &[(&str, bool)]| -> BTreeMap<String, bool> {
        rows.iter()
            .map(|(id, tool)| ((*id).to_owned(), *tool))
            .collect()
    };
    for list in ["sessions", "sessions_7d"] {
        assert_eq!(named(&bodies.off, list), expected(&[("s1", false)]));
        assert_eq!(named(&bodies.quiet, list), expected(&[("s1", false)]));
        assert_eq!(
            named(&bodies.switch, list),
            expected(&[("s1", false), ("s2", false)])
        );
        assert_eq!(
            named(&bodies.after, list),
            expected(&[("s1", false), ("s2", false), ("s3", true)])
        );
    }
    assert_eq!(
        named(&bodies.week, "sessions"),
        expected(&[("s1", false), ("s2", false), ("s3", true), ("s4", true)])
    );
}

/// The folder's label goes only once the folder was used on a day
/// after labels came on.
#[test]
fn a_folder_label_waits_for_a_day_after_labels_came_on() {
    let bodies = bodies("labels-forward-folder");
    for body in [&bodies.off, &bodies.quiet, &bodies.switch] {
        assert!(body.get("workspace_label").is_none());
    }
    assert_eq!(bodies.after["workspace_label"], FOLDER);
}

/// Off and on again, with no pass in between: on the first day names may go
/// again the folder uploads once more, and the names of the earlier period do
/// not come back.
#[test]
fn labels_off_and_on_again_bring_no_earlier_name_back() {
    let mut folder = Folder::new("labels-forward-again");
    folder.work(0, "s1", OFF);
    folder.pass(0).unwrap();
    folder.turn_on(1).unwrap();
    folder.work(2, "s2", SWITCH);
    let first = folder.pass(2).unwrap();
    assert!(first.to_string().contains(SWITCH));
    assert_eq!(folder.pass(3), None);

    // The receipt says which first day the upload was built with.
    let again = folder.turn_on(4);
    let again = again.expect("the names sent before are replaced in this pass");
    for word in [OFF, SWITCH, FOLDER] {
        assert!(!again.to_string().contains(word), "{word}");
    }
    assert_eq!(folder.pass(4), None);
    assert_eq!(folder.pass(5), None);
    folder.work(5, "s3", AFTER);
    let later = folder.pass(5).unwrap().to_string();
    assert!(later.contains(AFTER));
    assert!(!later.contains(OFF) && !later.contains(SWITCH));
    folder.env.cleanup();
}

/// A folder used on the day of the change uploads that day, and already
/// without the names of the earlier period.
#[test]
fn work_on_the_day_of_a_change_uploads_without_earlier_names() {
    let mut folder = Folder::new("labels-forward-again-used");
    folder.turn_on(0);
    folder.work(1, "s1", SWITCH);
    assert!(folder.pass(1).unwrap().to_string().contains(SWITCH));
    folder.setting.first = Folder::after(3);
    folder.work(3, "s2", AFTER);
    let body = folder.pass(3).expect("new work uploads").to_string();
    for word in [SWITCH, AFTER, FOLDER] {
        assert!(!body.contains(word), "{word}");
    }
    folder.env.cleanup();
}

/// A receipt written before the first day was kept in it, or by a build from
/// before that: which days it named cannot be told, so the folder is looked
/// at again. What would go is what the server has, so nothing is sent and the
/// receipt gets its day. A first day that changes what would go uploads.
#[test]
fn a_receipt_without_its_first_day_is_checked_once_more() {
    /// The receipt's fields as released before this one.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Released {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        windows: BTreeMap<String, window_upload::Receipt>,
        #[serde(default)]
        details_enabled: bool,
        #[serde(default)]
        names_enabled: Option<bool>,
        generation: u64,
        state_sha: String,
        posted_at: i64,
        destination: String,
    }
    let mut folder = Folder::new("labels-forward-receipt");
    folder.turn_on(0);
    folder.work(1, "s1", AFTER);
    folder.pass(1).unwrap();
    assert_eq!(folder.pass(1), None);
    let scope = folder.env.scope(SOURCE);
    let path = upload::ack_path(&folder.env.state, SOURCE, &scope.scope_id);
    let saved = || checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    let written = saved();
    assert_eq!(written["names_from"], json!(Folder::after(0).unwrap()));
    // What a build from before the field reads, and what it saves again:
    // everything but the day, also with session-day entries in the receipt.
    let mut busy = written.clone();
    busy["windows"] = json!({"synthetic": window_upload::Receipt::default()});
    for (mut receipt, entries) in [(busy, 1), (written.clone(), 0)] {
        let released: Released = serde_json::from_value(receipt.clone()).unwrap();
        receipt.as_object_mut().unwrap().remove("names_from");
        assert_eq!(serde_json::to_value(&released).unwrap(), receipt);
        checkpoint::write_json(&path, &receipt).unwrap();
        // This build reads what that one saved.
        let read = checkpoint::read_json::<upload::UploadAck>(&path)
            .unwrap()
            .unwrap();
        assert_eq!((read.windows.len(), read.names_from), (entries, None));
    }
    assert!(saved().get("names_from").is_none());
    assert_eq!(folder.pass(1), None, "the same rows: nothing to send");
    assert_eq!(saved(), written);
    assert_eq!(folder.pass(1), None);
    // The same receipt under another first day.
    let mut receipt = written.clone();
    receipt.as_object_mut().unwrap().remove("names_from");
    checkpoint::write_json(&path, &receipt).unwrap();
    folder.setting.first = Folder::after(1);
    let again = folder.pass(1).expect("its names are replaced");
    assert!(!again.to_string().contains(AFTER));
    assert_eq!(saved()["names_from"], json!(Folder::after(1).unwrap()));
    folder.env.cleanup();
}

/// The two label settings are one switch, and the server sends them equal.
/// Should they ever arrive apart, no name goes, the folder's own included.
#[test]
fn a_folder_is_named_only_with_both_label_settings_on() {
    let mut folder = Folder::new("labels-forward-apart");
    (folder.setting.on, folder.setting.first) = (true, Some(ALL_DAYS));
    folder.setting.titles_off = true;
    folder.work(0, "s1", AFTER);
    let body = folder.pass(0).expect("the counts go");
    for word in [AFTER, FOLDER] {
        assert!(!body.to_string().contains(word), "{word}");
    }
    folder.setting.titles_off = false;
    let named = folder.pass(0).expect("both on: the names go");
    assert_eq!(named["workspace_label"], FOLDER);
    assert!(named.to_string().contains(AFTER));
    folder.env.cleanup();
}

/// A Mac whose counter record is gone has nowhere to keep the first day. Its
/// folders still upload in every pass, without names, and nothing waits.
#[test]
fn without_the_counter_record_the_counts_go_without_names() {
    let mut folder = Folder::new("labels-forward-no-record");
    (folder.setting.on, folder.setting.first) = (true, Some(ALL_DAYS));
    folder.work(0, "s1", OFF);
    assert!(folder.pass(0).unwrap().to_string().contains(OFF));
    fs::remove_file(install_path(&folder.env.state, SOURCE.label())).unwrap();
    for (n, session) in [(1, "s2"), (2, "s3")] {
        folder.work(n, session, AFTER);
        let body = folder.pass(n).expect("the counts still go");
        for word in [OFF, AFTER, FOLDER] {
            assert!(!body.to_string().contains(word), "day {n}: {word}");
        }
        let day = crate::context_composition::measure::date_ymd(Folder::day(n).date());
        assert!(rows(&body, "daily_aggregates")
            .iter()
            .any(|row| row["date"] == json!(day) && row["events"] != json!(0)));
        assert!(
            folder.last.contains("uploads_names_unsaved"),
            "{}",
            folder.last
        );
        assert!(!folder.last.contains("uploads_wait_labels_time"));
    }
    folder.env.cleanup();
}

/// An answer can arrive out of order. A first day already seen for this
/// account is not moved back by a later answer; another account has its
/// own.
#[test]
fn an_earlier_first_day_in_a_later_answer_names_nothing_more() {
    let mut folder = Folder::new("labels-forward-back");
    // Day 2 is read on its own day, while it may be named: work first seen
    // by a later day's pass would count as copied history and prove nothing.
    folder.turn_on(0);
    folder.work(2, "s1", SWITCH);
    let named = folder.pass(2).unwrap().to_string();
    assert!(named.contains(SWITCH), "{named}");
    // Labels went off and on again on day 3.
    folder.setting.first = Folder::after(3);
    folder.work(4, "s2", AFTER);
    let body = folder.pass(4).unwrap().to_string();
    assert!(body.contains(AFTER) && !body.contains(SWITCH), "{body}");
    for earlier in [Folder::after(0), Some(ALL_DAYS)] {
        folder.setting.first = earlier;
        folder.work(4, "s3", AFTER);
        let body = folder.pass(4).expect("new work uploads");
        // The all-time rows stay without names too.
        assert!(rows(&body, "tools")
            .iter()
            .all(|row| row["window"] != "all"));
        let body = body.to_string();
        assert!(body.contains(AFTER) && !body.contains(SWITCH), "{body}");
    }
    // The saved day does not stand in for an answer without one.
    folder.setting.first = None;
    folder.work(4, "s4", AFTER);
    assert_eq!(folder.pass(4), None);
    // Another connection of this Mac starts from its own answer.
    folder.setting.device = "device-b";
    folder.setting.first = Folder::after(0);
    let other = folder
        .pass(4)
        .expect("a new connection uploads")
        .to_string();
    assert!(other.contains(SWITCH) && other.contains(AFTER), "{other}");
    folder.env.cleanup();
}

/// A result counts on the day it arrives, but its name was used when the call
/// was made; a line without a time cannot show when it was.
#[test]
fn a_call_from_before_labels_stays_unnamed_when_its_result_comes_later() {
    for (name, split) in [
        ("labels-forward-late", false),
        ("labels-forward-split", true),
    ] {
        let mut folder = Folder::new(name);
        let cwd = folder.env.cwd();
        folder.work(0, "s0", OFF);
        folder.pass(0).unwrap();
        folder.turn_on(1);

        let mut late = claude_turn(&cwd, Folder::day(0).date(), 21);
        late[1]["message"]["content"][0]["name"] = json!(format!("mcp__{SWITCH}__lookup"));
        let mut read = claude_read_turn(
            &cwd,
            Folder::day(0).date(),
            22,
            &format!("{cwd}/{SWITCH}.md"),
        );
        for (from, record) in late.iter_mut().chain(read.iter_mut()).enumerate() {
            // Called before the switch; the results come after it.
            let day = match record.to_string().contains("tool_result") {
                true => 2,
                false => 0,
            };
            let at = Folder::day(day) + time::Duration::seconds(60 + from as i64);
            record["timestamp"] = json!(at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap());
        }
        let mut undated = claude_turn(&cwd, Folder::day(2).date(), 23);
        undated[1]["message"]["content"][0]["name"] = json!(format!("mcp__{OFF}__lookup"));
        for record in &mut undated {
            record.as_object_mut().unwrap().remove("timestamp");
        }
        let path = folder.env.root.join("p/s1.jsonl");
        let mut records = late;
        records.extend(read);
        records.sort_by_key(|record| record["timestamp"].as_str().unwrap().to_owned());
        records.extend(undated);
        let records = as_session(records, "s1");
        if split {
            // The calls are saved open, and read back by the next pass.
            let first = records
                .iter()
                .position(|record| record.to_string().contains("tool_result"))
                .unwrap();
            write_records(&path, &records[..first]);
            folder.pass(1);
            append_records(&path, &records[first..]);
        } else {
            write_records(&path, &records);
        }
        let unproven = folder.pass(2).unwrap().to_string();
        for word in [OFF, SWITCH, FOLDER] {
            assert!(!unproven.contains(word), "{name}: {word} in {unproven}");
        }
        folder.work(2, "s2", AFTER);
        let body = folder.pass(2).unwrap();
        assert!(body.to_string().contains(AFTER));
        for word in [OFF, SWITCH] {
            assert!(!body.to_string().contains(word), "{name}: {word} in {body}");
        }
        assert!(rows(&body, "sessions")
            .iter()
            .filter(|row| row["source_session_id"] == "s1")
            .all(|row| row.get("top_tool").is_none()));
        // The results themselves still count.
        let addons = rows(&body, "parts")
            .iter()
            .filter(|row| row["part"] == "addon" && row["window"] == "30d")
            .map(|row| row["events"].as_u64().unwrap())
            .sum::<u64>();
        assert_eq!(addons, 4, "{name}");
        folder.env.cleanup();
    }
}

/// Labels went off and on while a call was open: its result, after that, is
/// not named by the permission of the earlier period.
#[test]
fn a_call_left_open_across_off_and_on_stays_unnamed() {
    let mut folder = Folder::new("labels-forward-open");
    folder.work(0, "s0", OFF);
    folder.pass(0).unwrap();
    folder.turn_on(1);
    let cwd = folder.env.cwd();
    let path = folder.env.root.join("p/s1.jsonl");
    let turn = |day, id| {
        let mut turn = claude_turn(&cwd, Folder::day(day).date(), id);
        turn[1]["message"]["content"][0]["name"] = json!(format!("mcp__{SWITCH}__lookup"));
        as_session(turn, "s1")
    };
    let (call, result) = (turn(2, 31), turn(5, 31));
    write_records(&path, &call[..2]);
    folder.pass(2);
    folder.turn_on(4);
    append_records(&path, &result[2..]);
    folder.work(5, "s2", AFTER);
    let body = folder.pass(5).unwrap().to_string();
    assert!(body.contains(AFTER));
    assert!(!body.contains(SWITCH), "{body}");
    folder.env.cleanup();
}

/// A session with only a prompt before labels came on: its totals hold that
/// day too, so its largest tool is not named beside them.
#[test]
fn a_session_that_began_before_labels_names_no_tool() {
    let mut folder = Folder::new("labels-forward-mixed");
    let (cwd, date) = (folder.env.cwd(), Folder::day(0).date());
    let mut prompt = as_session(claude_turn(&cwd, date, 1), "s1");
    prompt.truncate(1);
    write_records(&folder.env.root.join("p/s1.jsonl"), &prompt);
    folder.pass(0);
    folder.turn_on(1);
    folder.work(2, "s1", AFTER);
    let body = folder.pass(2).unwrap();
    for list in ["sessions", "sessions_7d"] {
        assert_eq!(rows(&body, list).len(), 1);
        assert!(rows(&body, list)[0].get("top_tool").is_none(), "{list}");
    }
    folder.env.cleanup();
}

/// The server sets no limit: every name goes, also in the all-time rows and
/// with a result that came in a later pass.
#[test]
fn no_limit_from_the_server_names_everything() {
    let mut folder = Folder::new("labels-forward-never");
    (folder.setting.on, folder.setting.first) = (true, Some(ALL_DAYS));
    folder.work(0, "s1", OFF);
    let first = folder.pass(0).unwrap();
    let named = |body: &Value, list: &str, window: &str, word: &str| {
        rows(body, list)
            .iter()
            .any(|row| row["window"] == window && row.to_string().contains(word))
    };
    for window in ["7d", "30d", "all"] {
        assert!(named(&first, "tools", window, OFF), "{window}");
    }
    for window in ["30d", "all"] {
        assert!(named(&first, "parts", window, OFF), "{window}");
    }
    for list in ["top_files", "top_files_7d"] {
        assert!(rows(&first, list)[0].to_string().contains(OFF), "{list}");
        let withheld = list.replace("files", "files_withheld");
        assert!(first.get(withheld).is_none());
    }
    assert!(rows(&first, "sessions")[0].get("top_tool").is_some());
    assert_eq!(first["workspace_label"], FOLDER);

    let (cwd, path) = (folder.env.cwd(), folder.env.root.join("p/s2.jsonl"));
    let turn = |day| {
        let mut turn = claude_turn(&cwd, Folder::day(day).date(), 41);
        turn[1]["message"]["content"][0]["name"] = json!(format!("mcp__{SWITCH}__lookup"));
        as_session(turn, "s2")
    };
    write_records(&path, &turn(1)[..2]);
    folder.pass(1);
    append_records(&path, &turn(2)[2..]);
    assert!(named(&folder.pass(2).unwrap(), "tools", "all", SWITCH));
    folder.env.cleanup();
}

/// Labels on, but the answer gives no first day, or could not be read: an
/// upload would replace the server's names with nothing, so it waits.
#[test]
fn an_answer_without_a_first_day_waits_for_a_pass_that_has_one() {
    let mut folder = Folder::new("labels-forward-unknown");
    folder.work(0, "s1", OFF);
    // Labels off: the day is not needed.
    let off = folder.pass(0).expect("labels off still uploads");
    assert!(!off.to_string().contains(OFF));

    folder.setting.on = true;
    folder.work(1, "s2", AFTER);
    assert_eq!(folder.pass(1), None);
    // The same folder unchanged, and a week later: still nothing.
    assert_eq!(folder.pass(1), None);
    assert_eq!(folder.pass(9), None);

    assert!(
        folder.last.contains("uploads_wait_labels_time"),
        "{}",
        folder.last
    );
    folder.setting.first = Some(ALL_DAYS);
    let known = folder.pass(9).expect("nothing counted was lost");
    for word in [OFF, AFTER, FOLDER] {
        assert!(known.to_string().contains(word), "{word}");
    }
    let days: BTreeSet<_> = rows(&known, "daily_aggregates")
        .iter()
        .map(|row| row["date"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        days.contains(&crate::context_composition::measure::date_ymd(
            Folder::day(1).date()
        ))
    );
    folder.env.cleanup();
}

/// Another account counted here and its history came along. The server gives
/// the next account the day after it connected, so the earlier days go with
/// their totals and without names. This account's own days are named.
#[test]
fn days_of_an_earlier_account_go_without_names() {
    let mut folder = Folder::new("labels-forward-account");
    (folder.setting.on, folder.setting.first) = (true, Some(ALL_DAYS));
    folder.work(0, "s1", OFF);
    // A first account keeps its names, also on a new registration.
    assert!(folder.pass(0).unwrap().to_string().contains(OFF));
    folder.setting.device = "device-a2";
    assert!(folder.pass(0).unwrap().to_string().contains(OFF));

    folder.setting.device = "device-b";
    folder.setting.first = Folder::after(0);
    let brought = folder.pass(0).expect("the history comes along");
    assert_ne!(rows(&brought, "daily_aggregates").len(), 0);
    assert_ne!(brought["top_files_withheld"]["files"], 0);
    for word in [OFF, FOLDER] {
        assert!(!brought.to_string().contains(word), "{word}");
    }

    folder.work(1, "s2", AFTER);
    let own = folder.pass(1).unwrap().to_string();
    assert!(own.contains(AFTER) && own.contains(FOLDER));
    assert!(!own.contains(OFF));
    folder.env.cleanup();
}

/// The history stays behind: a call the earlier account made does not name
/// the result that arrives on a day of the next one.
#[test]
fn a_call_from_before_a_start_date_names_no_later_result() {
    let mut folder = Folder::new("labels-forward-start");
    (folder.setting.on, folder.setting.first) = (true, Some(ALL_DAYS));
    let (cwd, path) = (folder.env.cwd(), folder.env.root.join("p/s1.jsonl"));
    let mut turn = claude_turn(&cwd, Folder::day(0).date(), 41);
    turn[1]["message"]["content"][0]["name"] = json!(format!("mcp__{OFF}__lookup"));
    let late = claude_turn(&cwd, Folder::day(2).date(), 41);
    turn[2]["timestamp"] = late[2]["timestamp"].clone();
    write_records(&path, &turn[..2]);
    folder.pass(0);

    folder.setting.device = "device-b";
    folder.setting.start = Some(day_of(Folder::day(1).date()));
    append_records(&path, &turn[2..]);
    let body = folder.pass(2).expect("the result counts");
    assert_ne!(rows(&body, "daily_aggregates").len(), 0);
    assert!(!body.to_string().contains(OFF), "{body}");
    // The pass line counts it.
    assert!(
        folder.last.contains("\"results_unnamed\": 1"),
        "{}",
        folder.last
    );
    folder.env.cleanup();
}

/// A result keeps its names only when its call was read in the same pass and
/// made on the same day. Its totals never depend on that.
fn a_result_is_named_with_its_call_only(source: Source) {
    let start = Folder::day(0).date().midnight().assume_utc();
    let hours = |n: i64| Some(start + time::Duration::hours(n));
    for (case, call_at, result_at, two_passes, named) in [
        ("together", hours(1), hours(2), false, true),
        ("two passes", hours(1), hours(2), true, false),
        ("over midnight", hours(-1), hours(1), false, false),
        ("undated result", hours(1), None, false, false),
        ("undated call", None, hours(2), false, false),
    ] {
        let env = Env::uninstalled(&format!("labels-forward-pair-{}", source.label()));
        env.install(Folder::day(0) - time::Duration::days(1));
        let cwd = env.cwd();
        let (path, mut records) = match source {
            Source::Claude => {
                let mut records = claude_turn(&cwd, start.date(), 1);
                records[1]["message"]["content"][0]["name"] =
                    json!(format!("mcp__{AFTER}__lookup"));
                (env.root.join("p/s1.jsonl"), records)
            }
            Source::Codex => (
                env.root.join("2026/rollout-2026-10-22T00-00-00-s1.jsonl"),
                vec![
                    json!({"type":"session_meta","payload":{"id":"s1","cwd":cwd}}),
                    json!({"type":"response_item","payload":{"type":"function_call",
                        "name":format!("mcp__{AFTER}__lookup"),
                        "call_id":"c1","arguments":"{}"}}),
                    json!({"type":"response_item","payload":{"type":"function_call_output",
                        "call_id":"c1","output":"several words of output"}}),
                ],
            ),
        };
        for (record, at) in records
            .iter_mut()
            .zip([call_at.or(hours(0)), call_at, result_at])
        {
            let record = record.as_object_mut().unwrap();
            record.remove("timestamp");
            if let Some(at) = at {
                let at = at.format(&time::format_description::well_known::Rfc3339);
                record.insert("timestamp".into(), json!(at.unwrap()));
            }
        }
        if two_passes {
            write_records(&path, &records[..2]);
            env.run(source, Folder::day(0), None);
            append_records(&path, &records[2..]);
        } else {
            write_records(&path, &records);
        }
        env.run(source, Folder::day(0), None);
        let agg = env.scope(source).agg;
        let stored = agg.all_tools.keys().any(|tool| tool.contains(AFTER))
            || agg.all_parts.keys().any(|slot| slot.server.is_some());
        assert_eq!(stored, named, "{source:?}, {case}");
        let results = agg
            .all_parts
            .iter()
            .filter(|(slot, _)| slot.part == Part::Addon);
        assert_eq!(
            results.map(|(_, b)| b.events).sum::<u64>(),
            1,
            "{source:?}, {case}"
        );
        env.cleanup();
    }
}

#[test]
fn a_claude_result_is_named_with_its_call_only() {
    a_result_is_named_with_its_call_only(Source::Claude);
}

#[test]
fn a_codex_result_is_named_with_its_call_only() {
    a_result_is_named_with_its_call_only(Source::Codex);
}

/// A cell's inner call without a time of its own, or from another day, cannot
/// lend its name to the cell's result.
#[test]
fn a_codex_inner_call_without_the_cells_day_names_nothing() {
    let start = Folder::day(0).date().midnight().assume_utc();
    let at = |hours: i64| {
        (start + time::Duration::hours(hours))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    for (case, inner_at, named) in [
        ("the same day", Some(at(2)), true),
        ("no time", None, false),
        ("the day before", Some(at(-2)), false),
    ] {
        let env = Env::uninstalled("labels-forward-codex-inner");
        env.install(Folder::day(0) - time::Duration::days(1));
        let cwd = env.cwd();
        let mut inner = json!({"type":"event_msg","payload":{"type":"item_completed",
            "item":{"type":"McpToolCall","server":AFTER,"tool":"lookup",
                "result":{"content":[{"type":"text","text":"issues"}]}}}});
        if let Some(at) = inner_at {
            inner["timestamp"] = json!(at);
        }
        let records = vec![
            json!({"timestamp":at(1),"type":"session_meta","payload":{"id":"s1","cwd":cwd}}),
            json!({"timestamp":at(1),"type":"response_item","payload":{"type":"custom_tool_call",
                "name":"exec","call_id":"k1","input":"tools.exec_command({cmd: 'cat a.md'})"}}),
            inner,
            json!({"timestamp":at(3),"type":"response_item","payload":{
                "type":"custom_tool_call_output","call_id":"k1",
                "output":"cell output with issues"}}),
        ];
        let path = env.root.join("2026/rollout-2026-10-22T00-00-00-s1.jsonl");
        write_records(&path, &records);
        env.run(Source::Codex, Folder::day(0), None);
        let agg = env.scope(Source::Codex).agg;
        let stored = agg.all_tools.keys().any(|tool| tool.contains(AFTER))
            || agg.all_parts.keys().any(|slot| slot.server.is_some());
        assert_eq!(stored, named, "{case}");
        env.cleanup();
    }
}

/// A folder used once and then left alone still gets each file list by name,
/// on the day the last day without names has left that list.
#[test]
fn a_quiet_folder_gets_its_file_lists_on_the_day_they_may_go() {
    let mut folder = Folder::new("labels-forward-quiet-lists");
    folder.setting.on = true;
    folder.setting.first = Folder::after(0);
    folder.work(1, "s1", AFTER);
    let first = folder.pass(1).expect("the counted day uploads");
    assert!(first.get("top_files_7d").is_none() && first.get("top_files").is_none());
    for day in 2..7 {
        assert_eq!(folder.pass(day), None, "day {day}");
    }
    let week = folder.pass(7).expect("the 7-day list may go by name");
    let file = format!("{AFTER}.md");
    assert_eq!(
        rows(&week, "top_files_7d")[0]["relative_path_or_name"],
        file
    );
    assert!(week.get("top_files").is_none());
    for day in 8..30 {
        folder.pass(day);
    }
    let month = folder.pass(30);
    let month = month.unwrap_or_else(|| panic!("the 30-day list may go: {}", folder.last));
    assert_eq!(rows(&month, "top_files")[0]["relative_path_or_name"], file);
    folder.env.cleanup();
}

/// With a start date the all-time rows are a copy of the 30-day ones. After a
/// real switch they carry no add-on name, like the totals they stand for.
#[test]
fn the_all_time_copy_under_a_start_date_names_no_add_on() {
    let mut folder = Folder::new("labels-forward-start-copy");
    folder.setting.on = true;
    folder.setting.first = Folder::after(0);
    folder.setting.start = Some(day_of(Folder::day(1).date()));
    folder.work(1, "s1", AFTER);
    let body = folder.pass(1).expect("the first own day uploads");
    let named = |window: &str| {
        let rows = rows(&body, "parts").iter();
        rows.filter(|row| row["window"] == window && row.get("server").is_some())
            .count()
    };
    assert_eq!((named("30d"), named("all")), (1, 0), "{body}");
    folder.env.cleanup();
}

/// A tool dated ahead of today (a clock that ran fast) is no proof that the
/// folder was used since labels came on.
#[test]
fn a_tool_dated_ahead_of_today_does_not_name_the_folder() {
    let mut folder = Folder::new("labels-forward-ahead");
    folder.work(7, "s1", AFTER);
    folder.pass(7).expect("the counted day uploads");
    let body = folder.turn_on(5).expect("a label change uploads once");
    assert!(body.get("workspace_label").is_none(), "{body}");
    assert!(!body.to_string().contains(FOLDER), "{body}");
    folder.env.cleanup();
}

/// With a start date a file list goes by name as soon as every day since the
/// start may be named. No day before the start is ever in it: not the day of
/// the change, which cannot be split, and not after the clock was set back.
#[test]
fn file_lists_under_a_start_date_hold_no_earlier_day() {
    let mut folder = Folder::new("labels-forward-start-lists");
    folder.setting.on = true;
    folder.setting.first = Folder::after(0);
    // The new account signed in at noon of day 1.
    let noon = Folder::day(1).date().midnight().assume_utc() + time::Duration::hours(12);
    let saved = crate::backfill::BackfillState {
        backfill_cutoff_at: noon
            .format(&time::format_description::well_known::Rfc3339)
            .ok(),
        backfill_cutoff_user_id: Some("b".into()),
        ..Default::default()
    };
    folder.setting.start = harvest::saved_start(&saved, Some("b"));
    assert_eq!(folder.setting.start, Some(day_of(Folder::day(2).date())));
    // Each day is read by a pass of its own day, so that it is counted.
    folder.work(0, "s1", OFF);
    assert_eq!(folder.pass(0), None);
    folder.work(1, "s2", SWITCH);
    // Before the first own day nothing goes.
    assert_eq!(folder.pass(1), None);
    folder.work(2, "s3", AFTER);
    let body = folder.pass(2).expect("the first own day uploads");
    for list in ["top_files", "top_files_7d"] {
        let names: Vec<_> = rows(&body, list)
            .iter()
            .map(|row| row["relative_path_or_name"].as_str().unwrap())
            .collect();
        assert_eq!(names, [format!("{AFTER}.md")], "{list}");
    }
    for word in [OFF, SWITCH] {
        assert!(!body.to_string().contains(word), "{word} in {body}");
    }
    // The clock set back to the day of the change, with new work dated there.
    folder.work(1, "s4", SWITCH);
    assert_eq!(folder.pass(1), None);
    folder.work(3, "s5", AFTER);
    let later = folder.pass(3).expect("new work uploads");
    assert!(!later.to_string().contains(SWITCH), "{later}");
    folder.env.cleanup();
}

/// A Mac whose clock runs ahead dates its lines on a day the server has not
/// begun. Counted while labels were off, their names go on no day, also when
/// labels are switched on before that day begins.
#[test]
fn a_clock_ahead_of_the_server_names_nothing_while_labels_are_off() {
    let mut folder = Folder::new("labels-forward-clock-ahead");
    // The server is still on day 0; the Mac already writes day 1.
    folder.setting.answered = Some(Folder::day(0).unix_timestamp());
    folder.work(1, "s1", OFF);
    // Also a file named by a line that is no tool result.
    let (cwd, date) = (folder.env.cwd(), Folder::day(1).date());
    let note = json!({"type":"attachment","uuid":"note-1","sessionId":"s1","cwd":cwd,"timestamp":ts(date, 9),
        "attachment":{"type":"nested_memory","filename":format!("{cwd}/{OFF}-notes/CLAUDE.md"),"content":"NESTED"}});
    fs::OpenOptions::new()
        .append(true)
        .open(folder.env.root.join("p/s1.jsonl"))
        .unwrap()
        .write_all(body(&as_session(vec![note], "s1")).as_bytes())
        .unwrap();
    let off = folder.pass(1).expect("the counted day uploads");
    assert!(!off.to_string().contains(OFF), "{off}");
    assert!(folder.last.contains("results_unnamed"), "{}", folder.last);
    // Switched on at the end of the server's day 0: day 1 is a whole day after.
    folder.setting.on = true;
    folder.setting.first = Folder::after(0);
    folder.setting.answered = Some(Folder::day(1).unix_timestamp());
    folder.work(1, "s2", AFTER);
    let body = folder.pass(1).expect("the switch and the new work upload");
    assert!(!body.to_string().contains(OFF), "{body}");
    assert!(body.to_string().contains(AFTER), "{body}");
    // Seven whole days later the 7-day file list goes by name, without it.
    folder.setting.answered = Some(Folder::day(7).unix_timestamp());
    folder.work(7, "s3", AFTER);
    let week = folder.pass(7).expect("a week later uploads");
    assert!(!rows(&week, "top_files_7d").is_empty(), "{week}");
    assert!(!week.to_string().contains(OFF), "{week}");
    folder.env.cleanup();
}

/// The seven-day list is by name only with details: without them the day it
/// would turn is no reason to upload.
#[test]
fn the_seven_day_list_mode_needs_details() {
    let mut setting = Setting {
        on: true,
        titles_off: false,
        first: Folder::after(0),
        device: "device-a",
        start: None,
        answered: None,
        payloads: Vec::new(),
    };
    let names_first = setting.first;
    let mut target = UploadTarget {
        uploader: &mut setting,
        machine_id: "machine-test",
        destination: "device-a",
        policy: crate::snapshots::SnapshotUploadPolicy {
            workspace_labels_enabled: true,
            ..Default::default()
        },
        details_enabled: true,
        names_withheld: true,
        names_first,
        start: None,
    };
    let today = |n: i64| day_of(Folder::day(n).date());
    assert_eq!(target.lists_named(today(6)), (false, false));
    assert_eq!(target.lists_named(today(7)), (true, false));
    target.details_enabled = false;
    assert_eq!(target.lists_named(today(7)), (false, false));
    assert_eq!(target.lists_named(today(30)), (false, true));
    // An answer without a first day.
    target.names_first = None;
    assert_eq!(target.names_from(), None);
    assert_eq!(target.lists_named(today(30)), (false, false));
}
