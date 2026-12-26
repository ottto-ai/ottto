//! Which recently used folders a pass uploads after the signed-in account
//! changed on this Mac, and what it sends when the account changes during the
//! pass. Each case runs for Claude Code and for Codex.
use super::*;
use crate::backfill::{nothing_saved, StartAnswer};
use crate::snapshot_client::config_upload_backend;
use ottto_protocol::{
    LocalAccountBinding, LocalAccountOrganization, LocalAccountState, LocalAccountUser,
};
use std::collections::BTreeSet;

const ACCEPTED: &str = r#"{"accepted":true}"#;
const RULES: FootprintRules = FootprintRules {
    policy: SnapshotUploadPolicy::MOST_PRIVATE,
    names_withheld: false,
    codex_skill_list: false,
};

struct EnvGuard(&'static str, Option<std::ffi::OsString>);

impl EnvGuard {
    fn set(key: &'static str, value: &Path) -> Self {
        let previous = std::env::var_os(key);
        unsafe { std::env::set_var(key, value) };
        Self(key, previous)
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.1 {
            Some(previous) => unsafe { std::env::set_var(self.0, previous) },
            None => unsafe { std::env::remove_var(self.0) },
        }
    }
}

/// One Mac's support folder, as the account, device and start files name it.
struct Mac {
    support: test_scratch::ScratchDir,
    /// Midnight UTC of the day the case began: every time in it counts from
    /// here, so a case that runs across midnight keeps its days.
    today: OffsetDateTime,
    _env: EnvGuard,
}

impl Mac {
    fn new(name: &str) -> Self {
        let support = test_scratch::ScratchDir::new(&format!("footprint-switch-{name}"));
        let _env = EnvGuard::set("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support);
        Self {
            support,
            today: OffsetDateTime::now_utc().replace_time(time::Time::MIDNIGHT),
            _env,
        }
    }

    /// Noon UTC, `days` from the day the case began.
    fn noon(&self, days: i64) -> OffsetDateTime {
        self.today + time::Duration::days(days) + time::Duration::hours(12)
    }

    /// The account file of `user` in `organization`.
    fn account_file(&self, user: &str, organization: &str) {
        ottto_core::FileAccountStore::default()
            .save(&LocalAccountBinding {
                state: LocalAccountState::Connected,
                user: Some(LocalAccountUser {
                    id: user.to_string(),
                    email: format!("{user}@example.com"),
                    display_name: None,
                }),
                organization: Some(LocalAccountOrganization {
                    id: organization.to_string(),
                    name: "Example".to_string(),
                }),
                connected_at: None,
                last_refreshed_at: None,
                message: None,
                can_reconnect: None,
            })
            .unwrap();
    }

    /// The device file of the connection `id`.
    fn device_file(&self, id: &str) -> LocalDeviceBinding {
        let device = LocalDeviceBinding {
            device_id: id.to_string(),
            machine_id: Some("otm_test".to_string()),
            sources: vec!["claude_code".to_string(), "codex".to_string()],
        };
        ottto_core::FileDeviceStore::default()
            .save(&device)
            .unwrap();
        device
    }

    /// The account and device files a finished sign-in of `user` leaves.
    fn files_of(&self, user: &str) -> LocalDeviceBinding {
        self.account_file(user, "org");
        self.device_file(&format!("device-{user}"))
    }

    /// `user` signs in. `start` is its answer to the account question, saved
    /// as the sign-in saves it: a time ("start fresh from today") or none
    /// ("bring its past usage here").
    fn sign_in(&self, user: &str, start: Option<OffsetDateTime>) -> LocalDeviceBinding {
        let at = start.map(|at| at.format(&Rfc3339).unwrap());
        crate::backfill::apply_claim_backfill_policy_for_destination(
            &self.support,
            Some(if at.is_some() { "from" } else { "full" }),
            at.as_deref(),
            user,
            Some(&format!("namespace-{user}")),
        )
        .unwrap();
        self.files_of(user)
    }

    /// A pass that begins at noon of the day the case began. The server says
    /// "no start" where nothing is saved, and gives no answer where something
    /// is: these cases are about what is saved.
    fn pass(&self, device: &LocalDeviceBinding) -> PassAccount {
        let saved = crate::backfill::load_backfill_state_for_send(&self.support);
        let answer = nothing_saved(&saved).then_some(StartAnswer::None);
        self.pass_told(device, answer.as_ref())
    }

    fn pass_told(&self, device: &LocalDeviceBinding, answer: Option<&StartAnswer>) -> PassAccount {
        PassAccount::begin_at(device, self.noon(0)).start("secret", &self.support, answer)
    }
}

const LATER_ROW: &str = "dated-by-a-later-row";

/// The folders used on this Mac, each with the recorded times of its uses in
/// order. `None` is a use whose time was not recorded.
fn uses(mac: &Mac) -> Vec<(&'static str, Vec<Option<String>>)> {
    let at = |days: i64, hours: i64| {
        let at = mac.noon(days) + time::Duration::hours(hours);
        Some(at.format(&Rfc3339).unwrap())
    };
    vec![
        ("before", vec![at(-6, 0)]),
        // After the start time of day -4, but on that same UTC day.
        ("switch-day", vec![at(-4, 6)]),
        ("after", vec![at(-3, 0)]),
        ("again", vec![at(-1, 0)]),
        ("returned", vec![at(-6, 0), at(-1, 0)]),
        ("undated", vec![None]),
        // Not dated itself. In Codex a later meta row of the same session
        // carries a time: the session is then dated by it, as on main.
        (LATER_ROW, vec![None]),
        // Dated the day after the pass runs: no clock that agrees with this
        // Mac's recorded it.
        ("dated-ahead", vec![at(1, 0)]),
        // A recorded time whose UTC date is past the last one a date holds.
        (
            "no-utc-date",
            vec![Some("9999-12-31T23:59:59-01:00".to_string())],
        ),
    ]
}

fn folders(mac: &Mac, root: &Path) -> Vec<(PathBuf, Vec<Option<String>>)> {
    uses(mac)
        .into_iter()
        .map(|(name, times)| {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            (dir, times)
        })
        .collect()
}

fn names(paths: impl IntoIterator<Item = PathBuf>) -> BTreeSet<String> {
    paths
        .into_iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect()
}

/// Claude Code: every use is a transcript line read by snapshot sync, the
/// first as a whole-file read and each later one as added lines. Answers the
/// folders one pass of `account` reads, and how many it left out.
fn claude_folders(mac: &Mac, root: &Path, account: &PassAccount) -> (BTreeSet<String>, usize) {
    let projection = Arc::new(CwdProjection::default());
    let now = read_folders(mac, root, &projection);
    let (workspaces, left) = pass_workspaces(&projection, now, account, &mut 0);
    let taken = names(workspaces.into_iter().map(|workspace| workspace.path));
    (taken, left)
}

/// Reads one transcript per folder into `projection`; answers when.
fn read_folders(mac: &Mac, root: &Path, projection: &Arc<CwdProjection>) -> SystemTime {
    let transcripts = root.join("transcripts");
    fs::create_dir_all(&transcripts).unwrap();
    let now = SystemTime::now();
    for (index, (dir, times)) in folders(mac, root).into_iter().enumerate() {
        let path = transcripts.join(format!("session-{index}.jsonl"));
        fs::write(&path, "").unwrap();
        for (read, at) in times.into_iter().enumerate() {
            let mut line = json!({"type": "user", "cwd": dir});
            if let Some(at) = at {
                line["timestamp"] = json!(at);
            }
            let mode = if read == 0 {
                DeliveryMode::Full
            } else {
                DeliveryMode::Tail
            };
            deliver(
                &mut projection.observer(),
                &claude_view(&path, now, mode),
                &[line],
                DeliveryEnd::Complete,
            );
        }
    }
    now
}

/// Codex: every use is a fresh session start. Answers the folders one pass
/// of `account` selects, and how many session starts it left out; a session
/// with no start time builds no upload in any case.
fn codex_folders(mac: &Mac, root: &Path, account: &PassAccount) -> (BTreeSet<String>, usize) {
    let meta = |n: usize, dir: &Path, at: Option<String>| {
        let mut payload = json!({"id": format!("s{n}"), "cwd": dir, "context_window": 1000});
        if let Some(at) = at {
            payload["timestamp"] = json!(at);
        }
        json!({"type": "session_meta", "payload": payload})
    };
    let mut sessions: Vec<Vec<Value>> = Vec::new();
    for (dir, times) in folders(mac, root) {
        for at in times {
            let n = sessions.len();
            let mut rows = vec![meta(n, &dir, at)];
            if dir.ends_with(LATER_ROW) {
                let dated = mac.noon(-1).format(&Rfc3339).unwrap();
                rows.push(meta(n, &root.join("again"), Some(dated)));
            }
            sessions.push(rows);
        }
    }
    let (taken, left) = crate::codex_prelude_footprint::tests::folders_taken(&sessions, account);
    (names(taken), left)
}

/// [regress] The upload of recently used folders ignored the saved start of
/// an account that began on this Mac without its earlier history: its first
/// pass uploaded the folders the earlier account had used. Only folders used
/// on a whole UTC day after the start go; a start that cannot be read, or
/// was saved for another user, sends none. Without a start every folder goes,
/// as before.
#[test]
#[serial_test::serial]
fn a_saved_start_decides_which_recent_folders_a_pass_takes() {
    type Setup = fn(&Mac) -> LocalDeviceBinding;
    const ALL: &[&str] = &[
        "after",
        "again",
        "before",
        "dated-ahead",
        LATER_ROW,
        "no-utc-date",
        "returned",
        "switch-day",
        "undated",
    ];
    let cases: [(&str, Setup, &[&str]); 8] = [
        // Nothing was ever saved, and the server knows no start.
        ("no start file", |mac| mac.files_of("a"), ALL),
        (
            "start fresh",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(mac.noon(-4)))
            },
            &["after", "again", "returned"],
        ),
        (
            "bring past usage",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", None)
            },
            ALL,
        ),
        (
            "switch back to the first account",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(mac.noon(-4)));
                mac.sign_in("a", Some(mac.noon(-2)))
            },
            &["again", "returned"],
        ),
        (
            "a start saved for another user",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(mac.noon(-4)));
                mac.files_of("c")
            },
            &[],
        ),
        (
            "a start with no UTC date",
            |mac| {
                mac.sign_in("a", None);
                let device = mac.sign_in("b", Some(mac.noon(-4)));
                let path = crate::backfill::backfill_state_path(&mac.support);
                let mut state: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                state["backfill_cutoff_at"] = json!("9999-12-31T23:59:59-01:00");
                fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
                device
            },
            &[],
        ),
        (
            "a start behind a link to nothing",
            |mac| {
                mac.sign_in("a", None);
                let device = mac.sign_in("b", Some(mac.noon(-4)));
                let path = crate::backfill::backfill_state_path(&mac.support);
                fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(mac.support.join("unmounted"), &path).unwrap();
                device
            },
            &[],
        ),
        (
            "a start that cannot be read",
            |mac| {
                mac.sign_in("a", None);
                let device = mac.sign_in("b", Some(mac.noon(-4)));
                fs::write(crate::backfill::backfill_state_path(&mac.support), b"{").unwrap();
                device
            },
            &[],
        ),
    ];
    for (case, setup, expected) in cases {
        for (app, taken) in APPS {
            let mac = Mac::new("folders");
            let device = setup(&mac);
            let root = test_scratch::ScratchDir::new("footprint-switch-work");
            let mut expected: BTreeSet<String> =
                expected.iter().map(|name| name.to_string()).collect();
            // The Codex session's later row is dated the day before the pass,
            // which both of these accounts take.
            let dated_later = ["start fresh", "switch back to the first account"];
            if app == "codex" && dated_later.contains(&case) {
                expected.insert(LATER_ROW.to_string());
            }
            let (taken, _) = taken(&mac, &root, &mac.pass(&device));
            assert_eq!(taken, expected, "{app}: {case}");
        }
    }
}

/// A folder is left out only when no transcript dates it on a day the
/// account takes. One that an old transcript and a new one both name goes,
/// and is not counted as left; one that two old transcripts name counts once.
/// [behaviour] The whole history is a known person's whose sign-in brought
/// it. A state file that is gone says neither, until the server does.
#[test]
#[serial_test::serial]
fn the_whole_history_needs_a_sign_in_that_brought_it() {
    let mac = Mac::new("whole-history");
    let device = mac.sign_in("a", None);
    assert!(mac.pass(&device).takes_whole_history());
    let device = mac.sign_in("b", Some(mac.noon(-4)));
    assert!(!mac.pass(&device).takes_whole_history());
    fs::remove_file(crate::backfill::backfill_state_path(&mac.support)).unwrap();
    assert!(!mac.pass_told(&device, None).takes_whole_history());
    assert!(mac
        .pass_told(&device, Some(&StartAnswer::None))
        .takes_whole_history());
    // No account file: nobody is known to be signed in.
    let device = mac.sign_in("c", None);
    assert!(mac.pass(&device).takes_whole_history());
    fs::remove_file(mac.support.join("account.json")).unwrap();
    assert!(!mac.pass(&device).takes_whole_history());
}

#[test]
#[serial_test::serial]
fn a_folder_several_transcripts_name_is_taken_or_left_once() {
    let mac = Mac::new("several");
    mac.sign_in("a", None);
    let device = mac.sign_in("b", Some(mac.noon(-4)));
    let root = test_scratch::ScratchDir::new("footprint-switch-several");
    let projection = Arc::new(CwdProjection::default());
    let now = SystemTime::now();
    let transcripts = [
        ("old", "both", -6),
        ("new", "both", -1),
        ("older", "before", -7),
        ("old-again", "before", -6),
    ];
    for (transcript, folder, days) in transcripts {
        let dir = root.join(folder);
        fs::create_dir_all(&dir).unwrap();
        let path = root.join(format!("{transcript}.jsonl"));
        fs::write(&path, "").unwrap();
        let at = mac.noon(days).format(&Rfc3339).unwrap();
        deliver(
            &mut projection.observer(),
            &claude_view(&path, now, DeliveryMode::Full),
            &[json!({"type": "user", "cwd": dir, "timestamp": at})],
            DeliveryEnd::Complete,
        );
    }
    let (workspaces, left) = pass_workspaces(&projection, now, &mac.pass(&device), &mut 0);
    let taken = names(workspaces.into_iter().map(|workspace| workspace.path));
    assert_eq!(taken, BTreeSet::from(["both".to_string()]));
    assert_eq!(left, 1);
}

type Folders = fn(&Mac, &Path, &PassAccount) -> (BTreeSet<String>, usize);
const APPS: [(&str, Folders); 2] = [("claude", claude_folders), ("codex", codex_folders)];

/// The pass's log line lets a reader tell "went, from this day" from
/// "nothing went because the start is unclear": it counts what went and what
/// the saved start left out (folders for Claude Code, session starts for
/// Codex, where one folder was used in two sessions), and names the first
/// day that goes. An unclear start, and no start, name no day; an unclear
/// start leaves everything out and says so in its own field, with a count
/// of 0.
#[test]
#[serial_test::serial]
fn a_pass_log_line_counts_what_a_saved_start_left_out() {
    type Setup = fn(&Mac) -> LocalDeviceBinding;
    // What the line says after `x_sent=2 `.
    type Line = fn(&Mac, usize) -> String;
    let cases: [(&str, Setup, [usize; 2], Line); 5] = [
        (
            // Its first day is tomorrow: nothing goes yet, and the line says
            // from when.
            "start fresh today",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(mac.noon(0)))
            },
            [9, 10],
            |mac, left| {
                let first = mac.noon(1).date();
                format!("x_left_no_day={left} x_start_unclear=0 x_start_day={first}")
            },
        ),
        (
            "a start behind a link to nothing",
            |mac| {
                mac.sign_in("a", None);
                let device = mac.sign_in("b", Some(mac.noon(-4)));
                let path = crate::backfill::backfill_state_path(&mac.support);
                fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(mac.support.join("unmounted"), &path).unwrap();
                device
            },
            [9, 10],
            |_, _| "x_left_no_day=0 x_start_unclear=1".to_string(),
        ),
        (
            "start fresh",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(mac.noon(-4)))
            },
            [6, 6],
            |mac, left| {
                let first = mac.noon(-3).date();
                format!("x_left_no_day={left} x_start_unclear=0 x_start_day={first}")
            },
        ),
        (
            "bring past usage",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", None)
            },
            [0, 0],
            |_, _| "x_left_no_day=0 x_start_unclear=0".to_string(),
        ),
        (
            "a start that cannot be read",
            |mac| {
                mac.sign_in("a", None);
                let device = mac.sign_in("b", Some(mac.noon(-4)));
                fs::write(crate::backfill::backfill_state_path(&mac.support), b"{").unwrap();
                device
            },
            [9, 10],
            |_, _| "x_left_no_day=0 x_start_unclear=1".to_string(),
        ),
    ];
    for (case, setup, expected, line) in cases {
        for ((app, taken), expected) in APPS.into_iter().zip(expected) {
            let mac = Mac::new("log");
            let device = setup(&mac);
            let root = test_scratch::ScratchDir::new("footprint-switch-work");
            let account = mac.pass(&device);
            let (_, left) = taken(&mac, &root, &account);
            assert_eq!(left, expected, "{app}: {case}");
            assert_eq!(
                account.log_fields("x", 2, left),
                format!("x_sent=2 {}", line(&mac, left)),
                "{app}: {case}"
            );
        }
    }
}

/// One upload of a Claude Code pass. `during` runs while its token is made,
/// which is before the account is read again.
fn claude_send(
    account: &PassAccount,
    client: &SnapshotApiClient,
    support: &Path,
    request: &mut ContextFootprintIngestRequest,
    during: &dyn Fn(),
) -> Result<bool> {
    upload_if_changed(
        client,
        &|| {
            during();
            Ok("synthetic-relay".to_string())
        },
        &|| account.may_send(support, SnapshotSource::ClaudeCode),
        support,
        "synthetic-destination",
        request,
        RULES,
    )
}

/// One upload of a Codex pass, whose token was made when the pass began:
/// `during` runs between two of its uploads.
fn codex_send(
    account: &PassAccount,
    client: &SnapshotApiClient,
    support: &Path,
    request: &mut ContextFootprintIngestRequest,
    during: &dyn Fn(),
) -> Result<bool> {
    during();
    request.agent_source = "codex".to_string();
    crate::codex_prelude_footprint::upload_checked(
        &|| account.may_send(support, SnapshotSource::Codex),
        client,
        "synthetic-relay",
        support,
        "synthetic-destination",
        request,
        RULES,
        Some(1),
    )
}

/// [regress] A pass read the pause only when it began, so it kept sending for
/// minutes after its app was paused. Each upload now reads it right before it
/// goes out: the rest of the pass sends and records nothing, and the pass
/// after Resume sends the folder that was held.
#[test]
#[serial_test::serial]
fn a_pause_during_a_pass_holds_its_uploads_until_resume() {
    type Send = fn(
        &PassAccount,
        &SnapshotApiClient,
        &Path,
        &mut ContextFootprintIngestRequest,
        &dyn Fn(),
    ) -> Result<bool>;
    let apps: [(SnapshotSource, SnapshotSource, Send, &str); 2] = [
        (
            SnapshotSource::ClaudeCode,
            SnapshotSource::Codex,
            claude_send,
            STATE_DIR,
        ),
        (
            SnapshotSource::Codex,
            SnapshotSource::ClaudeCode,
            codex_send,
            crate::codex_prelude_footprint::STATE_DIR,
        ),
    ];
    for (app, other, send, state_dir) in apps {
        let mac = Mac::new("pause");
        let device = mac.sign_in("a", None);
        let folder = |name: &str| ContextFootprintIngestRequest {
            workspace_hash: name.to_string(),
            ..sample_request()
        };
        let receipt = |name: &str| mac.support.join(state_dir).join(format!("{name}.json"));
        let nowhere = SnapshotApiClient::new("http://127.0.0.1:9".to_string());
        let pause = |source| crate::snapshot_sync::disable_snapshot_source(&mac.support, source);

        // The other app's pause does not stop this one.
        let account = mac.pass(&device);
        let (client, server) = config_upload_backend(ACCEPTED);
        let sent = send(
            &account,
            &client,
            &mac.support,
            &mut folder("workspace-a"),
            &|| pause(other).unwrap(),
        );
        assert!(matches!(sent, Ok(true)), "{app:?}: {sent:?}");
        server.join().unwrap();

        // Its own does, between two folders of the pass.
        let sent = send(
            &account,
            &nowhere,
            &mac.support,
            &mut folder("workspace-b"),
            &|| pause(app).unwrap(),
        );
        assert!(matches!(sent, Ok(false)), "{app:?}: {sent:?}");
        assert!(!receipt("workspace-b").exists(), "{app:?}");

        crate::snapshot_sync::reconnect_snapshot_source(&mac.support, app).unwrap();
        crate::snapshot_sync::resume_reconnected_sources(&mac.support);
        let (client, server) = config_upload_backend(ACCEPTED);
        let sent = send(
            &mac.pass(&device),
            &client,
            &mac.support,
            &mut folder("workspace-b"),
            &|| (),
        );
        assert!(matches!(sent, Ok(true)), "{app:?}: {sent:?}");
        server.join().unwrap();
        assert!(receipt("workspace-b").exists(), "{app:?}");
    }
}

/// [regress] A pass kept sending with the credential it began with after the
/// signed-in account changed. Each upload now reads the account and device
/// files again right before it goes out: once the user, the organization or
/// the device differs from what the pass began with, nothing is sent and no
/// upload is recorded, for the rest of that pass.
#[test]
#[serial_test::serial]
fn an_account_change_during_a_pass_stops_its_uploads() {
    type Send = fn(
        &PassAccount,
        &SnapshotApiClient,
        &Path,
        &mut ContextFootprintIngestRequest,
        &dyn Fn(),
    ) -> Result<bool>;
    type Change = fn(&Mac);
    let apps: [(&str, Send, &str); 2] = [
        ("claude", claude_send, STATE_DIR),
        (
            "codex",
            codex_send,
            crate::codex_prelude_footprint::STATE_DIR,
        ),
    ];
    let changes: [(&str, Change); 5] = [
        ("another account signed in", |mac| {
            mac.sign_in("b", Some(mac.noon(0)));
        }),
        ("only the user differs", |mac| mac.account_file("b", "org")),
        ("only the organization differs", |mac| {
            mac.account_file("a", "another-org");
        }),
        ("only the device differs", |mac| {
            mac.device_file("device-new");
        }),
        ("signed out", |_| {
            ottto_core::FileAccountStore::default().reset().unwrap();
        }),
    ];
    for (app, send, state_dir) in apps {
        for (change, apply) in changes {
            let mac = Mac::new("during");
            let device = mac.sign_in("a", None);
            let account = mac.pass(&device);
            let receipt = |request: &ContextFootprintIngestRequest| {
                mac.support
                    .join(state_dir)
                    .join(format!("{}.json", request.workspace_hash))
            };
            let folder = |name: &str| ContextFootprintIngestRequest {
                workspace_hash: name.to_string(),
                ..sample_request()
            };
            let nowhere = SnapshotApiClient::new("http://127.0.0.1:9".to_string());

            // The first folder goes out while the account is still signed in.
            let mut first = folder("workspace-a");
            let (client, server) = config_upload_backend(ACCEPTED);
            let sent = send(&account, &client, &mac.support, &mut first, &|| ());
            assert!(matches!(sent, Ok(true)), "{app}: {change}: {sent:?}");
            server.join().unwrap();
            assert!(receipt(&first).exists(), "{app}: {change}");

            // The next folder of the same pass: nothing may reach a server.
            let mut second = folder("workspace-b");
            let sent = send(&account, &nowhere, &mac.support, &mut second, &|| {
                apply(&mac)
            });
            assert!(matches!(sent, Ok(false)), "{app}: {change}: {sent:?}");
            assert!(!receipt(&second).exists(), "{app}: {change}");

            // The files say the first account again: the pass stays stopped.
            mac.files_of("a");
            let mut third = folder("workspace-c");
            let sent = send(&account, &nowhere, &mac.support, &mut third, &|| ());
            assert!(matches!(sent, Ok(false)), "{app}: {change}: {sent:?}");
            assert!(!receipt(&third).exists(), "{app}: {change}");
        }
    }
}

/// [regress] After a pass's account check had failed, the pass still went on
/// to every remaining folder (for Claude Code it started a read in each),
/// though nothing of them could be sent. Both passes now take their folders
/// through `until_stopped`: once a check has failed, or the pass's time is
/// up, no further folder is taken.
#[test]
#[serial_test::serial]
fn a_pass_takes_no_further_folder_after_its_account_check_failed() {
    let mac = Mac::new("further");
    let device = mac.sign_in("a", None);
    let later = std::time::Instant::now() + std::time::Duration::from_secs(600);

    // Signed in throughout: every folder is taken.
    let account = mac.pass(&device);
    let mut taken = Vec::new();
    for folder in account.until_stopped(later, 1..=3) {
        taken.push((
            folder,
            account.may_send(&mac.support, SnapshotSource::Codex),
        ));
    }
    assert_eq!(taken, [(1, true), (2, true), (3, true)]);

    // Another account signs in while the second folder is worked on.
    let account = mac.pass(&device);
    let mut taken = Vec::new();
    for folder in account.until_stopped(later, 1..=3) {
        if folder == 2 {
            mac.sign_in("b", Some(mac.noon(0)));
        }
        taken.push((
            folder,
            account.may_send(&mac.support, SnapshotSource::Codex),
        ));
    }
    assert_eq!(taken, [(1, true), (2, false)]);

    // A pass whose time is up takes none.
    let account = mac.pass(&mac.files_of("a"));
    let now = std::time::Instant::now();
    assert_eq!(account.until_stopped(now, 1..=3).count(), 0);
}

/// The memory list links a store to a repository by the same recent folders.
fn memory_folders(mac: &Mac, root: &Path, account: &PassAccount) -> (BTreeSet<String>, usize) {
    let projection = Arc::new(CwdProjection::default());
    let now = read_folders(mac, root, &projection);
    let taken = projection.recent_cwds(now, |day| account.takes(day));
    (names(taken.into_keys().map(PathBuf::from)), 0)
}

/// With no start on disk that a pass can use, the settings answer decides:
/// its start cuts like a saved one, "none" takes every folder, and without an
/// answer nothing goes. What was answered is saved for the next pass.
#[test]
#[serial_test::serial]
fn the_settings_answer_decides_where_no_start_is_saved() {
    let lists: [(&str, Folders); 3] = [APPS[0], APPS[1], ("memory list", memory_folders)];
    for (list, taken) in lists {
        for on_disk in ["nothing", "unreadable", "another connection"] {
            let mac = Mac::new("answer");
            let device = mac.files_of("b");
            let file = crate::backfill::backfill_state_path(&mac.support);
            match on_disk {
                "unreadable" => fs::write(&file, b"{").unwrap(),
                "another connection" => {
                    let before = mac.device_file("device-before");
                    mac.pass_told(&before, Some(&StartAnswer::None));
                    mac.files_of("b");
                }
                _ => {}
            }
            let folders = |account: &PassAccount| {
                let root = test_scratch::ScratchDir::new("footprint-switch-work");
                taken(&mac, &root, account).0
            };
            for answer in [None, Some(&StartAnswer::Unclear)] {
                let account = mac.pass_told(&device, answer);
                assert!(folders(&account).is_empty(), "{list}: {on_disk}");
                assert!(!account.takes_whole_history());
            }
            let start = mac.noon(-4).format(&Rfc3339).unwrap();
            let account = mac.pass_told(&device, Some(&StartAnswer::From(start)));
            for account in [account, mac.pass_told(&device, None)] {
                let folders = folders(&account);
                assert!(folders.contains("after"), "{list}: {on_disk}");
                assert!(!folders.contains("before"), "{list}: {on_disk}");
                assert!(!folders.contains("switch-day"), "{list}: {on_disk}");
            }

            fs::remove_file(&file).unwrap();
            let account = mac.pass_told(&device, Some(&StartAnswer::None));
            for account in [account, mac.pass_told(&device, None)] {
                assert!(folders(&account).contains("before"), "{list}: {on_disk}");
                assert!(account.takes_whole_history());
            }
        }
    }
}

/// An answer that comes back after the sign-in changed is not saved.
#[test]
#[serial_test::serial]
fn an_answer_for_an_earlier_sign_in_is_not_saved() {
    type Change = fn(&Mac);
    let changes: [Change; 4] = [
        |mac| mac.account_file("c", "org"),
        |mac| {
            mac.device_file("device-new");
        },
        |_| drop(ottto_core::FileAccountStore::default().reset().unwrap()),
        // The next account's sign-in, with a start of its own.
        |mac| {
            mac.sign_in("c", Some(mac.noon(-1)));
        },
    ];
    for (case, change) in changes.into_iter().enumerate() {
        let mac = Mac::new("late");
        let device = mac.files_of("b");
        let pass = PassAccount::begin_at(&device, mac.noon(0));
        change(&mac);
        let before = crate::backfill::load_backfill_state(&mac.support);
        let start = StartAnswer::From(mac.noon(-4).format(&Rfc3339).unwrap());
        let _ = pass.start("secret", &mac.support, Some(&start));
        let after = crate::backfill::load_backfill_state(&mac.support);
        assert_eq!(after, before, "{case}");
    }
}
