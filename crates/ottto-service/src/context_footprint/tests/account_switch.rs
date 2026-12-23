//! Which recently used folders a pass uploads after the signed-in account
//! changed on this Mac, and what it sends when the account changes during the
//! pass. Each case runs for Claude Code and for Codex.
use super::*;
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
    _env: EnvGuard,
}

impl Mac {
    fn new(name: &str) -> Self {
        let support = test_scratch::ScratchDir::new(&format!("footprint-switch-{name}"));
        let _env = EnvGuard::set("OTTTO_LOCAL_PLATFORM_SUPPORT_DIR", &support);
        Self { support, _env }
    }

    /// The account and device files a finished sign-in of `user` leaves.
    fn files_of(&self, user: &str) -> LocalDeviceBinding {
        ottto_core::FileAccountStore::default()
            .save(&LocalAccountBinding {
                state: LocalAccountState::Connected,
                user: Some(LocalAccountUser {
                    id: user.to_string(),
                    email: format!("{user}@example.com"),
                    display_name: None,
                }),
                organization: Some(LocalAccountOrganization {
                    id: "org".to_string(),
                    name: "Example".to_string(),
                }),
                connected_at: None,
                last_refreshed_at: None,
                message: None,
                can_reconnect: None,
            })
            .unwrap();
        let device = LocalDeviceBinding {
            device_id: format!("device-{user}"),
            machine_id: Some("otm_test".to_string()),
            sources: vec!["claude_code".to_string(), "codex".to_string()],
        };
        ottto_core::FileDeviceStore::default()
            .save(&device)
            .unwrap();
        device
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

    fn pass(&self, device: &LocalDeviceBinding) -> PassAccount {
        PassAccount::begin(device, &self.support)
    }
}

/// Noon UTC, `days` from today.
fn noon(days: i64) -> OffsetDateTime {
    OffsetDateTime::now_utc().replace_time(time::Time::MIDNIGHT)
        + time::Duration::days(days)
        + time::Duration::hours(12)
}

/// The folders used on this Mac, each with the times of its uses in order.
/// `None` is a use whose time was not recorded.
fn uses() -> Vec<(&'static str, Vec<Option<OffsetDateTime>>)> {
    let at = |days: i64, hours: i64| Some(noon(days) + time::Duration::hours(hours));
    vec![
        ("before", vec![at(-6, 0)]),
        // After the start time of day -4, but on that same UTC day.
        ("switch-day", vec![at(-4, 6)]),
        ("after", vec![at(-3, 0)]),
        ("again", vec![at(-1, 0)]),
        ("returned", vec![at(-6, 0), at(-1, 0)]),
        ("undated", vec![None]),
    ]
}

fn folders(root: &Path) -> Vec<(PathBuf, Vec<Option<OffsetDateTime>>)> {
    uses()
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
/// folders one pass of `account` reads.
fn claude_folders(root: &Path, account: &PassAccount) -> BTreeSet<String> {
    let transcripts = root.join("transcripts");
    fs::create_dir_all(&transcripts).unwrap();
    let projection = Arc::new(CwdProjection::default());
    let now = SystemTime::now();
    for (index, (dir, times)) in folders(root).into_iter().enumerate() {
        let path = transcripts.join(format!("session-{index}.jsonl"));
        fs::write(&path, "").unwrap();
        for (read, at) in times.into_iter().enumerate() {
            let mut line = json!({"type": "user", "cwd": dir});
            if let Some(at) = at {
                line["timestamp"] = json!(at.format(&Rfc3339).unwrap());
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
    names(
        pass_workspaces(&projection, now, account, &mut 0)
            .into_iter()
            .map(|workspace| workspace.path),
    )
}

/// Codex: every use is a fresh session start.
fn codex_folders(root: &Path, account: &PassAccount) -> BTreeSet<String> {
    let starts: Vec<(PathBuf, Option<String>)> = folders(root)
        .into_iter()
        .flat_map(|(dir, times)| {
            times
                .into_iter()
                .map(move |at| (dir.clone(), at.map(|at| at.format(&Rfc3339).unwrap())))
        })
        .collect();
    names(crate::codex_prelude_footprint::tests::folders_taken(
        &starts, account,
    ))
}

/// [regress] The upload of recently used folders ignored the saved start of
/// an account that began on this Mac without its earlier history: its first
/// pass uploaded the folders the earlier account had used. Only folders used
/// on a whole UTC day after the start go; a start that cannot be read, or
/// was saved for another user, sends none. Without a start every folder goes,
/// as before.
#[test]
#[serial_test::serial]
fn a_saved_start_decides_which_recent_folders_are_uploaded() {
    type Setup = fn(&Mac) -> LocalDeviceBinding;
    let cases: [(&str, Setup, &[&str]); 5] = [
        (
            "start fresh",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(noon(-4)))
            },
            &["after", "again", "returned"],
        ),
        (
            "bring past usage",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", None)
            },
            &[
                "after",
                "again",
                "before",
                "returned",
                "switch-day",
                "undated",
            ],
        ),
        (
            "switch back to the first account",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(noon(-4)));
                mac.sign_in("a", Some(noon(-2)))
            },
            &["again", "returned"],
        ),
        (
            "a start saved for another user",
            |mac| {
                mac.sign_in("a", None);
                mac.sign_in("b", Some(noon(-4)));
                mac.files_of("c")
            },
            &[],
        ),
        (
            "a start that cannot be read",
            |mac| {
                mac.sign_in("a", None);
                let device = mac.sign_in("b", Some(noon(-4)));
                fs::write(crate::backfill::backfill_state_path(&mac.support), b"{").unwrap();
                device
            },
            &[],
        ),
    ];
    type Folders = fn(&Path, &PassAccount) -> BTreeSet<String>;
    let apps: [(&str, Folders); 2] = [("claude", claude_folders), ("codex", codex_folders)];
    for (case, setup, expected) in cases {
        for (app, taken) in apps {
            let mac = Mac::new("folders");
            let device = setup(&mac);
            let root = test_scratch::ScratchDir::new("footprint-switch-work");
            let expected: BTreeSet<String> = expected.iter().map(|name| name.to_string()).collect();
            assert_eq!(taken(&root, &mac.pass(&device)), expected, "{app}: {case}");
        }
    }
}

fn claude_send(
    account: &PassAccount,
    client: &SnapshotApiClient,
    support: &Path,
    request: &mut ContextFootprintIngestRequest,
) -> Result<bool> {
    upload_if_changed(
        client,
        &|| Ok("synthetic-relay".to_string()),
        &|| account.still_signed_in(),
        support,
        "synthetic-destination",
        request,
        RULES,
    )
}

fn codex_send(
    account: &PassAccount,
    client: &SnapshotApiClient,
    support: &Path,
    request: &mut ContextFootprintIngestRequest,
) -> Result<bool> {
    request.agent_source = "codex".to_string();
    crate::codex_prelude_footprint::upload_checked(
        &|| account.still_signed_in(),
        client,
        "synthetic-relay",
        support,
        "synthetic-destination",
        request,
        RULES,
        Some(1),
    )
}

/// [regress] A pass kept sending with the credential it began with after the
/// signed-in account changed. Each upload now reads the account and device
/// files again right before it goes out: once either differs from what the
/// pass began with, nothing is sent and no receipt is written.
#[test]
#[serial_test::serial]
fn an_account_change_during_a_pass_stops_its_uploads() {
    type Send = fn(
        &PassAccount,
        &SnapshotApiClient,
        &Path,
        &mut ContextFootprintIngestRequest,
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
    let changes: [(&str, Change); 3] = [
        ("another account signed in", |mac| {
            mac.sign_in("b", Some(noon(0)));
        }),
        ("the account file names another user", |mac| {
            let device = ottto_core::FileDeviceStore::default().load().unwrap();
            mac.files_of("b");
            ottto_core::FileDeviceStore::default()
                .save(&device.unwrap())
                .unwrap();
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

            // The first folder goes out while the account is still signed in.
            let mut first = sample_request();
            let (client, server) = config_upload_backend(ACCEPTED);
            let sent = send(&account, &client, &mac.support, &mut first);
            assert!(matches!(sent, Ok(true)), "{app}: {change}: {sent:?}");
            server.join().unwrap();
            assert!(receipt(&first).exists(), "{app}: {change}");

            apply(&mac);

            // The next folder of the same pass: nothing may reach a server.
            let mut second = sample_request();
            second.workspace_hash = "workspace-b".to_string();
            let nowhere = SnapshotApiClient::new("http://127.0.0.1:9".to_string());
            let sent = send(&account, &nowhere, &mac.support, &mut second);
            assert!(matches!(sent, Ok(false)), "{app}: {change}: {sent:?}");
            assert!(!receipt(&second).exists(), "{app}: {change}");
        }
    }
}
