//! Workspace selection and uploads for sessions whose working folders are gone.
use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

fn shared() -> String {
    sha256_hex(&["composition", "other-folders"])
}

fn shared_scope(env: &Env, source: Source) -> scope::Scope {
    let id = shared();
    let path = scope_path(&env.state, source, &id);
    let mut scope = load_scope(&path, source, &id).unwrap().unwrap();
    scope.load_all_shards(&path).unwrap();
    scope
}

fn session(env: &Env, source: Source, day: Date, id: &str) -> (PathBuf, Vec<Value>) {
    let (claude, mut codex) = every_family(&env.cwd(), day);
    let lines = match source {
        Source::Claude => as_session(claude, id),
        Source::Codex => {
            codex[0]["payload"]["id"] = json!(id);
            codex.push(json!({"type":"token_usage_record","timestamp":ts(day,9),
                "payload":{"usage":{"input_tokens":100,"output_tokens":10}}}));
            codex
        }
    };
    (env.root.join(format!("p/{id}.jsonl")), lines)
}

#[test]
fn a_restored_folder_takes_new_sessions_and_the_shared_workspace_keeps_its_counts() {
    for source in [Source::Claude, Source::Codex] {
        let mut env = Env::new("shared-folder");
        let now = base_now();
        let original = env.workspace.clone();
        for id in ["one", "two"] {
            env.workspace = original.join(id).join("work");
            let (path, lines) = session(&env, source, now.date(), id);
            write_records(&path, &lines);
        }
        let mut sent = Capture::default();
        let read = env.run(source, now, Some(&mut sent));
        assert_eq!((read.files_read, read.scopes_committed), (2, 1));
        assert_eq!(sent.payloads.len(), 1);
        let body = &sent.payloads[0];
        assert_eq!(body["workspace_hash"], shared());
        for field in ["repository_hash", "workspace_label", "repository_label"] {
            assert!(body.get(field).is_none());
        }
        let saved = shared_scope(&env, source);
        assert!(saved.info.workspace_path.is_empty());
        assert_eq!(saved.files.len(), 2);
        assert!(total_tokens(&saved.agg) > 0);
        assert!(read_index(&env.state, source).cwd_scopes.is_empty());

        fs::create_dir_all(&env.workspace).unwrap();
        let idle = env.run(source, now, Some(&mut sent));
        assert_eq!(
            (idle.bytes_new, idle.bytes_repair, idle.files_read),
            (0, 0, 0)
        );
        assert_eq!(sent.payloads.len(), 1);
        let (path, lines) = session(&env, source, now.date(), "three");
        write_records(&path, &lines);
        assert_eq!(env.run(source, now, Some(&mut sent)).files_read, 1);
        assert_eq!(shared_scope(&env, source).agg, saved.agg);
        assert_eq!(
            sent.payloads[1]["workspace_hash"],
            sha256_hex(&[&env.cwd()])
        );
        assert!(env.scope(source).files.contains_key("three.jsonl"));
        let index = read_index(&env.state, source);
        assert_eq!(index.files["two.jsonl"].scope.as_ref(), Some(&shared()));
        assert_eq!(index.cwd_scopes[&env.cwd()], sha256_hex(&[&env.cwd()]));
        env.cleanup();
    }
}

#[test]
fn relative_reads_in_a_continued_session_keep_their_tokens_without_file_names() {
    for source in [Source::Claude, Source::Codex] {
        let env = Env::new("shared-files");
        let now = base_now();
        let (path, lines) = session(&env, source, now.date(), "continued");
        fs::remove_dir(&env.workspace).unwrap();
        write_records(&path, &lines[..1]);
        assert_eq!(env.run(source, now, None).files_read, 1);
        // The relative paths in the shell commands now name real files.
        for name in ["README.md", "docs/b.md", "src/a.rs", "src/b.rs"] {
            env.file(name);
        }
        append_records(&path, &lines[1..]);
        let mut sent = Capture::default();
        env.run(source, now, Some(&mut sent));
        let body = &sent.payloads[0];
        assert_eq!(body["workspace_hash"], shared());
        assert_eq!(body["top_files"], json!([]));
        let saved = shared_scope(&env, source);
        assert!(saved.agg.all_files.is_empty() && saved.agg.day_files.is_empty());
        let tokens = |body: &Value| {
            body["parts"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["part"] == "shell_read")
                .map(|row| row["tokens_entered_est"].as_u64().unwrap())
                .sum::<u64>()
        };
        let counted = tokens(body);
        assert!(counted > 0);
        let (path, lines) = session(&env, source, now.date(), "local");
        write_records(&path, &lines);
        env.run(source, now, Some(&mut sent));
        let local = &sent.payloads[1];
        assert!(!local["top_files"].as_array().unwrap().is_empty());
        assert_eq!(tokens(local), counted);
        env.cleanup();
    }
}

struct Settings {
    days: bool,
    sent: Flip,
}

impl Uploader for Settings {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        if !self.days {
            return Ok(window_upload::Hint::default().into());
        }
        Ok(serde_json::from_value::<window_upload::Hint>(json!({
            "destination":"a", "at":OffsetDateTime::now_utc().unix_timestamp_nanos() as i64,
            "labels_on_since":null, "folders":false
        }))?
        .into())
    }
    fn daily_names(&self) -> upload::DailyNames {
        upload::DailyNames::Off
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        self.sent.upload(request)
    }
    fn post_windows(&mut self, body: &[u8]) -> anyhow::Result<window_upload::Reply> {
        self.sent.post_windows(body)
    }
}

#[test]
fn the_contract_controls_session_days_and_readable_labels_control_both_requests() {
    for source in [Source::Claude, Source::Codex] {
        let env = Env::uninstalled("shared-settings");
        let now = base_now();
        let (path, lines) = session(&env, source, now.date(), "imported");
        write_records(&path, &lines);
        fs::remove_dir(&env.workspace).unwrap();
        let mut settings = Settings {
            days: true,
            sent: Flip {
                accept: true,
                ..Default::default()
            },
        };
        env.run(source, now, Some(&mut settings));
        record_opening_verdict(&env, source, &path, now, false);
        let read = env.run(source, now, Some(&mut settings));
        assert_eq!(read.files_read, 1);
        assert_eq!(
            shared_scope(&env, source).files["imported.jsonl"].offset,
            fs::metadata(&path).unwrap().len()
        );
        let sent = &settings.sent;
        assert_eq!((sent.payloads.len(), sent.session_days.len()), (1, 1));
        let posted: Value = serde_json::from_slice(&sent.session_days[0]).unwrap();
        let unit = &posted["units"][0];
        assert_eq!(unit["workspace_hash"], shared());
        assert!(unit.get("repository_hash").is_none());
        assert_eq!(unit["names_withheld"], true);
        assert_eq!(unit["start_offset"], 0);
        let tool = match source {
            Source::Claude => "search_code",
            Source::Codex => "list_issues",
        };
        assert_eq!(sent.payloads[0]["tools"], json!([]));
        assert!(!posted.to_string().contains(tool));
        assert!(!sent.payloads[0].to_string().contains(tool));

        settings.days = false;
        let (path, lines) = session(&env, source, now.date(), "daily");
        write_records(&path, &lines);
        let read = env.run(source, now, Some(&mut settings));
        assert_eq!((read.files_read, read.uploaded), (1, 1));
        assert_eq!(settings.sent.session_days.len(), 1);
        assert!(shared_scope(&env, source).files["daily.jsonl"]
            .parse
            .counts
            .is_empty());
        env.cleanup();
    }
}

#[test]
fn paused_sources_and_closed_harvest_settings_stop_at_the_source_gate() {
    for (app, source) in harvest::source_order(0) {
        let env = Env::uninstalled("shared-paused");
        let support = env.workspace.parent().unwrap();
        let (path, lines) = session(&env, source, base_now().date(), "paused");
        write_records(&path, &lines);
        fs::remove_dir(&env.workspace).unwrap();
        let slug = app.api_slug();
        let markers = support.join("snapshots");
        fs::create_dir_all(&markers).unwrap();
        fs::write(markers.join(format!("{slug}.source-disabled")), "pending").unwrap();
        let device = ottto_core::LocalDeviceBinding {
            device_id: "synthetic".into(),
            machine_id: Some("machine".into()),
            sources: vec![slug.into()],
        };
        checkpoint::TRANSCRIPT_BYTES.set(0);
        harvest::run_for_device(
            support,
            support,
            &mut Default::default(),
            &env.clock,
            Some(device),
        )
        .unwrap();
        assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), 0);
        assert!(!env.state.exists());

        let marker = crate::context_composition::harvest::org_disabled_marker_path(support, app);
        let allowed = |hint| crate::upload_policy::harvest_allowed(&marker, "synthetic", hint);
        assert!(!allowed(None));
        assert!(allowed(Some(true)));
        assert!(!allowed(Some(false)));
        assert!(!allowed(None));
        env.cleanup();
    }
}

#[test]
fn every_folder_must_be_provably_gone() {
    for source in [Source::Claude, Source::Codex] {
        let env = Env::new("shared-uncertain");
        let link = env.workspace.join("link");
        symlink("deleted", &link).unwrap();
        let blocked = env.workspace.join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = blocked.join("work");
        let file = env.workspace.join("file");
        fs::write(&file, "x").unwrap();
        let mut cases = vec![
            vec![],
            vec![link.clone()],
            vec![link.join("child")],
            vec![file],
            vec![env.workspace.join("deleted"), link],
        ];
        // Privileged runners can traverse a mode-zero directory.
        if denied.metadata().unwrap_err().kind() == std::io::ErrorKind::PermissionDenied {
            cases.push(vec![denied]);
        }
        for (i, folders) in cases.iter().enumerate() {
            let mut rows = vec![json!({"type":"session_meta","payload":{"id":format!("s{i}")}})];
            rows.extend(folders.iter().map(|cwd| match source {
                Source::Claude => json!({"type":"user","cwd":cwd}),
                Source::Codex => json!({"type":"turn_context","payload":{"cwd":cwd}}),
            }));
            write_records(&env.root.join(format!("p/s{i}.jsonl")), &rows);
        }
        let mut sent = Capture::default();
        let stats = env.run(source, base_now(), Some(&mut sent));
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(stats.unscoped, cases.len() as u64);
        assert_eq!(stats.files_read, 0);
        assert!(sent.payloads.is_empty());
        env.cleanup();
    }
}
