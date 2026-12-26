//! Workspace selection and uploads for sessions whose working folders are gone.
use super::*;
use crate::backfill::{nothing_saved, PassStart, StartAnswer, StartOwner};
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
    server: OffsetDateTime,
    days: bool,
    sent: Flip,
}

impl Uploader for Settings {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        if !self.days {
            return Ok(window_upload::Hint::default().into());
        }
        Ok(serde_json::from_value::<window_upload::Hint>(json!({
            "destination":"a", "at":self.server.unix_timestamp_nanos() as i64,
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
            server: OffsetDateTime::now_utc(),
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

/// One measured request and its tool result on each selected day.
fn turn(source: Source, cwd: &str, session: &str, day: Date, n: u32) -> Vec<Value> {
    match source {
        Source::Claude => {
            let mut rows = as_session(claude_turn(cwd, day, n), session);
            rows[1]["message"]["usage"] = json!({"input_tokens":100+n,"output_tokens":10});
            rows[1]["message"]["stop_reason"] = json!("tool_use");
            rows
        }
        Source::Codex => {
            let at = ts(day, n);
            let id = format!("call-{n}");
            vec![
                json!({"timestamp":at,"type":"response_item","payload":{
                    "type":"function_call","name":"exec_command","call_id":id,"arguments":"{}"}}),
                json!({"timestamp":at,"type":"token_usage_record","ordinal":n,"payload":{
                    "usage":{"input_tokens":100+n,"cached_input_tokens":0,"cache_write_input_tokens":0,
                    "output_tokens":10,"reasoning_output_tokens":0,"total_tokens":110+n}}}),
                json!({"timestamp":at,"type":"response_item","payload":{
                    "type":"function_call_output","call_id":id,"output":"several words of output"}}),
            ]
        }
    }
}

/// A saved pin for a transcript with no scope or checkpoint. Counting is
/// authorized from birth. Local and server dates stay fixed across passes.
fn unscoped(source: Source, sessions: &[&str], ages: &[i64]) -> (Env, Settings) {
    let now = OffsetDateTime::now_utc();
    let first = now - time::Duration::days(ages[0] + 1);
    let env = Env::uninstalled("shared-unscoped");
    let mut settings = Settings {
        server: now,
        days: true,
        sent: Flip {
            accept: true,
            ..Default::default()
        },
    };
    env.run(source, first - time::Duration::days(1), Some(&mut settings));
    let install = install_path(&env.state, source.label());
    let mut saved = checkpoint::read_json::<Value>(&install).unwrap().unwrap();
    saved["gate"]["since_nanos"] = json!(1);
    checkpoint::write_json(&install, &saved).unwrap();
    let path = harvest::index_path(&env.state, source);
    let mut index = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    for &id in sessions {
        let key = format!("{id}.jsonl");
        let file = env.root.join("p").join(&key);
        let mut lines = Vec::new();
        if source == Source::Codex {
            lines.push(json!({"type":"session_meta","payload":{"id":id,"cwd":env.cwd()}}));
        }
        for (i, age) in ages.iter().enumerate() {
            let day = now.date() - time::Duration::days(*age);
            lines.extend(turn(source, &env.cwd(), id, day, i as u32 + 1));
        }
        write_records(&file, &lines);
        let meta = fs::metadata(&file).unwrap();
        let (dev, ino) = checkpoint::file_identity(&meta);
        index["files"][key.as_str()] = json!({
            "path":file,"dev":dev,"ino":ino,"size":meta.len(),"mtime":checkpoint::stamp(&meta),
            "scope":null,"unscoped":true,"start":0,"first_seen":first.unix_timestamp(),
            "last_seen":day_of(now.date()) - 1
        });
    }
    checkpoint::write_json(&path, &index).unwrap();
    fs::remove_dir(&env.workspace).unwrap();
    (env, settings)
}

fn idle(env: &Env, source: Source, settings: &mut Settings) {
    settings.sent.payloads.clear();
    settings.sent.session_days.clear();
    checkpoint::TRANSCRIPT_BYTES.set(0);
    let stats = env.run(source, settings.server, Some(settings));
    assert_eq!(
        (
            stats.files_read,
            stats.scan_errors,
            checkpoint::TRANSCRIPT_BYTES.get()
        ),
        (0, 0, 0)
    );
    assert!(settings.sent.payloads.is_empty() && settings.sent.session_days.is_empty());
}

fn continued(env: &Env, source: Source, settings: &mut Settings, id: &str) -> PathBuf {
    let path = env.root.join(format!("p/{id}.jsonl"));
    append_records(
        &path,
        &turn(source, &env.cwd(), id, settings.server.date(), 10),
    );
    read_changed(env, source, settings, id)
}

fn read_changed(env: &Env, source: Source, settings: &mut Settings, id: &str) -> PathBuf {
    let now = settings.server;
    let key = format!("{id}.jsonl");
    let path = env.root.join("p").join(&key);
    let index = read_index(&env.state, source);
    let pin = &index.files[&key];
    assert!(pin.unscoped && pin.scope.is_none() && pin.start == 0);
    // The server says "no start" where nothing is saved.
    let saved = crate::backfill::load_backfill_state_for_send(&env.state);
    let answer = nothing_saved(&saved).then_some(StartAnswer::None);
    let device = ottto_core::LocalDeviceBinding {
        device_id: "synthetic".into(),
        machine_id: None,
        sources: Vec::new(),
    };
    let owner = StartOwner {
        user: Some("a"),
        device: &device,
        destination_namespace: "synthetic",
    };
    let start = PassStart::read(&env.state, &owner, answer.as_ref()).first_day();
    let target = UploadTarget {
        uploader: settings,
        machine_id: "machine-test",
        destination: "device|machine|api",
        policy: Default::default(),
        details_enabled: false,
        names_withheld: false,
        start,
    };
    let mut run = Run {
        clock: &env.clock,
        roster: None,
        start_verdicts: Default::default(),
        state_dir: env.state.clone(),
        now,
        deadline: Instant::now() + Duration::from_secs(120),
        resolver: &mut FolderResolver::default(),
        repair_left: 0,
        repair_budget: REPAIR_BYTES_PER_DAY,
        large_turn: None,
        large_set_aside: None,
    };
    let stats = run_source(&mut run, source, from_ref(&env.root), Some(target), None);
    assert_eq!(
        (
            stats.files_read,
            stats.new_files,
            stats.bytes_repair,
            stats.checkpoint_restarts
        ),
        (1, 1, 0, 0)
    );
    let size = fs::metadata(&path).unwrap().len();
    assert_eq!(stats.session_writes.counted_bytes, size);
    assert_eq!(
        stats.lines.lines + stats.lines.prefix_skipped,
        fs::read_to_string(&path).unwrap().lines().count() as u64
    );
    let saved = read_index(&env.state, source);
    assert_eq!(saved.files[&key].start, size);
    assert_eq!(saved.files[&key].scope.as_ref(), Some(&shared()));
    path
}

/// Check both uploads, including every session-day request count.
fn sent_days(settings: &Settings, id: &str, daily: &[i64], days: &[i64]) -> BTreeMap<String, u64> {
    let date = |age: &i64| (settings.server.date() - time::Duration::days(*age)).to_string();
    let sent = &settings.sent;
    assert_eq!((sent.payloads.len(), sent.session_days.len()), (1, 1));
    let body = &sent.payloads[0];
    assert_eq!(body["workspace_hash"], shared());
    let mut tokens = BTreeMap::<String, u64>::new();
    for row in body["daily_aggregates"].as_array().unwrap() {
        *tokens
            .entry(row["date"].as_str().unwrap().to_owned())
            .or_default() += row["tokens_entered_est"].as_u64().unwrap();
    }
    assert_eq!(
        tokens.keys().cloned().collect::<Vec<_>>(),
        daily.iter().map(date).collect::<Vec<_>>()
    );
    assert!(tokens.values().all(|&n| n > 0));
    let post: Value = serde_json::from_slice(&sent.session_days[0]).unwrap();
    let mut posted = Vec::new();
    for unit in post["units"].as_array().unwrap() {
        assert_eq!(unit["workspace_hash"], shared());
        assert_eq!(unit["session_id"], id);
        assert_eq!(unit["start_offset"], 0);
        assert_eq!(unit["requests"], 1);
        posted.push(unit["day"].as_str().unwrap().to_owned());
    }
    posted.sort();
    assert_eq!(posted, days.iter().map(date).collect::<Vec<_>>());
    tokens
}

#[test]
fn unscoped_sessions_count_once_on_continuation_and_add_to_published_days() {
    for source in [Source::Claude, Source::Codex] {
        let (env, mut settings) = unscoped(source, &["one", "two"], &[92, 91, 14, 13]);
        idle(&env, source, &mut settings);
        // A timestamp change alone adds no lines.
        File::options()
            .write(true)
            .open(env.root.join("p/one.jsonl"))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        idle(&env, source, &mut settings);
        let first = continued(&env, source, &mut settings, "one");
        let sent = sent_days(&settings, "one", &[91, 14, 13, 0], &[13, 0]);
        idle(&env, source, &mut settings);
        let second = continued(&env, source, &mut settings, "two");
        let raised = sent_days(&settings, "two", &[91, 14, 13, 0], &[13, 0]);
        for (date, n) in sent {
            assert_eq!(raised[&date], 2 * n);
        }
        let mut expected = v2_rows(&read_whole(source, &[&first, &second]).agg);
        expected.retain(|(day, _), _| *day >= day_of(settings.server.date()) - 91);
        assert_eq!(v2_rows(&shared_scope(&env, source).agg), expected);
        idle(&env, source, &mut settings);
        env.cleanup();
    }
}

#[test]
fn a_deleted_folder_session_sends_only_days_from_the_account_start_date() {
    for source in [Source::Claude, Source::Codex] {
        let (env, mut settings) = unscoped(source, &["resumed"], &[3, 2, 1]);
        let cutoff = (settings.server.date() - time::Duration::days(2))
            .midnight()
            .assume_utc()
            + time::Duration::hours(12);
        crate::backfill::save_backfill_state(
            &env.state,
            &crate::backfill::BackfillState {
                backfill_cutoff_at: Some(
                    cutoff
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap(),
                ),
                backfill_cutoff_user_id: Some("a".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let file = continued(&env, source, &mut settings, "resumed");
        let kept = shared_scope(&env, source);
        assert_eq!(
            v2_rows(&kept.agg),
            v2_rows(&read_whole(source, &[&file]).agg)
        );
        assert!(kept
            .agg
            .days
            .keys()
            .any(|(d, _)| *d < day_of(cutoff.date())));
        sent_days(&settings, "resumed", &[1, 0], &[1, 0]);
        env.cleanup();
    }
}

#[test]
fn replaced_and_truncated_unscoped_files_count_once_then_only_the_appended_turn() {
    for source in [Source::Claude, Source::Codex] {
        for replace in [true, false] {
            let (env, mut settings) = unscoped(source, &["saved"], &[3, 2, 1]);
            let now = settings.server;
            let path = env.root.join("p/saved.jsonl");
            let identity = || checkpoint::file_identity(&fs::metadata(&path).unwrap());
            let original = identity();
            let bytes = fs::read(&path).unwrap();
            let days: &[i64] = if replace {
                let copy = path.with_extension("tmp");
                fs::copy(&path, &copy).unwrap();
                fs::rename(copy, &path).unwrap();
                assert_ne!(identity(), original);
                assert_eq!(fs::read(&path).unwrap(), bytes);
                &[3, 2, 1]
            } else {
                let yesterday = now.date() - time::Duration::days(1);
                let last = body(&turn(source, &env.cwd(), "saved", yesterday, 3));
                let kept = bytes.strip_suffix(last.as_bytes()).unwrap();
                File::options()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(kept.len() as u64)
                    .unwrap();
                assert_eq!(identity(), original);
                &[3, 2]
            };

            read_changed(&env, source, &mut settings, "saved");
            let sent = sent_days(&settings, "saved", days, days);
            let check_totals = || {
                assert_eq!(
                    v2_rows(&shared_scope(&env, source).agg),
                    v2_rows(&read_whole(source, &[&path]).agg)
                );
            };
            check_totals();
            idle(&env, source, &mut settings);

            let extra = turn(source, &env.cwd(), "saved", now.date(), 10);
            append_records(&path, &extra);
            let read = env.run(source, now, Some(&mut settings));
            assert_eq!(
                (read.files_read, read.new_files, read.bytes_repair),
                (1, 0, 0)
            );
            assert_eq!(read.session_writes.counted_bytes, body(&extra).len() as u64);
            assert_eq!(
                read.lines.lines + read.lines.prefix_skipped,
                extra.len() as u64
            );
            check_totals();

            // Open items gain residency on their own days without entering again.
            let mut daily = days.to_vec();
            daily.push(0);
            let updated = sent_days(&settings, "saved", &daily, &[0]);
            for (date, tokens) in sent {
                assert_eq!(updated[&date], tokens);
            }
            idle(&env, source, &mut settings);
            env.cleanup();
        }
    }
}
