//! Codex transcripts that change encoding between passes.
use super::*;

const CODEX: Source = Source::Codex;

fn archive(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, zstd::bulk::compress(text.as_bytes(), 1).unwrap()).unwrap();
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc() + time::Duration::minutes(1)
}

fn turn(env: &Env, ago: i64) -> Vec<Value> {
    closed_codex_turn(&env.cwd(), now().date() - time::Duration::days(ago))
}

fn accept(env: &Env, path: &Path, at: OffsetDateTime) {
    record_opening_verdict(env, CODEX, path, at, false);
}

fn history(env: &Env, at: OffsetDateTime) -> SourceStats {
    env.history(CODEX, at, "synthetic-destination", (0, 0))
}

fn assert_not_opened_again(run: impl Fn() -> SourceStats) {
    checkpoint::TRANSCRIPT_BYTES.set(0);
    assert_eq!(run().files_read, 0);
    assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), 0);
}

#[test]
fn a_compressed_import_counts_the_same_as_plain_once() {
    let read = |compressed| {
        let env = Env::uninstalled("codex-encoding");
        let at = now();
        let path = env.root.join("a.jsonl");
        let text = body(&turn(&env, 8));
        let path = if compressed {
            let path = path.with_extension("jsonl.zst");
            archive(&path, &text);
            path
        } else {
            write_records(&path, &turn(&env, 8));
            path
        };
        assert_eq!(env.run(CODEX, at, None).files_read, 0);
        let index = read_index(&env.state, CODEX);
        let pin = &index.files["a.jsonl"];
        assert_eq!(
            (pin.start, pin.size),
            (text.len() as u64, text.len() as u64)
        );
        assert!(!pin.done && pin.head.len == 0 && pin.path.ends_with("a.jsonl"));
        accept(&env, &path, at);
        let read = history(&env, at);
        assert_eq!((read.bytes_new, read.bytes_repair), (text.len() as u64, 0));
        assert_eq!(history(&env, at).files_read, 0);
        let rows = v2_rows(&env.scope(CODEX).agg);
        assert!(!rows.is_empty());
        env.cleanup();
        rows
    };
    assert_eq!(read(false), read(true));
}

#[test]
fn a_compressed_import_waits_for_its_day_and_an_answer_here() {
    let env = Env::uninstalled("codex-wait");
    let at = now();
    let path = env.root.join("a.jsonl.zst");
    archive(&path, &body(&turn(&env, 7)));
    let stamp = checkpoint::stamp(&fs::metadata(&path).unwrap());
    let install = env.run(CODEX, at, None);
    assert_eq!(install.windows["compressed_noted"], 1);
    let later = at + time::Duration::days(1);
    let pass = |cutoff| env.history(CODEX, later, "synthetic-destination", cutoff);
    assert_eq!(pass((stamp.0 + 1, 0)).bytes_head, 0);
    assert_eq!(pass(stamp).windows["compressed_waiting"], 1);
    let index = read_index(&env.state, CODEX);
    assert!(!index.files["a.jsonl"].done);
    assert_eq!(index.files["a.jsonl"].last_seen, day_of(later.date()));
    accept(&env, &path, later);
    assert_eq!(env.history(CODEX, later, "elsewhere", stamp).files_read, 0);
    assert_eq!(pass(stamp).files_read, 1);
    assert_eq!(pass(stamp).files_read, 0);
    env.cleanup();
}

#[test]
fn a_compressed_session_without_an_import_start_needs_only_its_answer() {
    let env = Env::uninstalled("codex-no-import-start");
    let at = now();
    let path = env.root.join("a.jsonl.zst");
    archive(&path, &body(&turn(&env, 7)));
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    let install = env.run(CODEX, at, Some(&mut uploader));
    assert_eq!(install.windows["compressed_noted"], 1);
    let pass = || {
        let mut run = Run {
            clock: &env.clock,
            roster: None,
            start_verdicts: crate::snapshots::start_verdict_store::load(
                &env.state,
                "synthetic-destination",
                at.unix_timestamp(),
            ),
            state_dir: env.state.clone(),
            now: at,
            deadline: Instant::now() + Duration::from_secs(120),
            resolver: &mut FolderResolver::default(),
            repair_left: 0,
            repair_budget: REPAIR_BYTES_PER_DAY,
            large_turn: None,
            large_set_aside: None,
        };
        harvest::run_with_import(&mut run, CODEX, from_ref(&env.root), None, None, None)
    };
    assert_eq!(pass().windows["compressed_waiting"], 1);
    accept(&env, &path, at);
    // As for a plain file, only while the first destination is in use.
    let set_epoch = |epoch| {
        let file = install_path(&env.state, CODEX.label());
        let mut record: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        record["gate"]["epoch"] = json!(epoch);
        fs::write(&file, record.to_string()).unwrap();
    };
    set_epoch(2);
    assert_eq!(pass().windows["compressed_waiting"], 1);
    set_epoch(1);
    assert_eq!(pass().files_read, 1);
    assert_eq!(pass().files_read, 0);
    env.cleanup();
}

#[test]
fn installation_notes_every_archive_after_its_time_is_up() {
    let env = Env::uninstalled("codex-install-late");
    let at = now();
    let paths = ["a", "b"].map(|name| env.root.join(format!("{name}.jsonl.zst")));
    for (path, ago) in paths.iter().zip([8, 6]) {
        archive(path, &body(&turn(&env, ago)));
        accept(&env, path, at);
    }
    let mut run = Run {
        clock: &env.clock,
        roster: None,
        start_verdicts: Default::default(),
        state_dir: env.state.clone(),
        now: at,
        deadline: Instant::now(),
        resolver: &mut FolderResolver::default(),
        repair_left: 0,
        repair_budget: REPAIR_BYTES_PER_DAY,
        large_turn: None,
        large_set_aside: None,
    };
    let install = run_source(&mut run, CODEX, std::slice::from_ref(&env.root), None, None);
    assert_eq!(
        (install.windows["compressed_noted"], install.files_read),
        (2, 0)
    );
    assert_eq!(history(&env, at).files_read, 2);
    assert_eq!(history(&env, at).files_read, 0);
    env.cleanup();
}

#[test]
fn an_unread_import_closes_after_thirty_days() {
    let env = Env::uninstalled("codex-unread-age");
    let at = now();
    let path = env.root.join("a.jsonl.zst");
    archive(&path, &body(&turn(&env, 1)));
    env.run(CODEX, at, None);
    let waiting = history(&env, at + time::Duration::days(29));
    assert_eq!(waiting.windows["compressed_waiting"], 1);
    let late = at + time::Duration::days(31);
    accept(&env, &path, late);
    checkpoint::TRANSCRIPT_BYTES.set(0);
    let closed = history(&env, late);
    assert_eq!(
        (closed.windows["compressed_held"], closed.bytes_head),
        (1, 0)
    );
    assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), 0);
    assert!(read_index(&env.state, CODEX).files["a.jsonl"].done);
    env.cleanup();
}

#[test]
fn an_archive_without_a_length_names_its_cause() {
    let env = Env::uninstalled("codex-no-length");
    let at = now();
    let path = env.root.join("a.jsonl.zst");
    fs::create_dir_all(&env.root).unwrap();
    let text = body(&turn(&env, 1));
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    encoder.include_contentsize(false).unwrap();
    encoder.write_all(text.as_bytes()).unwrap();
    fs::write(&path, encoder.finish().unwrap()).unwrap();
    let stats = env.run(CODEX, at, None);
    for word in ["compressed_refused", "compressed_no_length"] {
        assert_eq!(stats.windows[word], 1);
    }
    env.cleanup();
}

#[test]
fn an_old_archive_beside_its_plain_file_is_not_counted_as_new() {
    let env = Env::uninstalled("codex-old-siblings");
    let at = now();
    for name in ["beside", "alone"] {
        let path = env.root.join(format!("{name}.jsonl.zst"));
        archive(&path, &body(&turn(&env, 40)));
        File::open(&path)
            .unwrap()
            .set_modified((at - time::Duration::days(40)).into())
            .unwrap();
    }
    write_records(&env.root.join("beside.jsonl"), &turn(&env, 40));
    let stats = env.run(CODEX, at, None);
    assert_eq!(stats.windows["compressed_not_opened"], 1);
    assert_eq!(stats.archived_unpinned, 1);
    env.cleanup();
}

#[test]
fn of_two_archives_with_one_name_the_last_visited_stands() {
    for (ages, noted) in [([1, 40], 0), ([40, 1], 1)] {
        let env = Env::uninstalled("codex-two-homes");
        let at = now();
        let roots = ["first", "second"].map(|name| env.root.join(name));
        for (root, ago) in roots.iter().zip(ages) {
            let path = root.join("a.jsonl.zst");
            archive(&path, &body(&turn(&env, ago)));
            File::open(&path)
                .unwrap()
                .set_modified((at - time::Duration::days(ago)).into())
                .unwrap();
        }
        let mut run = Run {
            clock: &env.clock,
            roster: None,
            start_verdicts: Default::default(),
            state_dir: env.state.clone(),
            now: at,
            deadline: Instant::now() + std::time::Duration::from_secs(60),
            resolver: &mut FolderResolver::default(),
            repair_left: 0,
            repair_budget: REPAIR_BYTES_PER_DAY,
            large_turn: None,
            large_set_aside: None,
        };
        let stats = run_source(&mut run, CODEX, &roots, None, None);
        let count = |word| stats.windows.get(word).copied().unwrap_or(0);
        assert_eq!(count("compressed_noted"), noted);
        assert_eq!(count("compressed_not_opened"), 1 - noted);
        assert_eq!(stats.archived_unpinned, 1);
        let index = read_index(&env.state, CODEX);
        assert_eq!(index.files.contains_key("a.jsonl"), noted == 1);
        env.cleanup();
    }
}

#[test]
fn an_old_or_future_archive_never_reaches_the_decoder() {
    for (installed, age) in [(40, 31), (5, 6), (5, -1)] {
        let env = Env::uninstalled("codex-archive-age");
        let at = now();
        env.install(at - time::Duration::days(installed));
        let path = env.root.join("a.jsonl.zst");
        archive(&path, &body(&turn(&env, age)));
        let modified = at - time::Duration::days(age);
        File::open(&path)
            .unwrap()
            .set_modified(modified.into())
            .unwrap();
        checkpoint::TRANSCRIPT_BYTES.set(0);
        for _ in 0..2 {
            let stats = env.run(CODEX, at, None);
            assert_eq!(stats.windows["compressed_not_opened"], 1);
            assert_eq!(checkpoint::TRANSCRIPT_BYTES.get(), 0);
            assert!(read_index(&env.state, CODEX).files.is_empty());
        }
        env.cleanup();
    }
}

#[test]
fn closed_archives_leave_the_repair_queue_and_keep_their_pins_for_weeks() {
    let env = Env::uninstalled("codex-closed");
    let at = now();
    let keys = [
        "repair.jsonl",
        "bad.jsonl",
        "restart.jsonl",
        "unscoped.jsonl",
        "old.jsonl",
    ];
    for key in keys {
        archive(&env.root.join(format!("{key}.zst")), &body(&turn(&env, 1)));
    }
    env.run(CODEX, at, None);
    let mut index = read_index(&env.state, CODEX);
    for (key, pin) in &mut index.files {
        match key.as_str() {
            "repair.jsonl" => {
                pin.scope = Some(sha256_hex(&[&env.cwd()]));
                pin.waiting = true;
            }
            "bad.jsonl" => pin.quarantined = true,
            "restart.jsonl" => pin.restart_at_end = true,
            "unscoped.jsonl" => pin.unscoped = true,
            "old.jsonl" => pin.first_seen -= 1,
            _ => unreachable!(),
        }
    }
    checkpoint::write_json(&harvest::index_path(&env.state, CODEX), &index).unwrap();
    let closed = history(&env, at);
    assert_eq!(closed.archived, keys.len() as u64);
    assert_eq!((closed.full_read_waiting_files, closed.files_read), (0, 0));
    assert_eq!(history(&env, at + time::Duration::days(31)).archived, 0);
    let saved = read_index(&env.state, CODEX);
    assert!(keys.iter().all(|key| saved.files[*key].done));
    env.cleanup();
}

#[test]
fn a_partial_listing_keeps_an_unread_import_until_the_next_complete_pass() {
    let env = Env::uninstalled("codex-partial-listing");
    let at = now();
    let path = env.root.join("a.jsonl.zst");
    archive(&path, &body(&turn(&env, 1)));
    env.run(CODEX, at, None);
    let later = at + time::Duration::days(29);
    accept(&env, &path, later);
    fs::create_dir_all(env.state.join("scopes")).unwrap();
    harvest::tests::FAIL_SCOPE_ENTRY.set(true);
    let partial = history(&env, later);
    assert_eq!(
        (partial.scan_errors, partial.archived, partial.files_read),
        (1, 0, 0)
    );
    let index = read_index(&env.state, CODEX);
    assert!(!index.files["a.jsonl"].done);
    assert_eq!(index.files["a.jsonl"].last_seen, day_of(later.date()));
    assert_eq!(history(&env, later).files_read, 1);
    assert_eq!(history(&env, later).files_read, 0);
    env.cleanup();
}

#[test]
fn a_new_archive_needs_a_recent_first_line_after_install_and_an_answer() {
    for (age, installed, eligible) in [
        (1, 2, true),
        (3, 2, false),
        (31, 40, false),
        (-2, 2, false),
        (0, 2, false),
    ] {
        let env = Env::uninstalled("codex-unseen");
        let at = now();
        env.install(at - time::Duration::days(installed));
        let mut lines = turn(&env, age);
        if age == 0 {
            lines[0].as_object_mut().unwrap().remove("timestamp");
        }
        let path = env.root.join("new.jsonl.zst");
        archive(&path, &body(&lines));
        let run = || env.run(CODEX, at + time::Duration::hours(7), None);
        assert_eq!(run().files_read, 0);
        accept(&env, &path, at);
        let stats = run();
        if eligible {
            assert_eq!(stats.bytes_new, body(&lines).len() as u64);
        } else {
            assert_eq!(stats.windows["compressed_not_opened"], 1);
            assert!(read_index(&env.state, CODEX).files.is_empty());
        }
        assert_eq!(run().files_read, 0);
        env.cleanup();
    }
}

#[test]
fn a_compressed_tail_must_keep_the_committed_start_and_end() {
    let env = Env::new("codex-tail");
    let at = now();
    let plain = env.root.join("a.jsonl");
    let path = plain.with_extension("jsonl.zst");
    let mut lines = turn(&env, 2);
    lines[0]["padding"] = json!("x".repeat(9000));
    write_records(&plain, &lines);
    accept(&env, &plain, at);
    let run = || env.run(CODEX, at, None);
    let old = run().bytes_new;
    assert_eq!(old, body(&lines).len() as u64);
    fs::remove_file(&plain).unwrap();
    archive(&path, &body(&lines));
    assert_eq!(run().files_read, 0);
    archive(&path, &body(&lines[..1]));
    assert_eq!(run().windows["compressed_mismatch"], 1);
    let tail = body(&turn(&env, 1)[1..]);
    for i in [0, lines.len() - 1] {
        let mut changed = lines.clone();
        changed[i]["extra"] = json!(true);
        archive(&path, &(body(&changed) + &tail));
        assert_eq!(run().windows["compressed_mismatch"], 1);
        assert_eq!(env.scope(CODEX).files["a.jsonl"].offset, old);
        assert_not_opened_again(run);
    }
    archive(&path, &(body(&lines) + &tail));
    let read = run();
    assert_eq!((read.bytes_new, read.bytes_repair), (tail.len() as u64, 0));
    assert_eq!(run().files_read, 0);
    env.cleanup();
}

#[test]
fn unpacking_and_compressing_again_only_counts_each_continuation() {
    let env = Env::uninstalled("codex-continue");
    let at = now();
    let plain = env.root.join("a.jsonl");
    let path = plain.with_extension("jsonl.zst");
    let mut text = body(&turn(&env, 4));
    archive(&path, &text);
    env.run(CODEX, at, None);
    accept(&env, &path, at);
    assert_eq!(history(&env, at).files_read, 1);
    for ago in [3, 2, 1] {
        let tail = body(&turn(&env, ago)[1..]);
        text.push_str(&tail);
        if ago == 2 {
            fs::remove_file(&path).unwrap();
            fs::write(&plain, &text).unwrap();
        } else {
            if ago == 1 {
                fs::remove_file(&plain).unwrap();
            }
            archive(&path, &text);
        }
        let read = env.run(CODEX, at, None);
        assert_eq!((read.bytes_new, read.bytes_repair), (tail.len() as u64, 0));
        assert_eq!(env.run(CODEX, at, None).files_read, 0);
    }
    env.cleanup();
}

#[test]
fn an_archive_with_a_saved_position_but_no_checkpoint_never_restarts() {
    let env = Env::uninstalled("codex-missing-checkpoint");
    let at = now();
    let path = env.root.join("a.jsonl.zst");
    let mut text = body(&turn(&env, 2));
    archive(&path, &text);
    env.run(CODEX, at, None);
    accept(&env, &path, at);
    assert_eq!(history(&env, at).files_read, 1);
    let mut saved = env.scope(CODEX).scope;
    let manifest = scope_path(&env.state, CODEX, &saved.scope_id);
    saved.shards.clear();
    scope::save_scope(&manifest, CODEX, &saved, &mut 0).unwrap();
    text.push_str(&body(&turn(&env, 1)[1..]));
    archive(&path, &text);
    checkpoint::TRANSCRIPT_BYTES.set(0);
    let held = history(&env, at);
    assert_eq!(held.windows["compressed_mismatch"], 1);
    assert_eq!(
        (held.files_read, checkpoint::TRANSCRIPT_BYTES.get()),
        (0, 0)
    );
    env.cleanup();
}

#[test]
fn a_broken_or_interrupted_archive_can_retry_while_other_files_count() {
    for failure in ["short", "extra", "cut"] {
        let env = Env::uninstalled("codex-retry");
        let at = now();
        let path = env.root.join("a.jsonl.zst");
        let text = body(&turn(&env, 3));
        archive(&path, &text);
        accept(&env, &path, at);
        let other = env.root.join("b.jsonl");
        write_records(&other, &turn(&env, 2));
        env.run(CODEX, at, None);
        let mut packed = fs::read(&path).unwrap();
        match failure {
            "short" => {
                packed.pop();
            }
            "extra" => packed.extend(zstd::bulk::compress(b"extra", 1).unwrap()),
            _ => harvest::tests::cut_read(&path),
        }
        fs::write(&path, packed).unwrap();
        let failed = history(&env, at);
        assert_eq!(
            (failed.files_read, failed.quarantined, failed.bytes_repair),
            (1, 0, 0)
        );
        let reason = if failure == "cut" {
            "compressed_cut"
        } else {
            "compressed_refused"
        };
        assert_eq!(failed.windows[reason], 1);
        assert!(!env.scope(CODEX).files.contains_key("a.jsonl"));
        let index = read_index(&env.state, CODEX);
        let pin = &index.files["a.jsonl"];
        assert!(!pin.done && !pin.quarantined && !pin.waiting && pin.head.len == 0);
        archive(&path, &text);
        assert_eq!(env.run(CODEX, at, None).bytes_new, text.len() as u64);
        assert_eq!(history(&env, at).files_read, 0);
        env.cleanup();
    }
}

#[test]
fn the_plain_copy_wins_even_when_the_archive_is_longer() {
    let env = Env::uninstalled("codex-siblings");
    let at = now();
    let path = env.root.join("a.jsonl");
    let text = body(&turn(&env, 2));
    fs::create_dir_all(&env.root).unwrap();
    fs::write(&path, &text).unwrap();
    let archive_path = path.with_extension("jsonl.zst");
    let tail = body(&turn(&env, 1)[1..]);
    archive(&archive_path, &(text.clone() + &tail));
    env.run(CODEX, at, None);
    accept(&env, &path, at);
    assert_eq!(history(&env, at).bytes_new, text.len() as u64);
    assert_eq!(history(&env, at).files_read, 0);
    fs::remove_file(&path).unwrap();
    assert_eq!(history(&env, at).bytes_new, tail.len() as u64);
    env.cleanup();
}

#[test]
fn two_parts_of_one_session_count_but_a_renamed_copy_waits() {
    let env = Env::uninstalled("codex-duplicates");
    let at = now();
    env.install(at - time::Duration::days(4));
    let a = body(&turn(&env, 3));
    let b = body(&turn(&env, 2));
    for (name, text) in [("a", &a), ("b", &b), ("copy", &a)] {
        archive(&env.root.join(format!("{name}.jsonl.zst")), text);
    }
    accept(&env, &env.root.join("a.jsonl.zst"), at);
    let stats = history(&env, at);
    assert_eq!(stats.bytes_new, (a.len() + b.len()) as u64);
    assert_eq!(stats.windows["compressed_held"], 1);
    assert_not_opened_again(|| history(&env, at));
    env.cleanup();
}

#[test]
fn reset_or_replaced_install_state_does_not_reopen_old_archives() {
    for reset in [true, false] {
        let env = Env::new("codex-reset");
        let at = now();
        let path = env.root.join("a.jsonl.zst");
        archive(&path, &body(&turn(&env, 2)));
        accept(&env, &path, at);
        if reset {
            fs::remove_file(harvest::index_path(&env.state, CODEX)).unwrap();
            assert_eq!(env.run(CODEX, at, None).agent_resets, 1);
        } else {
            window_upload::install(&env.state, CODEX, 0, true).unwrap();
        }
        let stats = history(&env, at);
        assert_eq!(stats.windows["compressed_not_opened"], 1);
        assert_eq!(stats.bytes_new, 0);
        env.cleanup();
    }
}

#[test]
fn compressed_history_sends_only_days_since_the_account_start() {
    let mut env = Env::uninstalled("codex-account-start");
    let at = now();
    let first = at.date() - time::Duration::days(1);
    env.start = Some(day_of(first));
    let mut lines = turn(&env, 2);
    lines.extend(turn(&env, 1).into_iter().skip(1));
    let path = env.root.join("a.jsonl.zst");
    archive(&path, &body(&lines));
    let mut uploader = enabled();
    uploader.at = Some(at);
    uploader.accept = true;
    env.run(CODEX, at, Some(&mut uploader));
    accept(&env, &path, at);
    assert_eq!(env.run(CODEX, at, Some(&mut uploader)).files_read, 1);
    let post: Value = serde_json::from_slice(&uploader.session_days[0]).unwrap();
    let units = post["units"].as_array().unwrap();
    assert!(!units.is_empty());
    assert!(units.iter().all(|unit| unit["day"] == first.to_string()));
    env.cleanup();
}

#[test]
fn a_session_sent_as_plain_keeps_its_file_key_and_days_once_compressed() {
    let env = Env::uninstalled("codex-file-key");
    let at = now();
    let plain = env.root.join("a.jsonl");
    let mut text = body(&turn(&env, 2));
    write_records(&plain, &turn(&env, 2));
    let mut uploader = enabled();
    uploader.at = Some(at);
    uploader.accept = true;
    env.run(CODEX, at, Some(&mut uploader));
    accept(&env, &plain, at);
    assert_eq!(env.run(CODEX, at, Some(&mut uploader)).files_read, 1);
    assert_eq!(uploader.session_days.len(), 1);

    fs::remove_file(&plain).unwrap();
    let path = plain.with_extension("jsonl.zst");
    archive(&path, &text);
    assert_eq!(env.run(CODEX, at, Some(&mut uploader)).files_read, 0);
    assert_eq!(uploader.session_days.len(), 1);

    text.push_str(&body(&turn(&env, 1)[1..]));
    archive(&path, &text);
    assert_eq!(env.run(CODEX, at, Some(&mut uploader)).files_read, 1);
    let sent: Vec<Value> = uploader
        .session_days
        .iter()
        .map(|post| serde_json::from_slice(post).unwrap())
        .collect();
    let days = |post: &Value| -> BTreeMap<String, Value> {
        let units = post["units"].as_array().unwrap().iter();
        units
            .filter(|unit| unit["piece"] == 0)
            .map(|unit| {
                assert_eq!(unit["file_key"], sent[0]["units"][0]["file_key"]);
                (unit["day"].to_string(), unit["requests"].clone())
            })
            .collect()
    };
    let (first, second) = (days(&sent[0]), days(&sent[1]));
    assert_eq!((sent.len(), first.len()), (2, 1));
    assert!(second.keys().any(|day| !first.contains_key(day)));
    // A day sent before is absent or repeats its own total.
    for (day, requests) in &first {
        assert!(second.get(day).is_none_or(|again| again == requests));
    }
    env.cleanup();
}

#[test]
fn completing_the_last_line_counts_it_once_from_its_start() {
    let env = Env::uninstalled("codex-partial");
    let at = now();
    let path = env.root.join("a.jsonl.zst");
    let lines = turn(&env, 1);
    let text = body(&lines);
    let start = body(&lines[..lines.len() - 1]).len() as u64;
    archive(&path, text.trim_end());
    env.run(CODEX, at, None);
    accept(&env, &path, at);
    assert_eq!(history(&env, at).bytes_new, start);
    let scope = env.scope(CODEX);
    let cp = &scope.files["a.jsonl"];
    assert_eq!((cp.offset, cp.size), (start, text.len() as u64 - 1));
    assert_not_opened_again(|| history(&env, at));
    archive(&path, &text);
    assert_eq!(history(&env, at).bytes_new, text.len() as u64 - start);
    assert_eq!(history(&env, at).files_read, 0);
    env.cleanup();
}
