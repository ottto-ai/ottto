//! Pass-level consent and upload receipt isolation.
use super::*;

mod busy_server;
mod compressed;
mod connectors;
mod deleted_folders;
mod files_table;
mod forked_agents;
mod marker;
mod returned_files;
mod unsent_days;

#[derive(Default)]
pub(super) struct Flip {
    at: Option<OffsetDateTime>,
    pub(super) hints: usize,
    payloads: Vec<Value>,
    accept: bool,
    pub(super) session_days: Vec<Vec<u8>>,
}

pub(super) fn enabled() -> Flip {
    Flip {
        hints: 4,
        ..Default::default()
    }
}

impl Uploader for Flip {
    fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
        self.hints += 1;
        // After the warmup, the server changes labels twice between GETs.
        let stamp = if self.hints <= 3 { 0 } else { 1 };
        let at = self.at.unwrap_or_else(OffsetDateTime::now_utc);
        Ok(window_upload::FetchedHint::from(
            serde_json::from_value::<window_upload::Hint>(json!({
                "destination":"a", "at":at.unix_timestamp_nanos() as i64,
                "labels_on_since":stamp, "names_first_day":i32::MIN, "folders":false
            }))
            .unwrap(),
        ))
    }
    fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
        assert!(!crate::start_token_meter::lent_for_test());
        self.payloads.push(request.clone());
        Ok(UploadReceipt::default())
    }
    fn post_windows(&mut self, body: &[u8]) -> anyhow::Result<window_upload::Reply> {
        assert!(!crate::start_token_meter::lent_for_test());
        self.session_days.push(body.to_vec());
        if self.accept {
            let posted: Value = serde_json::from_slice(body)?;
            let n = posted["units"].as_array().unwrap().len();
            return Ok(window_upload::Reply::Answers(vec!["stored".into(); n]));
        }
        anyhow::bail!("not answered")
    }
}

fn upload_history(
    env: &Env,
    now: OffsetDateTime,
    roots: &[PathBuf],
    roster: Option<crate::snapshot_roots::confirmed::Scope>,
    uploader: &mut Flip,
) -> SourceStats {
    upload_pass(env, now, roots, roster, uploader, Some((0, 0)))
}

fn upload_pass(
    env: &Env,
    now: OffsetDateTime,
    roots: &[PathBuf],
    roster: Option<crate::snapshot_roots::confirmed::Scope>,
    uploader: &mut Flip,
    cutoff: Option<checkpoint::Stamp>,
) -> SourceStats {
    let mut run = Run {
        clock: &env.clock,
        roster,
        start_verdicts: crate::snapshots::start_verdict_store::load(
            &env.state,
            "synthetic-destination",
            now.unix_timestamp(),
        ),
        state_dir: env.state.clone(),
        now,
        deadline: Instant::now() + Duration::from_secs(120),
        resolver: &mut FolderResolver::default(),
        repair_left: 0,
        repair_budget: REPAIR_BYTES_PER_DAY,
        large_turn: None,
        large_set_aside: None,
    };
    let target = UploadTarget {
        uploader,
        machine_id: "machine-test",
        destination: "device|machine|api",
        policy: crate::snapshots::SnapshotUploadPolicy::default(),
        details_enabled: false,
        names_withheld: false,
        start: None,
    };
    run_source(&mut run, Source::Claude, roots, Some(target), cutoff)
}

#[test]
fn history_bounds_frozen_bytes_and_posts_each_day_as_in_one_unbounded_send() {
    use window_upload::tests::pieces;
    let env = Env::uninstalled("history-posts");
    let now = base_now() + time::Duration::days(9);
    let source = Source::Claude;
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    let mut lines = Vec::new();
    // The server keeps 14 days. Day nine is the edge when midnight passes mid-test.
    for n in (1..=20).filter(|&n| n != 9) {
        let day = now - time::Duration::days(21 - n);
        lines.extend(claude_turn(&env.cwd(), day.date(), n as u32));
        lines.push(
            json!({"type":"system","subtype":"compact_boundary","uuid":format!("closed-{n}")}),
        );
    }
    for i in 0..256 {
        let session = format!("session-{i}");
        let path = env.root.join(format!("p/{session}.jsonl"));
        write_records(&path, &as_session(lines.clone(), &session));
        record_opening_verdict(&env, source, &path, now, false);
    }
    env.run(source, now - time::Duration::days(20), Some(&mut uploader));
    pieces::PEAK.set(0);
    let stats = upload_history(&env, now, from_ref(&env.root), None, &mut uploader);
    assert_eq!(stats.files_read, 256);
    assert!(uploader.session_days.len() > 1);
    let posted: Vec<Value> = uploader
        .session_days
        .iter()
        .flat_map(|body| {
            let mut post: Value = serde_json::from_slice(body).unwrap();
            std::mem::take(post["units"].as_array_mut().unwrap())
        })
        .collect();
    assert_eq!(posted.len(), 256 * 11);
    pieces::check_history(&env.state, &env.scope(source), &posted);
    env.cleanup();
}

#[test]
fn history_checks_the_confirmed_folder_before_following_a_pin_alias() {
    use crate::{snapshot_roots::confirmed, snapshots::SnapshotSource};
    let mut env = Env::uninstalled("history-roster");
    let home = env.root.parent().unwrap().canonicalize().unwrap();
    env.root = home.join("transcripts");
    let source = Source::Claude;
    let now = base_now();
    let folder = env.root.join("confirmed");
    let inside = folder.join("projects/s1.jsonl");
    let outside = env.root.join("former/projects/other.jsonl");
    let lines = claude_turn(&env.cwd(), now.date(), 1);
    write_records(&inside, &lines);
    let mut other = as_session(lines, "outside-session");
    // Even a head probe of this line would exceed all reads of the small file.
    other[0]["padding"] = json!("x".repeat(16384));
    write_records(&outside, &other);
    env.run(source, now, None);
    for path in [&inside, &outside] {
        record_opening_verdict(&env, source, path, now, false);
    }

    // Both pins exist, but only one original path is still admitted.
    fs::hard_link(&outside, inside.with_file_name("other.jsonl")).unwrap();
    let app = SnapshotSource::ClaudeCode;
    let mut registry = confirmed::Registry::load(&home).unwrap();
    registry.add(&home, app, &folder).unwrap();
    registry.save(&home).unwrap();
    let roster = confirmed::Scope::capture(&home, &home, app).unwrap();
    let mut roots = Vec::new();
    roster.append(&mut roots);
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    checkpoint::TRANSCRIPT_BYTES.set(0);
    let stats = upload_history(&env, now, &roots, Some(roster), &mut uploader);
    assert!(checkpoint::TRANSCRIPT_BYTES.get() < 16384);
    assert_eq!(stats.bytes_new, fs::metadata(&inside).unwrap().len());
    assert_eq!(
        (stats.files_read, stats.moved, stats.files_failed),
        (1, 0, 0)
    );
    assert_eq!(env.scope(source).files.len(), 1);
    assert_eq!(uploader.payloads.len(), 1);
    assert!(!uploader.payloads[0].to_string().contains("outside-session"));
    assert_eq!(uploader.session_days.len(), 1);
    let posted: Value = serde_json::from_slice(&uploader.session_days[0]).unwrap();
    let units = posted["units"].as_array().unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!(units[0]["session_id"], "s1");
    assert_eq!(units[0]["start_offset"], 0);
    assert_eq!(units[0]["requests"], 1);
    // Ordinary passes offer never-read files too. The saved path stays with
    // the first-seen folder, or the second pass would take the link's folder.
    for _ in 0..2 {
        let roster = confirmed::Scope::capture(&home, &home, app).unwrap();
        let stats = upload_pass(&env, now, &roots, Some(roster), &mut uploader, None);
        assert_eq!((stats.bytes_new, stats.moved), (0, 0));
    }
    let sent = serde_json::to_string(&uploader.payloads).unwrap();
    assert!(!sent.contains("outside-session"));
    env.cleanup();
}

#[test]
fn a_never_read_file_linked_in_two_confirmed_folders_keeps_its_first_path() {
    use crate::{snapshot_roots::confirmed, snapshots::SnapshotSource};
    let mut env = Env::uninstalled("history-two-links");
    let home = env.root.parent().unwrap().canonicalize().unwrap();
    env.root = home.join("transcripts");
    let source = Source::Claude;
    let now = base_now();
    let first = env.root.join("first");
    let second = env.root.join("second");
    let path = first.join("projects/s1.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(source, now, None);
    let link = second.join("projects/s1.jsonl");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    fs::hard_link(&path, &link).unwrap();
    let app = SnapshotSource::ClaudeCode;
    let mut registry = confirmed::Registry::load(&home).unwrap();
    for folder in [&first, &second] {
        registry.add(&home, app, folder).unwrap();
    }
    registry.save(&home).unwrap();
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    let capture = || confirmed::Scope::capture(&home, &home, app).unwrap();
    let mut roots = Vec::new();
    capture().append(&mut roots);
    // Whichever link the walk meets first, the saved path stays where it was.
    for _ in 0..2 {
        roots.reverse();
        let stats = upload_pass(&env, now, &roots, Some(capture()), &mut uploader, None);
        assert_eq!((stats.bytes_new, stats.moved), (0, 0));
    }
    // With only the first folder walked, the answered file is still read whole.
    record_opening_verdict(&env, source, &path, now, false);
    roots.retain(|root| root.starts_with(&first));
    let stats = upload_pass(&env, now, &roots, Some(capture()), &mut uploader, None);
    assert_eq!(
        (stats.bytes_new, stats.files_read),
        (fs::metadata(&path).unwrap().len(), 1)
    );
    env.cleanup();
}

#[test]
fn imported_session_days_survive_restart_and_repair_without_a_second_upload() {
    let mut env = Env::uninstalled("counting-import");
    let source = Source::Claude;
    let first = base_now();
    let second = first + time::Duration::days(1);
    let now = second + time::Duration::days(1);
    let path = env.root.join("p/session.jsonl");
    let mut lines = claude_turn(&env.cwd(), first.date(), 1);
    lines.extend(claude_turn(&env.cwd(), second.date(), 2));
    lines.push(json!({"type":"system","subtype":"compact_boundary","uuid":"closed"}));
    write_records(&path, &lines);
    let size = fs::metadata(&path).unwrap().len();
    let mut read = |cut: bool| {
        env.clock = Default::default();
        let name = if cut { "resumed" } else { "whole" };
        env.state = harvest::state_dir(&env.root.with_file_name(name));
        let mut uploader = Flip {
            hints: 4,
            accept: true,
            ..Default::default()
        };
        env.run(source, first, Some(&mut uploader));
        record_opening_verdict(&env, source, &path, now, false);
        let history = || env.history(source, now, "synthetic-destination", (0, 0));
        if cut {
            file::CUT_AFTER_LINES.set(Some(3));
            let stopped = history();
            assert!(stopped.cut);
            assert_eq!(stopped.bytes_failed, body(&lines[..3]).len() as u64);
            assert_eq!(stopped.windows["history_files_skipped"], 1);
            // No wake is needed: the next ordinary pass reads the unread file whole.
            assert_eq!(env.run(source, now, Some(&mut uploader)).bytes_new, size);
        } else {
            assert_eq!(history().bytes_new, size);
        }
        assert_eq!(history().bytes_new, 0);

        // The ordinary reader resumes from saved state without a history wake.
        env.clock = Default::default();
        assert_eq!(env.run(source, now, Some(&mut uploader)).bytes_new, 0);
        assert_eq!(uploader.session_days.len(), 1);
        let mut posted: Value = serde_json::from_slice(&uploader.session_days[0]).unwrap();
        let units = posted["units"].as_array_mut().unwrap();
        assert_eq!(units.len(), 2);
        let generation = units[0]["generation"].as_u64().unwrap();
        for (unit, day) in units.iter_mut().zip([first, second]) {
            assert_eq!(unit["day"], day.date().to_string());
            assert_eq!(unit["start_offset"], 0);
            assert_eq!(unit["generation"], generation);
            assert_eq!(unit["requests"], 1);
            // Independent installations assign their own generation and revision.
            unit.as_object_mut().unwrap().remove("generation");
            unit.as_object_mut().unwrap().remove("revision");
        }
        (units.clone(), uploader)
    };
    let (whole, _) = read(false);
    let (resumed, mut uploader) = read(true);
    assert_eq!(whole, resumed);
    env.clock = Default::default();
    env.run(source, now, Some(&mut uploader));
    lines[0]["uuid"] = json!("rewritten");
    rewrite_by_rename(&path, &lines);
    let repaired = env.run(source, now, Some(&mut uploader));
    assert_eq!(repaired.bytes_repair, fs::metadata(&path).unwrap().len());
    assert_eq!(uploader.session_days.len(), 1);
    env.cleanup();
}

#[test]
fn a_file_chosen_by_an_early_step_is_read_whole_and_sends_the_days_the_server_keeps() {
    let env = Env::uninstalled("counting-import-steps");
    let source = Source::Claude;
    let first = base_now();
    let second = first + time::Duration::days(1);
    let now = second + time::Duration::days(1);
    // Too old for a session day, and older than the import window.
    let stale = first - time::Duration::days(10);
    let ancient = first - time::Duration::days(60);
    let path = env.root.join("p/session.jsonl");
    let mut lines = Vec::new();
    for (n, day) in [ancient, stale, first, second].into_iter().enumerate() {
        lines.extend(claude_turn(&env.cwd(), day.date(), n as u32 + 1));
    }
    write_records(&path, &lines);
    let size = fs::metadata(&path).unwrap().len();
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    // First seen before its oldest line, so no line counts as a copy.
    env.run(source, ancient, Some(&mut uploader));
    record_opening_verdict(&env, source, &path, now, false);
    let step = |days| {
        let since = (now - time::Duration::days(days)).unix_timestamp();
        env.history(source, now, "synthetic-destination", (since, 0))
            .bytes_new
    };
    // The one-day step chooses the file by its change time. A later step finds it read.
    assert_eq!(step(1), size);
    assert_eq!(step(3), 0);
    let oldest = env.scope(source).agg.days.keys().map(|key| key.0).min();
    assert_eq!(oldest, Some(day_of(stale.date())));
    env.run(source, now, Some(&mut uploader));
    assert_eq!(uploader.session_days.len(), 1);
    let posted: Value = serde_json::from_slice(&uploader.session_days[0]).unwrap();
    let units = posted["units"].as_array().unwrap();
    assert_eq!(units.len(), 2);
    for (unit, day) in units.iter().zip([first, second]) {
        assert_eq!(unit["day"], day.date().to_string());
        assert_eq!(unit["start_offset"], 0);
        assert_eq!(unit["requests"], 1);
    }
    assert!(!posted.to_string().contains("history_"));
    env.cleanup();
}

#[test]
fn an_ordinary_pass_reads_a_never_read_file_whole_once_its_opening_is_answered() {
    let env = Env::uninstalled("counting-never-read");
    let source = Source::Claude;
    let first = base_now();
    let now = first + time::Duration::days(1);
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), first.date(), 1));
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    env.run(source, first, Some(&mut uploader));
    // The session goes on. Until its opening is answered nothing of it is read,
    // so its start is not given up for a read of the new lines.
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
    let held = env.run(source, now, Some(&mut uploader));
    assert_eq!(
        (held.bytes_new, held.windows["history_files_waiting"]),
        (0, 1)
    );
    assert!(uploader.session_days.is_empty());
    record_opening_verdict(&env, source, &path, now, false);
    let size = fs::metadata(&path).unwrap().len();
    assert_eq!(env.run(source, now, Some(&mut uploader)).bytes_new, size);
    assert_eq!(env.run(source, now, Some(&mut uploader)).bytes_new, 0);
    assert_eq!(uploader.session_days.len(), 1);
    let posted: Value = serde_json::from_slice(&uploader.session_days[0]).unwrap();
    let units = posted["units"].as_array().unwrap();
    assert_eq!(units.len(), 2);
    for (unit, day) in units.iter().zip([first, now]) {
        assert_eq!(unit["day"], day.date().to_string());
        assert_eq!(unit["start_offset"], 0);
    }
    env.cleanup();
}

#[test]
fn a_finished_file_keeps_its_folder_while_it_waits_for_its_answer() {
    let env = Env::uninstalled("counting-never-read-folder-gone");
    let source = Source::Claude;
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    env.run(source, now, Some(&mut uploader));
    // Not answered and not growing: counted apart, its folder noted while it exists.
    let held = env.run(source, now, Some(&mut uploader));
    assert_eq!(
        (held.bytes_new, held.windows["history_files_unanswered"]),
        (0, 1)
    );
    // An import step that does not reach back to it keeps the note too.
    env.history(source, now, "synthetic-destination", (i64::MAX, 0));
    fs::remove_dir_all(&env.workspace).unwrap();
    let held = env.run(source, now, Some(&mut uploader));
    assert_eq!(held.windows["history_files_unanswered"], 1);
    record_opening_verdict(&env, source, &path, now, false);
    let read = env.run(source, now, Some(&mut uploader));
    let size = fs::metadata(&path).unwrap().len();
    assert_eq!((read.bytes_new, read.unscoped), (size, 0));
    env.cleanup();
}

#[test]
fn a_waiting_file_has_its_folder_read_stop_at_the_first_folder_it_names() {
    let env = Env::uninstalled("counting-first-folder");
    let source = Source::Claude;
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    // The first folder is gone: a read for a folder that exists would go on.
    let mut lines = claude_turn("/gone/folder", now.date(), 1);
    lines.extend(claude_turn(&env.cwd(), now.date(), 2));
    write_records(&path, &lines);
    let deadline = Instant::now() + Duration::from_secs(120);
    let (folders, read) = file::head_folders(&path, deadline, true).unwrap();
    assert_eq!(folders, ["/gone/folder"]);
    assert!(read < file::head_cwds(&path, deadline).unwrap().1);
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    env.run(source, now, Some(&mut uploader));
    let held = env.run(source, now, Some(&mut uploader));
    assert_eq!(held.windows["history_files_unanswered"], 1);
    // The pass counts the answer read and that folder read, nothing more.
    assert_eq!(held.bytes_head, new_parse_state(source, &path, 0).1 + read);
    env.cleanup();
}

#[test]
fn an_index_older_than_thirty_days_keeps_the_forward_only_rule() {
    let env = Env::uninstalled("counting-old-index");
    let source = Source::Claude;
    let first = base_now();
    let now = first + time::Duration::days(31);
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), first.date(), 1));
    let pinned = fs::metadata(&path).unwrap().len();
    let mut uploader = Flip {
        hints: 4,
        accept: true,
        ..Default::default()
    };
    env.run(source, first, Some(&mut uploader));
    record_opening_verdict(&env, source, &path, now, false);
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
    let size = fs::metadata(&path).unwrap().len();
    // Answered and changed today, but the install is old: only the new lines are read.
    let read = env.run(source, now, Some(&mut uploader)).bytes_new;
    assert_eq!(read, size - pinned);
    env.cleanup();
}

#[test]
fn imported_prefix_cannot_cross_a_counting_epoch() {
    use window_upload::tests::{discarding_logout, logout};
    for leave in [logout as fn(&Path), discarding_logout] {
        let env = Env::uninstalled("counting-import-switch");
        let source = Source::Claude;
        let now = base_now();
        let path = env.root.join("p/session.jsonl");
        write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
        let mut uploader = enabled();
        env.run(source, now, Some(&mut uploader));
        leave(&env.state);
        env.run(source, now, Some(&mut uploader));
        record_opening_verdict(&env, source, &path, now, false);
        // A later account never has an ordinary pass read the file from its start.
        assert_eq!(env.run(source, now, Some(&mut uploader)).bytes_new, 0);
        let size = fs::metadata(&path).unwrap().len();
        assert_eq!(
            env.history(source, now, "synthetic-destination", (0, 0))
                .bytes_new,
            size
        );
        let counts = json!(&env.scope(source).files["session.jsonl"].parse.counts);
        assert_eq!(counts[0]["start"], size);
        assert_eq!(counts[0]["from_zero"], false);
        for record in counts.as_array().unwrap() {
            assert_eq!(record["units"], json!({}), "the old lines count nothing");
        }
        env.cleanup();
    }
}

/// Days counted before a sign-out stay beside the new count, which starts at
/// the file's end. The settings are asked for anew, so their names are hidden.
#[test]
fn days_counted_before_a_sign_out_stay_beside_the_new_count() {
    let env = Env::new("counting-kept");
    let source = Source::Claude;
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    let mut uploader = enabled();
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(source, now, Some(&mut uploader));
    let mut lines = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"})];
    lines.extend(claude_turn(&env.cwd(), now.date(), 2));
    append_records(&path, &lines);
    env.run(source, now, Some(&mut uploader));
    let counts = || {
        let counts = json!(&env.scope(source).files["session.jsonl"].parse.counts);
        counts.as_array().unwrap().clone()
    };
    let days = |record: &Value| -> Vec<String> {
        let units = record["units"].as_object().unwrap();
        units.keys().cloned().collect()
    };
    let before = counts().pop().unwrap();
    assert_eq!(days(&before).len(), 1);

    window_upload::tests::logout(&env.state);
    env.run(source, now, Some(&mut uploader));
    let size = fs::metadata(&path).unwrap().len();
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 3));
    env.run(source, now, Some(&mut uploader));

    let after = counts();
    let kept = after
        .iter()
        .find(|record| record["generation"] == before["generation"])
        .expect("the days from before are still here");
    assert_eq!(days(kept), days(&before));
    assert_eq!(kept["withheld"], true);
    let next = after.last().unwrap();
    assert_ne!(next["generation"], before["generation"]);
    assert!(next["start"].as_u64().unwrap() >= size);
    assert_eq!(next["from_zero"], false);
    assert_eq!(next["units"], json!({}));
    env.cleanup();
}

#[test]
fn labels_flip_with_paused_pass_never_sends_name() {
    let env = Env::new("counting-label-change");
    let now = base_now();
    let mut uploader = Flip::default();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(uploader.hints, 2);
    assert!(uploader.session_days.is_empty());
    let mut records = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"owned"})];
    records.extend(claude_turn(&env.cwd(), now.date(), 2));
    records[2]["message"]["content"][0]["name"] = json!("masked_name");
    records.extend(claude_turn(&env.cwd(), now.date(), 3));
    append_records(&path, &records);
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(uploader.hints, 4);
    let scope = env.scope(Source::Claude);
    let cp = &scope.files["session.jsonl"];
    assert_eq!(cp.offset, fs::metadata(&path).unwrap().len());
    assert_eq!(cp.parse.counts.len(), 1);
    // This pass saved the ordinary checkpoint, then rewrote it for masking.
    let line = stats.session_days(Source::Claude);
    let bytes = |field: &str| {
        line.split_whitespace()
            .find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key == field).then(|| value.parse::<u64>().unwrap())
            })
            .unwrap()
    };
    let id = scope::shard_id("session.jsonl");
    let manifest = scope_path(&env.state, Source::Claude, &scope.scope_id);
    let shard = manifest.with_extension(format!("s{id:03}.{}.zst", scope.shards[&id].generation));
    let packed = fs::metadata(shard).unwrap().len();
    let masked = serde_json::to_vec(&cp.parse.counts).unwrap().len() as u64;
    let shared = bytes("counts_shared_uncompressed");
    assert!(shared > 0);
    assert_eq!(bytes("counts_all_uncompressed"), shared + masked);
    assert_eq!(bytes("session_shards"), packed);
    assert_eq!(
        bytes("feature_bytes"),
        shared
            + packed
            + bytes("frozen_uncompressed")
            + bytes("receipts_uncompressed")
            + bytes("install")
            + bytes("clock")
    );
    eprintln!("{line}");
    // The sender also commits the mask for a checkpoint that never grows again.
    assert!(!serde_json::to_string(&cp.parse.counts)
        .unwrap()
        .contains("masked_name"));
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 4));
    env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(uploader.hints, 6);
    assert_eq!(uploader.session_days.len(), 2);
    for (bytes, requests) in uploader.session_days.iter().zip([2, 3]) {
        let posted: Value = serde_json::from_slice(bytes).unwrap();
        assert!(!posted.to_string().contains("masked_name"));
        let unit = &posted["units"][0];
        assert_eq!(unit["requests"], requests);
        assert_eq!(unit["names_withheld"], true);
        assert!(unit["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row[1] == "other"));
    }
    let scope = env.scope(Source::Claude);
    let cp = &scope.files["session.jsonl"];
    assert!(!serde_json::to_string(&cp.parse.counts)
        .unwrap()
        .contains("masked_name"));
    assert!(!uploader.payloads.is_empty());
    env.cleanup();
}

#[test]
fn receipts_keyed_by_destination_survive_another_accounts_upload() {
    let env = Env::new("counting-acks");
    let now = base_now();
    let source = Source::Claude;
    write_session(&env, source, "a", now.date());
    let mut capture = Capture::default();
    env.run(source, now, Some(&mut capture));
    let scope = env.scope(source);
    let path = upload::ack_path(&env.state, source, &scope.scope_id);
    let mut ack = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    ack["destination"] = json!("another-account");
    ack["windows"] = json!({"another/1/12":{"revision":3,"answered":true,"invalid_build":null,
        "withheld":true,"folder":null}});
    checkpoint::write_json(&path, &ack).unwrap();
    env.run(source, now + time::Duration::days(1), Some(&mut capture));
    let saved = checkpoint::read_json::<Value>(&path).unwrap().unwrap();
    assert_ne!(saved["destination"], ack["destination"]);
    assert_eq!(saved["windows"], ack["windows"]);
    env.cleanup();
}

#[test]
fn unreadable_clock_allows_due_composition_uploads_with_counting_off() {
    composition_with_failed_clock(false);
}

#[test]
fn failed_clock_writes_allow_due_composition_uploads_with_counting_off() {
    composition_with_failed_clock(true);
}

fn composition_with_failed_clock(fail_write: bool) {
    struct Off(Capture);
    impl Uploader for Off {
        fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
            Ok(window_upload::Hint::default().into())
        }

        fn upload(&mut self, request: &Value) -> anyhow::Result<UploadReceipt> {
            self.0.upload(request)
        }
    }

    let now = base_now();
    for source in [Source::Claude, Source::Codex] {
        let mut env = Env::new(&format!("clock-{fail_write}-{}", source.label()));
        let path = env.state.join("wall-clock.json");
        if fail_write {
            // Read a real mark but force every atomic replacement to rename
            // onto a directory, even under a privileged test runner.
            fs::write(&path, br#"{"nanos":1}"#).unwrap();
            let blocked = env.state.join("blocked");
            fs::create_dir(&blocked).unwrap();
            env.clock.write_path = Some(blocked);
        } else {
            // Replace the initial mark saved by Env::install before any hint.
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("wall-clock.json", &path).unwrap();
        }
        assert!(begin_run(&env.state, now, &env.clock).unwrap().is_some());
        write_session(&env, source, "a", now.date());
        let mut off = Off(Capture::default());
        let mut stats = env.run(source, now, Some(&mut off));
        assert_eq!(stats.windows["clock_unreadable"], 1);
        env.clock.finish_source(&mut stats);
        assert_eq!(stats.windows["clock_unreadable"], 2);
        assert!(stats.session_days(source).contains(" clock=0 "));
        assert_eq!(
            (stats.scan_errors, stats.files_read, stats.uploaded),
            (0, 1, 1)
        );
        assert_eq!(off.0.payloads.len(), 1);
        assert!(!off.0.payloads[0]["daily_aggregates"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(env
            .scope(source)
            .files
            .values()
            .all(|cp| cp.parse.counts.is_empty()));
        if fail_write {
            assert_eq!(fs::read(&path).unwrap(), br#"{"nanos":1}"#);
        } else {
            assert_eq!(fs::read_link(&path).unwrap(), Path::new("wall-clock.json"));
        }
        env.cleanup();
    }
}

#[test]
fn counting_off_skips_replay_overlap_on_complete_append() {
    let env = Env::new("no-replay-overlap");
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(Source::Claude, now, None);
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
    let stats = env.run(Source::Claude, now, None);
    assert!(stats.bytes_new > 0);
    assert_eq!(stats.bytes_head, 0);
    env.cleanup();
}

#[test]
fn unchanged_partial_tail_never_repeats_replay_probe() {
    let env = Env::new("partial-replay");
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    let mut uploader = Flip {
        hints: 2,
        ..Default::default()
    };
    env.run(Source::Claude, now, Some(&mut uploader));
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"{").unwrap();
    for _ in 0..2 {
        let stats = env.run(Source::Claude, now, Some(&mut uploader));
        assert_eq!(stats.files_read, 1);
        assert_eq!(stats.bytes_head, 0);
        assert_eq!(stats.bytes_new, 0);
    }
    file.write_all(b"}\n").unwrap();
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert!(stats.bytes_head > 0);
    assert_eq!(stats.bytes_new, 3);
    env.cleanup();
}

#[test]
fn local_pass_failure_leaves_open_window_and_checkpoint_untouched() {
    struct Unavailable {
        account: bool,
    }
    impl Uploader for Unavailable {
        fn window_hint(&mut self) -> anyhow::Result<window_upload::FetchedHint> {
            if self.account {
                anyhow::bail!("unreadable account")
            }
            Ok(Default::default())
        }
        fn binding_current(&self, _: &str) -> bool {
            false
        }
        fn upload(&mut self, _: &Value) -> anyhow::Result<UploadReceipt> {
            panic!("read was not skipped")
        }
    }
    let env = Env::new("local-pass-failure");
    let now = base_now();
    let source = Source::Claude;
    let mut uploader = Flip {
        hints: 4,
        ..Default::default()
    };
    let path = env.root.join("p/session.jsonl");
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(source, now, Some(&mut uploader));
    append_records(
        &path,
        &[json!({"type":"system","subtype":"compact_boundary","uuid":"owned"})],
    );
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 2));
    env.run(source, now, Some(&mut uploader));
    let offset = fs::metadata(&path).unwrap().len();
    append_records(&path, &claude_turn(&env.cwd(), now.date(), 3));
    let install = install_path(&env.state, source.label());
    let saved = fs::read(&install).unwrap();
    fs::write(&install, b"{").unwrap();
    let stats = env.run(source, now, Some(&mut uploader));
    assert_eq!((stats.files_read, stats.scan_errors), (0, 1));
    assert_eq!(stats.files_checked, 0);
    fs::write(&install, saved).unwrap();
    for account in [true, false] {
        let stats = env.run(source, now, Some(&mut Unavailable { account }));
        assert_eq!((stats.files_read, stats.scan_errors), (0, 1));
        assert_eq!(env.scope(source).files["session.jsonl"].offset, offset);
    }
    env.run(source, now, Some(&mut uploader));
    let posted: Value = serde_json::from_slice(uploader.session_days.last().unwrap()).unwrap();
    assert_eq!(posted["units"][0]["requests"], 2);
    env.cleanup();
}

#[test]
fn skills_cache_full_repair_and_restart_at_end_retain_the_file_keys() {
    let env = Env::new("cache-repair");
    let now = base_now();
    let path = env.root.join("p/session.jsonl");
    let mut uploader = enabled();
    write_records(&path, &claude_turn(&env.cwd(), now.date(), 1));
    env.run(Source::Claude, now, Some(&mut uploader));
    let mut lines = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"start"})];
    lines.extend(claude_turn(&env.cwd(), now.date(), 2));
    lines[2]["message"]["usage"] = json!({"input_tokens":10});
    lines[2]["message"]["diagnostics"] = json!({"cache_miss_reason":{
        "type":"model_changed"
    }});
    let mut later = lines[2].clone();
    later["message"]["diagnostics"]["cache_miss_reason"]["cache_missed_input_tokens"] = json!(500);
    lines.insert(3, later);
    append_records(&path, &lines);
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert!(stats
        .session_days(Source::Claude)
        .contains(r#""cache_ignored_late_numbers": 1"#));
    let keys = || {
        env.scope(Source::Claude).files["session.jsonl"]
            .parse
            .cache_counted
            .clone()
    };
    let original = keys();
    assert_eq!(original.len(), 1);
    rewrite_by_rename(&path, &claude_turn(&env.cwd(), now.date(), 3));
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(stats.bytes_repair, fs::metadata(&path).unwrap().len());
    assert_eq!(keys(), original);

    let mut scope = env.scope(Source::Claude);
    let manifest = scope_path(&env.state, Source::Claude, &scope.scope_id);
    let cp = scope.files.get_mut("session.jsonl").unwrap();
    let mut encoded = json!(&cp.parse);
    encoded["open"] = json!([[1, "future", "future", null, 1]]);
    cp.parse = serde_json::from_value(encoded).unwrap();
    scope.generation += 1;
    scope
        .save_shard(
            &manifest,
            super::super::scope::shard_id("session.jsonl"),
            scope.generation,
            |_, _| {},
        )
        .unwrap();
    super::super::scope::save_scope(&manifest, Source::Claude, &scope, &mut 0).unwrap();
    lines[2]["message"]["id"] = json!("skipped");
    append_records(&path, &lines);
    let stats = env.run(Source::Claude, now, Some(&mut uploader));
    assert_eq!(
        (
            stats.checkpoint_restarts,
            stats.bytes_new,
            stats.bytes_repair
        ),
        (1, 0, 0)
    );
    assert_eq!(keys(), original);
    env.cleanup();
}

fn closed_codex_turn(cwd: &str, day: Date) -> Vec<Value> {
    let (_, mut turn) = every_family(cwd, day);
    // Close each window so later requests do not add residency to older days.
    let stamp = ts(day, 9);
    let usage = json!({"input_tokens":100,"output_tokens":1});
    turn.push(json!({"timestamp":stamp,"type":"token_usage_record","payload":{"usage":usage}}));
    turn.push(json!({"timestamp":stamp,"type":"compacted","payload":{
        "replacement_history":[]}}));
    turn
}

#[test]
fn codex_resumes_after_compression_and_sends_only_the_new_day() {
    use checkpoint::{Status, FINGERPRINT_BYTES, TRANSCRIPT_BYTES};

    let env = Env::uninstalled("codex-after-compression");
    let source = Source::Codex;
    let first = base_now();
    let now = first + time::Duration::days(4);
    let mut uploader = enabled();
    uploader.accept = true;
    let key = "a.jsonl";
    let path = env.root.join(key);
    let archive = path.with_extension("jsonl.zst");
    let mut lines = Vec::new();
    for n in 0..=2 {
        let day = (first + time::Duration::days(n)).date();
        let mut turn = closed_codex_turn(&env.cwd(), day);
        if n == 0 {
            turn[0]["padding"] = json!("x".repeat(32768));
        } else {
            turn.remove(0);
            // Keep the original inode occupied while the plain copy returns.
            fs::rename(&path, &archive).unwrap();
            TRANSCRIPT_BYTES.set(0);
            let archived = env.run(source, now, Some(&mut uploader));
            assert_eq!((archived.archived, TRANSCRIPT_BYTES.get()), (1, 0));
            assert!(read_index(&env.state, source).files[key].done);
            if n == 2 {
                // Touch the same shard so the checkpoint also becomes Done.
                let other = env.root.join(&same_shard_names(1)[0]);
                write_records(
                    &other,
                    &[json!({"type":"session_meta","payload":{"id":"other","cwd":env.cwd()}})],
                );
                env.run(source, now, Some(&mut uploader));
                let scope = env.scope(source);
                assert_eq!(scope.files[key].status, Status::Done);
                assert!(scope.files[key].cold.is_some());
            }
            assert!(uploader.session_days.is_empty() && uploader.payloads.is_empty());
        }
        let new = body(&turn).len() as u64;
        lines.extend(turn);
        write_records(&path, &lines);
        if n == 0 {
            env.run(source, first, Some(&mut uploader));
            record_opening_verdict(&env, source, &path, now, false);
        } else if n == 1 {
            // Leave both copies on the second return only.
            fs::remove_file(&archive).unwrap();
            let age = Duration::from_secs(first.unix_timestamp() as u64);
            File::open(&path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + age)
                .unwrap();
        }
        TRANSCRIPT_BYTES.set(0);
        let stats = env.run(source, now, Some(&mut uploader));
        let read = (stats.files_read, stats.bytes_new, stats.bytes_repair);
        assert_eq!(read, (1, new, 0));
        if n > 0 {
            assert_eq!(stats.bytes_head, 0);
            assert_eq!(TRANSCRIPT_BYTES.get(), new + 4 * FINGERPRINT_BYTES);
        }
        assert!(!read_index(&env.state, source).files[key].done);
        assert_eq!(env.scope(source).files[key].status, Status::Live);
        assert_eq!(uploader.session_days.len(), 1);
        let bytes = uploader.session_days.pop().unwrap();
        let posted: Value = serde_json::from_slice(&bytes).unwrap();
        let units = posted["units"].as_array().unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0]["day"], day.to_string());
        assert_eq!(units[0]["requests"], 1);
        assert_eq!(uploader.payloads.len(), 1);
        let daily = uploader.payloads.pop().unwrap();
        let rows = daily["daily_aggregates"].as_array().unwrap();
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|row| row["date"] == day.to_string()));

        TRANSCRIPT_BYTES.set(0);
        let quiet = env.run(source, now, Some(&mut uploader));
        assert_eq!((quiet.files_read, TRANSCRIPT_BYTES.get()), (0, 0));
        assert!(uploader.session_days.is_empty() && uploader.payloads.is_empty());
    }
    env.cleanup();
}

#[test]
fn codex_after_compression_changes_no_day_before_its_limits() {
    let now = base_now();
    let day = |ago| now.date() - time::Duration::days(ago);
    let days = [92, 91, 14, 13, 12, 0].map(day);
    let expected = |age| BTreeSet::from_iter(days.into_iter().filter(|&d| d >= day(age)));
    let posted = |rows: &Value, key: &str| {
        let date = |r: &Value| ymd_date(r[key].as_str().unwrap()).unwrap();
        BTreeSet::from_iter(rows.as_array().unwrap().iter().map(date))
    };
    for (start, daily, sessions) in [(None, 91, 13), (Some(day_of(day(12))), 12, 12)] {
        let mut env = Env::uninstalled("codex-compression-limits");
        env.start = start;
        let path = env.root.join("a.jsonl");
        let mut uploader = enabled();
        uploader.at = Some(now);
        uploader.accept = true;
        let pass = |u: &mut Flip| env.run(Source::Codex, now, Some(u));
        pass(&mut uploader);
        let mut lines = closed_codex_turn(&env.cwd(), days[0]);
        write_records(&path, &lines[..1]);
        let header = pass(&mut uploader);
        assert_eq!(header.bytes_new, body(&lines[..1]).len() as u64);
        uploader.payloads.clear();
        fs::rename(&path, path.with_extension("jsonl.zst")).unwrap();
        assert_eq!(pass(&mut uploader).archived, 1);

        for date in &days[1..] {
            lines.extend(closed_codex_turn(&env.cwd(), *date).into_iter().skip(1));
        }
        write_records(&path, &lines);
        let stats = pass(&mut uploader);
        assert_eq!(stats.bytes_new, body(&lines[1..]).len() as u64);
        assert_eq!((stats.bytes_head, stats.bytes_repair), (0, 0));
        let totals = uploader.payloads.pop().unwrap();
        let post: Value = serde_json::from_slice(&uploader.session_days.pop().unwrap()).unwrap();
        assert_eq!(posted(&totals["daily_aggregates"], "date"), expected(daily));
        assert_eq!(posted(&post["units"], "day"), expected(sessions));
        pass(&mut uploader);
        assert!(uploader.payloads.is_empty() && uploader.session_days.is_empty());
        env.cleanup();
    }
}

#[test]
fn codex_meter_ends_before_checkpoint_and_upload_even_after_a_failed_read() {
    use crate::local_resource_diagnostics::start_token_meter_counts_for_test as counts;
    let env = Env::new("composition-codex-meter");
    let now = base_now();
    let mut uploader = Flip {
        hints: 4,
        ..Default::default()
    };
    let (path, _) = write_session(&env, Source::Codex, "c1", now.date());
    env.run(Source::Codex, now, Some(&mut uploader));
    uploader.payloads.clear();
    let stamp = ts(now.date(), 10);
    append_records(
        &path,
        &[
            json!({"timestamp":stamp,"type":"compacted","payload":{"replacement_history":[]}}),
            json!({"timestamp":stamp,"type":"response_item","payload":{
                "type":"function_call_output","output":"ok"}}),
            json!({"timestamp":stamp,"type":"token_usage_record","payload":{
                "usage":{"input_tokens":100,"output_tokens":1}}}),
        ],
    );
    let before = counts();
    harvest::tests::set_fail_read(Some(&path));
    let failed = env.run(Source::Codex, now, Some(&mut uploader));
    harvest::tests::set_fail_read(None);
    assert_eq!(failed.files_failed, 1);
    assert_eq!(counts()[2], before[2] + 1);
    let retried = env.run(Source::Codex, now, Some(&mut uploader));
    assert_eq!(retried.scopes_committed, 1);
    assert!(!uploader.payloads.is_empty());
    assert!(!uploader.session_days.is_empty());
    let after = counts();
    assert_eq!(after[0], before[0] + 2);
    assert_eq!(after[2], before[2] + 2);
    assert_eq!(&after[8..10], &before[8..10]);
    env.cleanup();
}

#[test]
fn harvest_erases_unread_file_in_a_touched_shard() {
    let env = Env::new("unread-erase");
    let now = base_now();
    let idle = env.root.join("p/a.jsonl");
    let active = env.root.join("p").join(&same_shard_names(1)[0]);
    let mut uploader = enabled();
    for path in [&idle, &active] {
        write_records(path, &claude_turn(&env.cwd(), now.date(), 1));
    }
    env.run(Source::Claude, now, Some(&mut uploader));
    let mut lines = vec![json!({"type":"system","subtype":"compact_boundary","uuid":"boundary"})];
    lines.extend(claude_turn(&env.cwd(), now.date(), 2));
    lines[2]["message"]["usage"] = json!({"input_tokens":10});
    lines[2]["message"]["diagnostics"] = json!({"cache_miss_reason":{"type":"model_changed"}});
    append_records(&idle, &lines);
    env.run(Source::Claude, now, Some(&mut uploader));
    let before = env.scope(Source::Claude);
    let cp = &before.files["a.jsonl"];
    assert_eq!(cp.parse.cache_numberless.len(), 1);
    assert_eq!(cp.parse.cache_counted.len(), 1);
    assert!(!cp.parse.counts.is_empty());

    window_upload::tests::discarding_logout(&env.state);
    append_records(&active, &claude_turn(&env.cwd(), now.date(), 3));
    // No sender runs here. Only harvest can erase the sibling checkpoint.
    let stats = env.run(Source::Claude, now, None);
    assert_eq!(stats.files_read, 1);
    let after = env.scope(Source::Claude);
    let saved = &after.files["a.jsonl"];
    assert_eq!(saved.offset, cp.offset);
    assert!(saved.parse.counts.is_empty());
    assert!(saved.parse.cache_counted.is_empty());
    assert!(saved.parse.cache_numberless.is_empty());
    env.cleanup();
}

#[test]
fn codex_token_weights_preserve_daily_composition_and_session_totals() {
    let env = Env::new("codex-composition");
    let (path, _) = write_session(&env, Source::Codex, "c1", base_now().date());
    let plain = read_whole(Source::Codex, &[&path]);
    let metered = read_whole_as(
        || Reading {
            window_index: Some(window_upload::tests::enabled().0),
            ..Default::default()
        },
        Source::Codex,
        &[&path],
    );
    assert!(!v2_sessions(&plain.agg).is_empty());
    assert_eq!(metered.agg, plain.agg);
    env.cleanup();
}

#[test]
fn a_failed_atomic_write_removes_only_its_own_partial_file() {
    let env = Env::new("counting-failed-write");
    let dir = env.state.join("probe");
    let path = dir.join("x.json");
    let fill = |file: &mut std::fs::File, text: &[u8]| std::io::Write::write_all(file, text);
    checkpoint::write_atomic(&path, |file| fill(file, b"good")).unwrap();
    let names = || -> Vec<_> {
        let entries = std::fs::read_dir(&dir).unwrap();
        entries.map(|entry| entry.unwrap().file_name()).collect()
    };
    // Fails part-way: the partial file goes and the good file is untouched.
    let failed = checkpoint::write_atomic(&path, |file| {
        fill(file, b"partial")?;
        Err::<(), _>(std::io::Error::other("no space"))
    });
    assert_eq!(failed.unwrap_err().to_string(), "no space");
    assert_eq!(names(), [std::ffi::OsString::from("x.json")]);
    assert_eq!(std::fs::read(&path).unwrap(), b"good");
    // The partial file is already gone, so its removal fails: the caller
    // still sees the write's own error.
    let failed = checkpoint::write_atomic(&path, |_| {
        for name in names() {
            if name != "x.json" {
                std::fs::remove_file(dir.join(name)).unwrap();
            }
        }
        Err::<(), _>(std::io::Error::other("no space"))
    });
    assert_eq!(failed.unwrap_err().to_string(), "no space");
    assert_eq!(names(), [std::ffi::OsString::from("x.json")]);
    assert_eq!(std::fs::read(&path).unwrap(), b"good");
    env.cleanup();
}

#[test]
fn unreadable_saved_verdicts_are_counted_on_the_pass() {
    let env = Env::new("composition-verdicts-unreadable");
    let (_, born, _) = opening_verdict_fixture(&env, Source::Claude);
    let stats = env.run(Source::Claude, born, None);
    assert!(!stats.windows.contains_key("verdicts_unreadable"));
    fs::create_dir_all(&env.state).unwrap();
    fs::write(env.state.join("composition-start-verdicts.jsonl"), "torn\n").unwrap();
    let stats = env.run(Source::Claude, born, None);
    assert_eq!(stats.windows["verdicts_unreadable"], 1);
    env.cleanup();
}
