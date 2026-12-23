//! Full reads: a file rewritten in place waits for the repair budget, one
//! larger than the whole budget is admitted by a run that starts with the
//! whole budget, and a full read an earlier build's install left waiting
//! starts at its file's current end instead (none of those bytes is counted).

use super::super::checkpoint::{file_identity, stamp, write_packed};
use super::super::harvest::{cancel_grant, grant, index_path, large_turn, Mode};
use super::*;

/// Rewrite `path` in place with `records` (a new inode), modified `ago`
/// before now.
fn rewrite_aged(path: &Path, records: &[Value], ago: Duration) {
    rewrite_by_rename(path, records);
    set_age(path, ago);
}

fn set_age(path: &Path, ago: Duration) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - ago)
        .unwrap();
}

struct Fixture {
    grows: PathBuf,
    gone_size: u64,
}

/// A pin as an earlier build's install wrote it: no scope, from offset zero,
/// waiting for a full read. Written as raw JSON, not through the current
/// pin type.
fn earlier_pin(
    path: &Path,
    size: u64,
    mtime: (i64, u32),
    identity: (u64, u64),
    seen: (Day, i64),
) -> Value {
    json!({
        "path": path.to_string_lossy(),
        "dev": identity.0,
        "ino": identity.1,
        "scope": null,
        "start": 0,
        "size": size,
        "mtime": [mtime.0, mtime.1],
        "waiting": true,
        "done": false,
        "last_seen": seen.0,
        "first_seen": seen.1,
        "unscoped": true,
        "failures": 0,
        "quarantined": false,
        "restart_at_end": false,
        "head": {"len": 0, "hash": 0},
        "tail": {"len": 0, "hash": 0},
    })
}

/// Two transcripts and one deleted file, pinned the way an earlier build's
/// install left them: `kept` unchanged, `grows` appended to later, `gone`
/// deleted.
fn earlier_build_state(env: &Env, now: OffsetDateTime) -> Fixture {
    let day = now.date();
    let cwd = env.cwd();
    let installed = now - time::Duration::days(1);
    let seen = (day_of(day) - 1, installed.unix_timestamp());
    let kept = env.root.join("p/kept.jsonl");
    write_records(&kept, &claude_turn(&cwd, day, 1));
    let grows = env.root.join("p/grows.jsonl");
    write_records(&grows, &claude_turn(&cwd, day, 3));

    let mut files = serde_json::Map::new();
    for path in [&kept, &grows] {
        let metadata = fs::metadata(path).unwrap();
        files.insert(
            path.file_name().unwrap().to_string_lossy().into_owned(),
            earlier_pin(
                path,
                metadata.len(),
                stamp(&metadata),
                file_identity(&metadata),
                seen,
            ),
        );
    }
    let gone_size = 5000;
    files.insert(
        "gone.jsonl".into(),
        earlier_pin(
            &env.root.join("p/gone.jsonl"),
            gone_size,
            (installed.unix_timestamp(), 0),
            (1, 1),
            seen,
        ),
    );
    write_packed(
        &index_path(&env.state, Source::Claude),
        &json!({
            "schema": 1,
            "created": installed.unix_timestamp(),
            "last_scan_started": installed.unix_timestamp(),
            "files": files,
            "cwd_scopes": {},
            "scope_info": {},
            "scope_generations": {},
            "scope_last_pinned": {},
        }),
    )
    .unwrap();
    Fixture { grows, gone_size }
}

/// [regress] Full reads an earlier build's install left waiting never
/// drained: they now start at the end and none of their bytes is read.
#[test]
fn earlier_build_install_backlog_starts_at_the_end() {
    let env = Env::new("composition-earlier-install-backlog");
    let now = base_now();
    let fixture = earlier_build_state(&env, now);

    // Every waiting pin starts at its file's end: nothing is read.
    let stats = env.run(Source::Claude, now, None);
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (0, 0)
    );
    assert_eq!(stats.install_forward_only, 3);
    assert_eq!(
        (
            stats.bytes_head,
            stats.bytes_new,
            stats.bytes_repair,
            stats.files_read,
            stats.repair_waiting
        ),
        (0, 0, 0, 0, 0)
    );
    let index = read_index(&env.state, Source::Claude);
    assert_eq!(index.files.len(), 3);
    for (key, pin) in &index.files {
        assert!(!pin.waiting, "{key}");
        if key == "gone.jsonl" {
            assert_eq!(pin.start, fixture.gone_size);
        } else {
            let size = fs::metadata(&pin.path).unwrap().len();
            assert_eq!((pin.start, pin.size), (size, size), "{key}");
        }
    }

    // Bytes appended after the upgrade are read, and only those.
    let appended = claude_turn(&env.cwd(), now.date(), 6);
    append_records(&fixture.grows, &appended);
    let stats = env.run(Source::Claude, now + time::Duration::days(1), None);
    assert_eq!(
        (stats.bytes_new, stats.bytes_repair, stats.files_read),
        (body(&appended).len() as u64, 0, 1)
    );
    assert!(stats.bytes_head > 0);
    assert_eq!(stats.install_forward_only, 0);
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (0, 0)
    );
    let alone = env.root.parent().unwrap().join("appended.jsonl");
    write_records(&alone, &appended);
    assert_eq!(
        v2_rows(&env.scope(Source::Claude).agg),
        whole_rows_of(&[&alone])
    );
    env.cleanup();
}

/// [behaviour] Rewritten files wait for the repair budget, never dropped,
/// and are read whole, newest first.
#[test]
fn waiting_full_reads_drain_newest_first() {
    let env = Env::new("composition-waiting-full-reads");
    let now = base_now();
    let cwd = env.cwd();
    let older = env.root.join("p/older.jsonl");
    write_records(&older, &claude_turn(&cwd, now.date(), 1));
    let newer = env.root.join("p/newer.jsonl");
    write_records(&newer, &claude_turn(&cwd, now.date(), 2));
    env.run(Source::Claude, now, None);
    // Both rewritten in place (new inodes); `older` keeps the older stamp.
    // The newer one is larger: a grant in the wrong order would read the
    // older one and leave no budget for the newer.
    rewrite_aged(
        &older,
        &claude_turn(&cwd, now.date(), 3),
        Duration::from_secs(3600),
    );
    let mut records = claude_turn(&cwd, now.date(), 4);
    records.extend(claude_turn(&cwd, now.date(), 5));
    rewrite_by_rename(&newer, &records);
    let older_size = fs::metadata(&older).unwrap().len();
    let newer_size = fs::metadata(&newer).unwrap().len();
    let run = |day: i64, budget: u64| {
        env.run_with(
            Source::Claude,
            now + time::Duration::days(day),
            None,
            budget,
            &mut FolderResolver::default(),
        )
    };
    // No budget: both wait for their full read.
    let stats = run(1, 0);
    assert_eq!((stats.bytes_repair, stats.files_read), (0, 0));
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (2, older_size + newer_size)
    );

    // Budget for one file: the newest is read whole, the other waits.
    let stats = run(2, newer_size);
    assert_eq!(
        (stats.bytes_repair, stats.bytes_new, stats.files_read),
        (newer_size, 0, 1)
    );
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (1, older_size)
    );
    let index = read_index(&env.state, Source::Claude);
    assert!(!index.files["newer.jsonl"].waiting && index.files["older.jsonl"].waiting);
    // No budget: still waiting, never dropped.
    let stats = run(3, 0);
    assert_eq!((stats.bytes_repair, stats.files_read), (0, 0));
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (1, older_size)
    );
    // Budget again: the rest drains, whole and from its start.
    let stats = run(4, REPAIR_BYTES_PER_DAY);
    assert_eq!((stats.bytes_repair, stats.files_read), (older_size, 1));
    assert_eq!(
        (stats.full_read_waiting_files, stats.full_read_backlog_bytes),
        (0, 0)
    );
    let scope = env.scope(Source::Claude);
    for path in [&older, &newer] {
        let checkpoint = scope
            .files
            .values()
            .find(|c| Path::new(&c.path) == path)
            .unwrap();
        assert_eq!(checkpoint.offset, fs::metadata(path).unwrap().len());
    }
    assert_eq!(v2_rows(&scope.agg), whole_rows_of(&[&older, &newer]));
    env.cleanup();
}

/// [behaviour] A full read stops at the size it was granted; bytes appended
/// meanwhile are read forward by the next run.
#[test]
fn full_reads_stop_at_their_granted_end() {
    let env = Env::new("composition-v2-repair-end");
    let now = base_now();
    let day = now.date();
    let cwd = env.cwd();
    let path = env.root.join("p/s.jsonl");
    write_records(&path, &claude_turn(&cwd, day, 1));
    env.run(Source::Claude, now, None);
    // Rewritten in place with no budget: it waits for its full read.
    rewrite_by_rename(&path, &claude_turn(&cwd, day, 3));
    let stats = env.run_with(
        Source::Claude,
        now + time::Duration::days(1),
        None,
        0,
        &mut FolderResolver::default(),
    );
    assert_eq!(stats.full_read_waiting_files, 1);
    let granted = fs::metadata(&path).unwrap().len();
    // The file grows between discovery and its open; the budget holds only
    // its size at discovery.
    let more = claude_turn(&cwd, day, 2);
    harvest::tests::set_grow_before_open(&path, body(&more).into_bytes());
    let stats = env.run_with(
        Source::Claude,
        now + time::Duration::days(2),
        None,
        granted,
        &mut FolderResolver::default(),
    );
    assert_eq!(
        (stats.bytes_repair, stats.bytes_new, stats.repair_waiting),
        (granted, 0, 0)
    );
    // The appended bytes are read forward by the next run.
    let stats = env.run(Source::Claude, now + time::Duration::days(3), None);
    assert_eq!(
        (stats.bytes_repair, stats.bytes_new),
        (0, body(&more).len() as u64)
    );
    assert_eq!(v2_rows(&env.scope(Source::Claude).agg), whole_rows(&path));
    env.cleanup();
}

/// [regress] The sources share one run's budget, so the source read first can
/// take part of it. A larger-than-budget file is still admitted when its
/// agent has the run's turn; the agents take turns by UTC day; while it is
/// admitted the day stays spent; a run that starts with part of the day's
/// budget spent leaves it waiting.
#[test]
fn larger_file_is_read_whole_after_a_smaller_grant_in_the_same_run() {
    fn run<'a>(
        resolver: &'a mut FolderResolver,
        repair_left: u64,
        clock: &'a window_upload::PassClock,
    ) -> Run<'a> {
        Run {
            start: None,
            clock,
            roster: None,
            start_verdicts: Default::default(),
            state_dir: PathBuf::new(),
            now: base_now(),
            deadline: Instant::now() + Duration::from_secs(120),
            resolver,
            repair_left,
            repair_budget: 100,
            large_turn: (repair_left == 100).then_some(Source::Claude),
            large_set_aside: None,
        }
    }
    let today = day_of(base_now().date());
    let turns = [large_turn(today, 0), large_turn(today + 1, 0)];
    assert!(turns.contains(&Some(Source::Claude)) && turns.contains(&Some(Source::Codex)));
    assert_eq!(large_turn(today, 1), None);
    let mut resolver = FolderResolver::default();
    let mut stats = SourceStats::default();
    let mut grants = |run: &mut Run<'_>, sizes: &[(Source, u64)]| -> Vec<Mode> {
        sizes
            .iter()
            .map(|&(source, size)| grant(run, &mut stats, source, size))
            .collect()
    };
    let (claude, codex) = (Source::Claude, Source::Codex);
    let (full, wait) = (Mode::Full, Mode::Forward);
    let clock = Default::default();
    let mut day_start = run(&mut resolver, 100, &clock);
    // Not Codex's turn; Claude's larger file is read after Codex took 40;
    // then nothing more in full that day.
    let modes = [
        (codex, 40),
        (codex, 150),
        (claude, 150),
        (claude, 200),
        (claude, 1),
    ];
    assert_eq!(
        grants(&mut day_start, &modes),
        [full, wait, full, wait, wait]
    );
    // A canceled smaller read gives nothing back while a larger one is
    // admitted; a canceled larger read gives back its turn and the 60 left.
    cancel_grant(&mut day_start, codex, 40);
    assert_eq!(day_start.repair_left, 0);
    cancel_grant(&mut day_start, claude, 150);
    assert_eq!(day_start.repair_left, 60);
    assert_eq!(grants(&mut day_start, &[(claude, 200)]), [full]);
    assert_eq!(day_start.repair_left, 0);
    let mut later = run(&mut resolver, 60, &clock);
    assert_eq!(
        grants(&mut later, &[(claude, 150), (claude, 60)]),
        [wait, full]
    );
    assert_eq!(stats.repair_waiting, 4);
}

/// [regress] A rewritten file larger than the day's budget restarted at its
/// end, so its new history was never read. Now the one with the oldest saved
/// modification time is read whole, first, by a run that starts with the
/// whole budget, whatever its size or rewrite time; it keeps its share while
/// it waits, even past the idle cutoff; smaller files fit around it.
#[test]
fn larger_than_budget_full_reads_wait_then_read_whole() {
    let env = Env::new("composition-v2-oversized-full-reads");
    let now = base_now();
    let cwd = env.cwd();
    let paths =
        ["big_old", "big_new", "small"].map(|name| env.root.join(format!("p/{name}.jsonl")));
    // Last read: big_old first, then big_new, then small.
    for ((n, path), hours) in (1..).zip(&paths).zip([3, 2, 1]) {
        write_records(path, &claude_turn(&cwd, now.date(), n));
        set_age(path, Duration::from_secs(hours * 3600));
    }
    env.run(Source::Claude, now, None);
    let turns = |first: u32, count: u32| -> Vec<Value> {
        (first..first + count)
            .flat_map(|n| claude_turn(&cwd, now.date(), n))
            .collect()
    };
    // big_old is rewritten later and smaller than big_new, yet goes first:
    // the modification time saved with its last read is older.
    rewrite_aged(&paths[0], &turns(4, 2), Duration::from_secs(1800));
    rewrite_aged(&paths[1], &turns(6, 3), Duration::from_secs(3600));
    rewrite_aged(&paths[2], &turns(9, 1), Duration::ZERO);
    let sizes = paths.clone().map(|path| fs::metadata(path).unwrap().len());
    assert!(sizes[0] < sizes[1]);
    // The two rewrites of several turns are larger than the day's budget.
    let total = sizes[2] + 1;
    // Past the idle cutoff for the files' first reads.
    let run = |day: i64, left: u64| {
        env.run_budget(
            Source::Claude,
            now + time::Duration::days(day),
            None,
            (left, total),
            &mut FolderResolver::default(),
        )
    };
    let waiting = |name: &str| read_index(&env.state, Source::Claude).files[name].waiting;
    let read = |stats: &SourceStats| {
        (
            stats.bytes_repair,
            stats.files_read,
            stats.full_read_waiting_files,
        )
    };
    // No budget left: all three wait.
    assert_eq!(read(&run(13, 0)), (0, 0, 3));
    // Untouched budget: the larger file with the oldest saved time is read.
    assert_eq!(read(&run(14, total)), (sizes[0], 1, 2));
    assert!(!waiting("big_old.jsonl") && waiting("big_new.jsonl") && waiting("small.jsonl"));
    // Touched budget: the larger file waits, the small one fits.
    assert_eq!(read(&run(15, total - 1)), (sizes[2], 1, 1));
    assert!(waiting("big_new.jsonl"));
    // The next untouched day reads the other larger file whole.
    let stats = run(16, total);
    assert_eq!(read(&stats), (sizes[1], 1, 0));
    assert_eq!(stats.checkpoint_restarts, 0);
    let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    assert_eq!(
        v2_rows(&env.scope(Source::Claude).agg),
        whole_rows_of(&refs)
    );
    env.cleanup();
}
